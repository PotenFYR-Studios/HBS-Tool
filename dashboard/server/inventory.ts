import type { Database } from "bun:sqlite";
import type { Hono, MiddlewareHandler } from "hono";
import { buildReportWhere, whereText } from "./query";
import { parseRequestQuery } from "./reports";

// Attack-surface inventory with deltas (README roadmap).
//
// What a host exposes: listening services, accounts, service count. The
// extractor already collects all of it - `GEN-INV-001` carries the raw
// `ss -tulpn` listing (or the `/proc/net/tcp` fallback) and `metadata.users`
// carries the local accounts - so this endpoint parses those instead of
// inventing a second collection path, and diffs each host against its previous
// report to show what appeared and what closed.
//
// The wire format stays untouched: no new fields in the Rust model, no schema
// bump, and a report from any extractor version this dashboard accepts works.

export type PortExposure = "wildcard" | "loopback" | "scoped" | "unknown";

export type ListeningService = {
  proto: string;
  port: number;
  address: string;
  process: string | null;
  exposure: PortExposure;
};

export type SurfaceAccount = { name: string; uid: number | null; privileged: boolean; shell: string | null };

export type HostSurface = {
  ports: ListeningService[];
  accounts: SurfaceAccount[];
  serviceCount: number | null;
};

const WILDCARD = new Set(["0.0.0.0", "::", "*", "[::]", "[::]:", ""]);
const LOOPBACK = /^(127\.|::1$|localhost$)/;

function classify(address: string): PortExposure {
  const host = address.replace(/^\[/, "").replace(/\]$/, "");
  if (WILDCARD.has(address) || WILDCARD.has(host)) return "wildcard";
  if (LOOPBACK.test(host)) return "loopback";
  if (!host) return "unknown";
  return "scoped";
}

/** Split `0.0.0.0:22`, `[::]:22`, `*:22` and `127.0.0.1%lo:53` into address+port. */
function splitAddress(token: string): { address: string; port: number } | null {
  const lastColon = token.lastIndexOf(":");
  if (lastColon <= 0) return null;
  const address = token.slice(0, lastColon);
  const port = Number(token.slice(lastColon + 1));
  if (!Number.isSafeInteger(port) || port < 0 || port > 65535) return null;
  return { address: address.replace(/%.*$/, ""), port };
}

/**
 * Parse the evidence of `GEN-INV-001`.
 *
 * Two shapes occur in real reports: the `ss -tulpn` table (netid, state,
 * queues, local address:port, peer, `users:(("name",pid=..))`) and the degraded
 * `/proc/net/tcp` fallback (`listening TCP ports (no process info): 22, 80`).
 * Anything else yields whatever lines could be understood - the caller shows
 * "no port data" rather than failing the host.
 */
export function parseListeningPorts(evidence: string): ListeningService[] {
  const text = (evidence ?? "").trim();
  if (!text) return [];

  const fallback = /listening TCP ports \(no process info\):\s*(.*)$/i.exec(text);
  if (fallback) {
    const ports = fallback[1]
      .split(",")
      .map((value) => Number(value.trim()))
      .filter((value) => Number.isSafeInteger(value) && value > 0 && value <= 65535);
    return [...new Set(ports)]
      .sort((a, b) => a - b)
      .map((port) => ({ proto: "tcp", port, address: "", process: null, exposure: "unknown" as PortExposure }));
  }

  const byPort = new Map<string, ListeningService>();
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const fields = trimmed.split(/\s+/);
    if (fields.length < 5) continue;
    const proto = fields[0]?.toLowerCase();
    if (!["tcp", "udp", "raw", "sctp"].includes(proto ?? "")) continue;
    // Local address is field 4 in `ss` output for both LISTEN and UNCONN rows.
    const local = fields[4] ?? "";
    const parsed = splitAddress(local);
    if (!parsed) continue;
    const processMatch = /\(\("([^"]+)"/.exec(trimmed);
    const key = `${proto}/${parsed.port}`;
    const candidate: ListeningService = {
      proto,
      port: parsed.port,
      address: parsed.address,
      process: processMatch ? processMatch[1] : null,
      exposure: classify(parsed.address),
    };
    // Keep the most exposed duplicate (a port bound to both loopback and
    // wildcard is exposed).
    const existing = byPort.get(key);
    if (!existing || exposureRank(candidate.exposure) > exposureRank(existing.exposure)) {
      byPort.set(key, candidate);
    }
  }
  return [...byPort.values()].sort((a, b) => a.port - b.port || a.proto.localeCompare(b.proto));
}

function exposureRank(exposure: PortExposure): number {
  switch (exposure) {
    case "wildcard":
      return 3;
    case "scoped":
      return 2;
    case "loopback":
      return 1;
    default:
      return 0;
  }
}

function account(value: unknown): SurfaceAccount | null {
  if (typeof value !== "object" || value === null) return null;
  const record = value as Record<string, unknown>;
  const name = typeof record.name === "string" ? record.name.trim() : "";
  if (!name) return null;
  const uid = typeof record.uid === "number" && Number.isFinite(record.uid) ? record.uid : null;
  const shell =
    typeof record.shell_or_usertype === "string"
      ? record.shell_or_usertype
      : typeof record.shell === "string"
        ? record.shell
        : null;
  return {
    name,
    uid,
    privileged: record.privileged === true || uid === 0,
    shell,
  };
}

/** Read the surface out of one report document (results + metadata). */
export function surfaceFromReport(doc: unknown): HostSurface {
  const surface: HostSurface = { ports: [], accounts: [], serviceCount: null };
  if (typeof doc !== "object" || doc === null) return surface;
  const record = doc as Record<string, unknown>;

  if (Array.isArray(record.results)) {
    for (const result of record.results) {
      if (typeof result !== "object" || result === null) continue;
      const entry = result as Record<string, unknown>;
      if (entry.id !== "GEN-INV-001") continue;
      if (typeof entry.evidence === "string") surface.ports = parseListeningPorts(entry.evidence);
      break;
    }
  }

  const metadata = typeof record.metadata === "object" && record.metadata !== null ? (record.metadata as Record<string, unknown>) : {};
  if (Array.isArray(metadata.users)) {
    surface.accounts = metadata.users
      .map(account)
      .filter((value): value is SurfaceAccount => value !== null)
      .sort((a, b) => a.name.localeCompare(b.name));
  }
  if (typeof metadata.services_count === "number" && Number.isFinite(metadata.services_count)) {
    surface.serviceCount = metadata.services_count;
  }
  return surface;
}

export type SurfaceDelta = {
  newPorts: ListeningService[];
  closedPorts: ListeningService[];
  newExposedPorts: ListeningService[];
  newUsers: SurfaceAccount[];
  removedUsers: SurfaceAccount[];
  newPrivilegedUsers: SurfaceAccount[];
  serviceCountDelta: number | null;
};

const EMPTY_DELTA: SurfaceDelta = {
  newPorts: [],
  closedPorts: [],
  newExposedPorts: [],
  newUsers: [],
  removedUsers: [],
  newPrivilegedUsers: [],
  serviceCountDelta: null,
};

/** Diff the current surface against the previous report's (none = everything new). */
export function diffSurface(current: HostSurface, previous: HostSurface | null): SurfaceDelta {
  if (!previous) {
    return {
      ...EMPTY_DELTA,
      newPorts: current.ports,
      newExposedPorts: current.ports.filter((port) => port.exposure === "wildcard"),
      newUsers: current.accounts,
      newPrivilegedUsers: current.accounts.filter((user) => user.privileged),
    };
  }
  const portKey = (port: ListeningService) => `${port.proto}/${port.port}`;
  const previousPorts = new Map(previous.ports.map((port) => [portKey(port), port]));
  const currentPorts = new Map(current.ports.map((port) => [portKey(port), port]));
  const previousUsers = new Map(previous.accounts.map((user) => [user.name, user]));
  const currentUsers = new Map(current.accounts.map((user) => [user.name, user]));

  const newUsers = current.accounts.filter((user) => !previousUsers.has(user.name));
  return {
    newPorts: current.ports.filter((port) => !previousPorts.has(portKey(port))),
    closedPorts: previous.ports.filter((port) => !currentPorts.has(portKey(port))),
    newExposedPorts: current.ports.filter(
      (port) => !previousPorts.has(portKey(port)) && port.exposure === "wildcard",
    ),
    newUsers,
    removedUsers: previous.accounts.filter((user) => !currentUsers.has(user.name)),
    newPrivilegedUsers: newUsers.filter((user) => user.privileged),
    serviceCountDelta:
      current.serviceCount !== null && previous.serviceCount !== null
        ? current.serviceCount - previous.serviceCount
        : null,
  };
}

type SurfaceReportRow = {
  id: number;
  host_id: number;
  hostname: string | null;
  platform: string | null;
  os: string | null;
  report_json: string | null;
  received_at: string;
};

export type InventoryHost = {
  hostId: number;
  hostname: string;
  platform: string | null;
  os: string | null;
  reportId: number;
  receivedAt: string;
  previousReportId: number | null;
  previousReceivedAt: string | null;
  surface: HostSurface;
  delta: SurfaceDelta;
};

export type InventoryResponse = {
  generatedAt: string;
  hosts: InventoryHost[];
  totals: {
    hosts: number;
    hostsWithPortData: number;
    ports: number;
    exposedPorts: number;
    accounts: number;
    privilegedAccounts: number;
    newPorts: number;
    closedPorts: number;
    newExposedPorts: number;
    newUsers: number;
    removedUsers: number;
    newPrivilegedUsers: number;
  };
};

function parseDoc(raw: string | null): unknown {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/** Build the inventory for the request's scope (hosts are keyed by host_id). */
export function buildInventory(db: Database, query: Parameters<typeof buildReportWhere>[0]): InventoryResponse {
  const filter = buildReportWhere(query);
  const rows = db
    .query(
      `SELECT r.id, r.host_id, r.report_json, r.received_at,
              h.hostname, h.platform, h.os
       FROM reports r JOIN hosts h ON h.id = r.host_id
       ${whereText(filter)}
       ORDER BY r.host_id ASC, r.received_at DESC, r.id DESC`,
    )
    .all(...(filter.params as never[])) as SurfaceReportRow[];

  const perHost = new Map<number, SurfaceReportRow[]>();
  for (const row of rows) {
    const list = perHost.get(row.host_id) ?? [];
    list.push(row);
    perHost.set(row.host_id, list);
  }

  const hosts: InventoryHost[] = [];
  for (const [hostId, reports] of perHost) {
    const latest = reports[0];
    if (!latest) continue;
    const previous = reports[1] ?? null;
    const surface = surfaceFromReport(parseDoc(latest.report_json));
    const before = previous ? surfaceFromReport(parseDoc(previous.report_json)) : null;
    hosts.push({
      hostId,
      hostname: latest.hostname ?? `host-${hostId}`,
      platform: latest.platform,
      os: latest.os,
      reportId: latest.id,
      receivedAt: latest.received_at,
      previousReportId: previous?.id ?? null,
      previousReceivedAt: previous?.received_at ?? null,
      surface,
      delta: diffSurface(surface, before),
    });
  }
  hosts.sort((a, b) => {
    const exposed = b.surface.ports.filter((port) => port.exposure === "wildcard").length
      - a.surface.ports.filter((port) => port.exposure === "wildcard").length;
    if (exposed !== 0) return exposed;
    return a.hostname.localeCompare(b.hostname);
  });

  const sum = (pick: (host: InventoryHost) => number) => hosts.reduce((total, host) => total + pick(host), 0);
  return {
    generatedAt: new Date().toISOString(),
    hosts,
    totals: {
      hosts: hosts.length,
      hostsWithPortData: hosts.filter((host) => host.surface.ports.length > 0).length,
      ports: sum((host) => host.surface.ports.length),
      exposedPorts: sum((host) => host.surface.ports.filter((port) => port.exposure === "wildcard").length),
      accounts: sum((host) => host.surface.accounts.length),
      privilegedAccounts: sum((host) => host.surface.accounts.filter((user) => user.privileged).length),
      newPorts: sum((host) => host.delta.newPorts.length),
      closedPorts: sum((host) => host.delta.closedPorts.length),
      newExposedPorts: sum((host) => host.delta.newExposedPorts.length),
      newUsers: sum((host) => host.delta.newUsers.length),
      removedUsers: sum((host) => host.delta.removedUsers.length),
      newPrivilegedUsers: sum((host) => host.delta.newPrivilegedUsers.length),
    },
  };
}

export type InventoryAuth = { requireRole: (...roles: string[]) => MiddlewareHandler };

export function registerInventoryRoutes(app: Hono<any>, db: Database, auth: InventoryAuth): void {
  const read = auth.requireRole("super_admin", "auditor", "viewer");
  app.get("/api/inventory", read, (c) => {
    const parsed = parseRequestQuery(c);
    if (!parsed.ok) return parsed.response;
    return c.json(buildInventory(db, parsed.query));
  });
}
