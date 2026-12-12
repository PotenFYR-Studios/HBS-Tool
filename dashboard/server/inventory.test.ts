import { describe, expect, it } from "bun:test";
import { Hono } from "hono";
import type { Database } from "bun:sqlite";
import { openDb, runMigrations } from "./db";
import { requireRole, type UserRole } from "./auth";
import {
  diffSurface,
  parseListeningPorts,
  registerInventoryRoutes,
  surfaceFromReport,
  type HostSurface,
} from "./inventory";
import { registerReportRoutes } from "./reports";

const SS_OUTPUT = `Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
udp   UNCONN 0      0      0.0.0.0:68         0.0.0.0:*    users:(("dhclient",pid=859,fd=6))
tcp   LISTEN 0      4096   0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=1234,fd=3))
tcp   LISTEN 0      4096   [::]:22            [::]:*       users:(("sshd",pid=1234,fd=4))
tcp   LISTEN 0      128    127.0.0.1:5432     0.0.0.0:*    users:(("postgres",pid=900,fd=7))
tcp   LISTEN 0      128    10.0.0.5:9100      0.0.0.0:*    users:(("node_exporter",pid=910,fd=3))
tcp   LISTEN 0      4096   *:80               0.0.0.0:*    users:(("nginx",pid=42,fd=6))`;

function surface(overrides: Partial<HostSurface> = {}): HostSurface {
  return { ports: [], accounts: [], serviceCount: 10, ...overrides };
}

function port(proto: string, value: number, exposure: "wildcard" | "loopback" | "scoped" = "wildcard") {
  return { proto, port: value, address: "0.0.0.0", process: null, exposure };
}

describe("listening-port parsing", () => {
  it("parses ss output with processes, protocols and exposure", () => {
    const ports = parseListeningPorts(SS_OUTPUT);
    expect(ports.map((entry) => `${entry.proto}/${entry.port}`)).toEqual([
      "tcp/22",
      "udp/68",
      "tcp/80",
      "tcp/5432",
      "tcp/9100",
    ]);
    const ssh = ports.find((entry) => entry.port === 22);
    expect(ssh).toMatchObject({ proto: "tcp", process: "sshd", exposure: "wildcard" });
    expect(ports.find((entry) => entry.port === 5432)).toMatchObject({ exposure: "loopback", process: "postgres" });
    expect(ports.find((entry) => entry.port === 9100)).toMatchObject({ exposure: "scoped" });
    expect(ports.find((entry) => entry.port === 80)?.process).toBe("nginx");
  });

  it("parses the /proc fallback shape", () => {
    const ports = parseListeningPorts("listening TCP ports (no process info): 22, 80, 443");
    expect(ports).toEqual([
      { proto: "tcp", port: 22, address: "", process: null, exposure: "unknown" },
      { proto: "tcp", port: 80, address: "", process: null, exposure: "unknown" },
      { proto: "tcp", port: 443, address: "", process: null, exposure: "unknown" },
    ]);
  });

  it("ignores headers, junk and out-of-range ports", () => {
    expect(parseListeningPorts("")).toEqual([]);
    expect(parseListeningPorts("Netid State Recv-Q Send-Q Local Address:Port")).toEqual([]);
    expect(parseListeningPorts("tcp LISTEN 0 128 0.0.0.0:99999 0.0.0.0:*")).toEqual([]);
    expect(parseListeningPorts("listening TCP ports (no process info): 22, 22, nope")).toHaveLength(1);
  });

  it("keeps the most exposed duplicate when a port is bound twice", () => {
    const ports = parseListeningPorts(
      [
        "tcp LISTEN 0 4096 127.0.0.1:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))",
        "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=4))",
      ].join("\n"),
    );
    expect(ports).toHaveLength(1);
    expect(ports[0]?.exposure).toBe("wildcard");
  });
});

describe("surface extraction", () => {
  it("reads ports from GEN-INV-001 and accounts from metadata", () => {
    const surfaceValue = surfaceFromReport({
      results: [{ id: "GEN-INV-001", evidence: SS_OUTPUT }],
      metadata: {
        services_count: 42,
        users: [
          { name: "root", uid: 0, shell_or_usertype: "/bin/bash", privileged: true },
          { name: "deploy", uid: 1000, shell_or_usertype: "/bin/bash" },
          { nope: true },
        ],
      },
    });
    expect(surfaceValue.ports).toHaveLength(5);
    expect(surfaceValue.serviceCount).toBe(42);
    expect(surfaceValue.accounts.map((user) => user.name)).toEqual(["deploy", "root"]);
    expect(surfaceValue.accounts.find((user) => user.name === "root")?.privileged).toBe(true);
  });

  it("tolerates a report without inventory", () => {
    expect(surfaceFromReport(null)).toEqual({ ports: [], accounts: [], serviceCount: null });
    expect(surfaceFromReport({ results: [] })).toEqual({ ports: [], accounts: [], serviceCount: null });
    expect(surfaceFromReport("nope")).toEqual({ ports: [], accounts: [], serviceCount: null });
  });
});

describe("surface deltas", () => {
  it("treats the first scan as all-new", () => {
    const delta = diffSurface(surface({ ports: [port("tcp", 22)], accounts: [{ name: "root", uid: 0, privileged: true, shell: null }] }), null);
    expect(delta.newPorts).toHaveLength(1);
    expect(delta.newExposedPorts).toHaveLength(1);
    expect(delta.newUsers.map((user) => user.name)).toEqual(["root"]);
    expect(delta.newPrivilegedUsers).toHaveLength(1);
    expect(delta.closedPorts).toEqual([]);
  });

  it("reports opened, closed, exposed-only additions and account churn", () => {
    const previous = surface({
      ports: [port("tcp", 22), port("tcp", 3306, "loopback")],
      accounts: [
        { name: "root", uid: 0, privileged: true, shell: null },
        { name: "old", uid: 1001, privileged: false, shell: null },
      ],
      serviceCount: 10,
    });
    const current = surface({
      ports: [port("tcp", 22), port("tcp", 8080), port("udp", 161)],
      accounts: [
        { name: "root", uid: 0, privileged: true, shell: null },
        { name: "temp-admin", uid: 0, privileged: true, shell: null },
      ],
      serviceCount: 12,
    });
    const delta = diffSurface(current, previous);
    expect(delta.newPorts.map((entry) => `${entry.proto}/${entry.port}`)).toEqual(["tcp/8080", "udp/161"]);
    expect(delta.closedPorts.map((entry) => `${entry.proto}/${entry.port}`)).toEqual(["tcp/3306"]);
    expect(delta.newExposedPorts.map((entry) => entry.port)).toEqual([8080, 161]);
    expect(delta.newUsers.map((user) => user.name)).toEqual(["temp-admin"]);
    expect(delta.newPrivilegedUsers.map((user) => user.name)).toEqual(["temp-admin"]);
    expect(delta.removedUsers.map((user) => user.name)).toEqual(["old"]);
    expect(delta.serviceCountDelta).toBe(2);
  });

  it("leaves the service delta null when either report lacks a count", () => {
    const delta = diffSurface(surface({ serviceCount: 5 }), surface({ serviceCount: null }));
    expect(delta.serviceCountDelta).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Route
// ---------------------------------------------------------------------------

function seed(db: Database): void {
  db.query(
    "INSERT INTO campaigns (id, name, status, tags, created_at, updated_at) VALUES (1, 'Acme', 'active', '[]', '2026-01-01', '2026-01-01')",
  ).run();
  db.query(
    "INSERT INTO locations (id, campaign_id, name, tags, created_at, updated_at) VALUES (1, 1, 'HQ', '[]', '2026-01-01', '2026-01-01')",
  ).run();
  db.query(
    `INSERT INTO issuances (id, extractor_id, campaign_id, location_id, key_id, created_at)
     VALUES ('iss-1', 'ext-1', 1, 1, '1', '2026-01-01')`,
  ).run();
  db.query(
    `INSERT INTO hosts (id, machine_id, hostname, platform, os, arch, first_seen_at, last_seen_at)
     VALUES (1, 'm-1', 'web-01', 'linux', 'Debian 12', 'x86_64', '2026-01-01', '2026-03-10')`,
  ).run();
  db.query(
    `INSERT INTO host_locations (host_id, location_id, first_seen_at, last_seen_at)
     VALUES (1, 1, '2026-01-01', '2026-03-10')`,
  ).run();

  const doc = (ports: string, users: Array<{ name: string; uid: number }>, services: number) =>
    JSON.stringify({
      schemaVersion: 1,
      scan: { extractorVersion: "0.1.0", machineId: "m-1", hostname: "web-01", platform: "linux" },
      metadata: { services_count: services, users: users.map((user) => ({ ...user, privileged: user.uid === 0 })) },
      results: [{ id: "GEN-INV-001", title: "Listening ports inventory", status: "Compliant", severity: "Informational", category: "Inventory", evidence: ports }],
      summary: { compliant: 1, nonCompliant: 0, notApplicable: 0, error: 0, degraded: 0, informational: 0 },
      selfAudit: { commands: [], filesRead: [] },
    });

  const insert = db.query(
    `INSERT INTO reports (id, issuance_id, host_id, location_id, campaign_id, extractor_id, scan_id,
        report_json, score, coverage, summary_json, received_at)
     VALUES (?, 'iss-1', 1, 1, 1, 'ext-1', ?, ?, 100, 100, '{}', ?)`,
  );
  insert.run(
    1,
    "scan-1",
    doc("tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*", [{ name: "root", uid: 0 }], 5),
    "2026-03-01T00:00:00.000Z",
  );
  insert.run(
    2,
    "scan-2",
    doc(
      ["tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*", "tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:*"].join("\n"),
      [{ name: "root", uid: 0 }, { name: "temp", uid: 0 }],
      7,
    ),
    "2026-03-10T00:00:00.000Z",
  );
}

function app(db: Database) {
  const a = new Hono();
  a.use("*", async (c, next) => {
    (c as any).set("user", { id: 1, username: "viewer1", role: "viewer" });
    await next();
  });
  registerReportRoutes(a, db, { requireRole: (...roles: string[]) => requireRole(...(roles as UserRole[])) as any });
  registerInventoryRoutes(a, db, { requireRole: (...roles: string[]) => requireRole(...(roles as UserRole[])) as any });
  return a;
}

describe("GET /api/inventory", () => {
  it("diffs each host against its previous report in scope", async () => {
    const db = openDb(":memory:");
    runMigrations(db);
    seed(db);
    const response = await app(db).request("/api/inventory?campaignId=1");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      hosts: Array<{
        hostname: string;
        reportId: number;
        previousReportId: number | null;
        surface: { ports: Array<{ port: number }>; accounts: unknown[] };
        delta: { newPorts: Array<{ port: number }>; newUsers: Array<{ name: string }>; newExposedPorts: unknown[]; serviceCountDelta: number };
      }>;
      totals: Record<string, number>;
    };
    expect(body.hosts).toHaveLength(1);
    const host = body.hosts[0]!;
    expect(host).toMatchObject({ hostname: "web-01", reportId: 2, previousReportId: 1 });
    expect(host.surface.ports.map((entry) => entry.port)).toEqual([22, 8080]);
    expect(host.delta.newPorts.map((entry) => entry.port)).toEqual([8080]);
    expect(host.delta.newExposedPorts).toHaveLength(1);
    expect(host.delta.newUsers.map((user) => user.name)).toEqual(["temp"]);
    expect(host.delta.serviceCountDelta).toBe(2);
    expect(body.totals).toMatchObject({ hosts: 1, ports: 2, exposedPorts: 2, newPorts: 1, newUsers: 1 });
    db.close();
  });

  it("applies the canonical filters (campaign scope comes from the user fence or the route)", async () => {
    const db = openDb(":memory:");
    runMigrations(db);
    seed(db);
    const scoped = await app(db).request("/api/inventory?locationId=1");
    const scopedBody = (await scoped.json()) as { hosts: unknown[] };
    expect(scopedBody.hosts).toHaveLength(1);

    const other = await app(db).request("/api/inventory?locationId=999");
    const otherBody = (await other.json()) as { hosts: unknown[]; totals: { hosts: number } };
    expect(otherBody.hosts).toEqual([]);
    expect(otherBody.totals.hosts).toBe(0);
    db.close();
  });
});
