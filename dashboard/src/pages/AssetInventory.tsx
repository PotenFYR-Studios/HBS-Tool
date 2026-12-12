import { useEffect, useState } from "react";
import { Activity, Boxes, Cpu, HardDrive, Network, RefreshCw, ShieldAlert, Timer } from "lucide-react";
import { api, ApiError } from "../api";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  Modal,
  SectionHeader,
  Skeleton,
  Stat,
  Table,
  type TableColumn,
} from "../components/ui";
import { sanitizeText } from "../components/EvidenceDrawer";

// Asset inventory (README roadmap): what the installed `hbs-agent` service keeps
// reporting, straight from the snapshots it pushes. Read-only by design - the
// agent collects, this page shows.

type Capability = "ok" | "partial" | "unavailable" | "denied" | "not_applicable" | string;

type AgentHost = {
  host: string;
  agentVersion: string | null;
  seq: number;
  collectedAt: string | null;
  receivedAt: string;
  ageSeconds: number;
  stale: boolean;
  counts: Record<string, number | null>;
  capabilities: Record<string, Capability>;
  truncated: string[];
  errors: string[];
  snapshotCount: number;
};

type Snapshot = {
  version?: number;
  detail?: string;
  counts?: Record<string, number | null>;
  capabilities?: Record<string, Capability>;
  truncated?: Record<string, boolean>;
  errors?: string[];
  [domain: string]: unknown;
};

type HostDetail = {
  host: string;
  agent: { version: string | null; seq: number; collectedAt: string | null; receivedAt: string };
  current: Snapshot;
  previous: Snapshot | null;
  previousReceivedAt: string | null;
};

const CAP_TONE: Record<string, "compliant" | "high" | "critical" | "neutral" | "accent"> = {
  ok: "compliant",
  partial: "high",
  unavailable: "neutral",
  denied: "critical",
  not_applicable: "neutral",
};

function errorMessage(error: unknown): string {
  return error instanceof ApiError ? error.message : "Request failed. Please retry.";
}

function asArray<T>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

/** Linux emits an array of listeners, Windows emits `{listening, established_sample}`. */
function listenersOf(snapshot: Snapshot): unknown {
  const value = snapshot.listeners;
  return Array.isArray(value) ? value : asRecord(value).listening;
}

/** `derivers` differ by platform: kernel modules on Linux, driverquery on Windows. */
function driversOf(snapshot: Snapshot): unknown {
  const value = asRecord(snapshot.drivers);
  return value.modules ?? value.drivers;
}

function age(seconds: number): string {
  if (seconds < 90) return `${seconds}s ago`;
  if (seconds < 5400) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86400)}d ago`;
}

function when(value: string | null): string {
  if (!value) return "-";
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? new Date(parsed).toLocaleString() : value;
}

function Scalar({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") return <span className="text-ink-subtle">-</span>;
  if (typeof value === "boolean") return <Badge tone={value ? "compliant" : "high"}>{value ? "yes" : "no"}</Badge>;
  if (typeof value === "number") return <span className="font-mono">{value}</span>;
  if (Array.isArray(value))
    return <span className="font-mono text-2xs">{value.map((item) => sanitizeText(String(item))).join(", ") || "-"}</span>;
  if (typeof value === "object") return <code className="text-2xs">{sanitizeText(JSON.stringify(value))}</code>;
  return <span>{sanitizeText(String(value))}</span>;
}

/** Render one domain object as a definition list (bounded to 24 rows). */
function DomainBlock({ title, value }: { title: string; value: unknown }) {
  const record = asRecord(value);
  const entries = Object.entries(record).slice(0, 24);
  if (entries.length === 0) return null;
  return (
    <Card>
      <CardHeader title={title} />
      <dl className="grid grid-cols-1 gap-x-6 gap-y-1.5 p-4 text-sm md:grid-cols-2">
        {entries.map(([key, entry]) => (
          <div key={key} className="flex min-w-0 items-baseline justify-between gap-3 border-b border-hairline/40 py-1">
            <dt className="shrink-0 text-2xs uppercase tracking-wide text-ink-muted">{sanitizeText(key)}</dt>
            <dd className="min-w-0 truncate text-right text-ink">
              <Scalar value={entry} />
            </dd>
          </div>
        ))}
      </dl>
    </Card>
  );
}

/** Rows from an array domain (adapters, listeners, services, ...). */
function RowTable({ title, value, columns }: { title: string; value: unknown; columns: Array<{ key: string; header: string }> }) {
  const rows = asArray<Record<string, unknown>>(value).slice(0, 50);
  if (rows.length === 0) return null;
  const meta: Array<TableColumn<Record<string, unknown>>> = columns.map((column) => ({
    key: column.key,
    header: column.header,
    render: (row) => <Scalar value={row[column.key]} />,
  }));
  return (
    <Card>
      <CardHeader title={title} description={`${asArray(value).length} rows (showing ${rows.length})`} />
      <Table label={title} columns={meta} rows={rows} rowKey={(row, index) => `${String(row.name ?? row.unit ?? row.port ?? index)}-${index}`} />
    </Card>
  );
}

function delta(current: Snapshot, previous: Snapshot | null) {
  if (!previous) return null;
  const nowCounts = asRecord(current.counts);
  const thenCounts = asRecord(previous.counts);
  const keys = ["services", "listeners", "accounts", "packages", "software", "volumes", "patches"];
  const changed = keys
    .map((key) => {
      const a = typeof nowCounts[key] === "number" ? (nowCounts[key] as number) : null;
      const b = typeof thenCounts[key] === "number" ? (thenCounts[key] as number) : null;
      if (a === null || b === null || a === b) return null;
      return { key, from: b, to: a, diff: a - b };
    })
    .filter((entry): entry is { key: string; from: number; to: number; diff: number } => entry !== null);

  const ports = (snapshot: Snapshot) => {
    const network = asRecord(snapshot.network);
    return new Set(
      asArray<Record<string, unknown>>(snapshot.listeners)
        .map((row) => `${String(row.proto)}/${String(row.port)}`)
        .concat(asArray<Record<string, unknown>>(network.adapters).map(() => "").filter(Boolean)),
    );
  };
  const nowPorts = ports(current);
  const thenPorts = ports(previous);
  const opened = [...nowPorts].filter((port) => port && !thenPorts.has(port));
  const closed = [...thenPorts].filter((port) => port && !nowPorts.has(port));
  return { changed, opened, closed };
}

export function AssetInventory() {
  const [hosts, setHosts] = useState<AgentHost[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [detail, setDetail] = useState<HostDetail | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    api
      .raw<{ hosts: AgentHost[] }>("GET", "/api/agent/assets")
      .then((response) => {
        if (!alive) return;
        setHosts(Array.isArray(response.hosts) ? response.hosts : []);
        setError(null);
      })
      .catch((err) => alive && setError(errorMessage(err)))
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [reloadKey]);

  const openHost = async (host: string) => {
    setDetailError(null);
    try {
      const response = await api.raw<HostDetail>("GET", `/api/agent/assets/${encodeURIComponent(host)}`);
      setDetail(response);
    } catch (err) {
      setDetailError(errorMessage(err));
    }
  };

  const totals = hosts.reduce(
    (acc, host) => {
      acc.hosts += 1;
      acc.stale += host.stale ? 1 : 0;
      acc.services += Number(host.counts.services ?? 0);
      acc.exposed += Number(host.counts.listeners_exposed ?? 0);
      return acc;
    },
    { hosts: 0, stale: 0, services: 0, exposed: 0 },
  );

  const detailDelta = detail ? delta(detail.current, detail.previous) : null;
  const current = detail?.current ?? {};
  const network = asRecord(current.network);
  const os = asRecord(current.os);
  const counts = asRecord(current.counts);

  return (
    <section className="flex flex-col gap-5">
      <SectionHeader
        eyebrow="Analyze"
        title="Asset inventory"
        description="Continuous, read-only inventory reported by the installed hbs-agent service."
        icon={Boxes}
        actions={
          <Button variant="ghost" size="sm" onClick={() => setReloadKey((key) => key + 1)}>
            <RefreshCw aria-hidden />
            Refresh
          </Button>
        }
      />

      {error ? <p className="text-sm text-critical">{error}</p> : null}
      {detailError ? <p className="text-sm text-critical">{detailError}</p> : null}

      {loading && hosts.length === 0 ? (
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
        </div>
      ) : hosts.length === 0 ? (
        <EmptyState
          icon={Boxes}
          title="No agents reporting yet"
          detail="Install hbs-agent on a host and point it at this dashboard (`--install --endpoint … --token-file …`); snapshots appear here within one interval."
        />
      ) : (
        <>
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat label="Hosts" value={totals.hosts} icon={Boxes} hint={`${totals.stale} stale`} />
            <Stat label="Services tracked" value={totals.services} icon={Activity} hint="across reporting hosts" />
            <Stat
              label="Exposed listeners"
              value={totals.exposed}
              icon={ShieldAlert}
              tone={totals.exposed > 0 ? "high" : "default"}
              hint="wildcard-bound sockets"
            />
            <Stat label="Snapshot cadence" value="24/7" icon={Timer} hint="agent interval per host" />
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {hosts.map((host) => (
              <button
                key={host.host}
                type="button"
                onClick={() => void openHost(host.host)}
                className="flex flex-col gap-2 rounded-control border border-hairline bg-surface-raised p-3 text-left transition hover:border-accent/40"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex min-w-0 flex-col">
                    <span className="truncate font-medium text-ink">{sanitizeText(host.host)}</span>
                    <span className="text-2xs text-ink-muted">
                      agent {sanitizeText(host.agentVersion ?? "?")} · seq {host.seq} · {host.snapshotCount} snapshots
                    </span>
                  </div>
                  <Badge tone={host.stale ? "critical" : "compliant"}>{host.stale ? "stale" : "live"}</Badge>
                </div>
                <div className="flex flex-wrap gap-1.5 text-2xs text-ink-muted">
                  <span>{age(host.ageSeconds)}</span>
                  <span aria-hidden>·</span>
                  <span>{Number(host.counts.services ?? 0)} services</span>
                  <span aria-hidden>·</span>
                  <span>{Number(host.counts.listeners ?? 0)} listeners</span>
                  <span aria-hidden>·</span>
                  <span>{Number(host.counts.packages ?? 0)} packages</span>
                </div>
                <div className="flex flex-wrap gap-1">
                  {Object.entries(host.capabilities)
                    .filter(([, state]) => state !== "ok")
                    .slice(0, 4)
                    .map(([domain, state]) => (
                      <Badge key={domain} tone={CAP_TONE[state] ?? "neutral"}>
                        {domain}: {sanitizeText(state)}
                      </Badge>
                    ))}
                  {host.truncated.length > 0 ? <Badge tone="high">{host.truncated.length} truncated</Badge> : null}
                </div>
              </button>
            ))}
          </div>
        </>
      )}

      <Modal open={!!detail} onClose={() => setDetail(null)} title={detail ? `${detail.host} - asset record` : ""} size="lg">
        {detail ? (
          <div className="flex flex-col gap-4">
            <p className="text-sm text-ink-muted">
              agent {sanitizeText(detail.agent.version ?? "?")} · seq {detail.agent.seq} · collected {when(detail.agent.collectedAt)} ·
              received {when(detail.agent.receivedAt)}
              {detail.previousReceivedAt ? ` · compared with ${when(detail.previousReceivedAt)}` : " · first snapshot"}
            </p>

            {detailDelta ? (
              <div className="flex flex-wrap gap-1.5">
                {detailDelta.changed.map((entry) => (
                  <Badge key={entry.key} tone={entry.diff > 0 ? "high" : "compliant"}>
                    {entry.key} {entry.from} → {entry.to} ({entry.diff > 0 ? "+" : ""}
                    {entry.diff})
                  </Badge>
                ))}
                {detailDelta.opened.length > 0 ? <Badge tone="high">{detailDelta.opened.length} new listening</Badge> : null}
                {detailDelta.closed.length > 0 ? <Badge tone="compliant">{detailDelta.closed.length} closed</Badge> : null}
                {detailDelta.changed.length === 0 && detailDelta.opened.length === 0 && detailDelta.closed.length === 0 ? (
                  <Badge tone="neutral">no change since previous snapshot</Badge>
                ) : null}
              </div>
            ) : null}

            <div className="flex flex-wrap gap-1.5">
              {Object.entries(asRecord(current.capabilities)).map(([domain, state]) => (
                <Badge key={domain} tone={CAP_TONE[String(state)] ?? "neutral"}>
                  {sanitizeText(domain)}: {sanitizeText(String(state))}
                </Badge>
              ))}
            </div>

            {asArray<string>(current.errors).length > 0 ? (
              <Card>
                <CardHeader title="Collection notes" description="Why a domain is missing (never a silent gap)." />
                <ul className="flex flex-col gap-1 p-4 text-2xs text-ink-muted">
                  {asArray<string>(current.errors).map((note) => (
                    <li key={note}>• {sanitizeText(note)}</li>
                  ))}
                </ul>
              </Card>
            ) : null}

            <div className="grid grid-cols-2 gap-2 text-sm md:grid-cols-4">
              {Object.entries(counts)
                .filter(([, value]) => typeof value === "number")
                .slice(0, 16)
                .map(([key, value]) => (
                  <div key={key} className="rounded-control border border-hairline bg-surface-raised px-2 py-1.5">
                    <div className="text-2xs uppercase tracking-wide text-ink-muted">{sanitizeText(key)}</div>
                    <div className="font-mono text-ink">{String(value)}</div>
                  </div>
                ))}
            </div>

            <DomainBlock title="Hardware" value={current.hardware} />
            <DomainBlock title="Operating system" value={os} />
            <DomainBlock title="Resources" value={current.resources} />
            <DomainBlock title="Security posture" value={current.security} />

            <RowTable
              title="Network adapters"
              value={network.adapters}
              columns={[
                { key: "name", header: "Name" },
                { key: "mac", header: "MAC" },
                { key: "state", header: "State" },
                { key: "rx_bytes", header: "RX" },
                { key: "tx_bytes", header: "TX" },
              ]}
            />
            <RowTable
              title="Listening services"
              value={listenersOf(current)}
              columns={[
                { key: "proto", header: "Proto" },
                { key: "port", header: "Port" },
                { key: "address", header: "Address" },
                { key: "exposure", header: "Exposure" },
                { key: "process", header: "Process" },
              ]}
            />
            <RowTable
              title="Services"
              value={current.services}
              columns={[
                { key: "unit", header: "Unit" },
                { key: "active", header: "Active" },
                { key: "sub", header: "Sub" },
                { key: "description", header: "Description" },
              ]}
            />
            <RowTable
              title="Accounts"
              value={asRecord(current.accounts).users}
              columns={[
                { key: "name", header: "Account" },
                { key: "uid", header: "UID" },
                { key: "privileged", header: "Privileged" },
                { key: "shell", header: "Shell" },
              ]}
            />
            <RowTable
              title="Volumes"
              value={current.volumes}
              columns={[
                { key: "mount", header: "Mount" },
                { key: "fstype", header: "Type" },
                { key: "size_bytes", header: "Size" },
                { key: "free_bytes", header: "Free" },
              ]}
            />
            <RowTable
              title="Installed software"
              value={asRecord(current.packages).items ?? current.software}
              columns={[
                { key: "name", header: "Name" },
                { key: "version", header: "Version" },
              ]}
            />
            <RowTable
              title="Patches"
              value={asRecord(current.os).patches}
              columns={[
                { key: "id", header: "Update" },
                { key: "installed_on", header: "Installed" },
              ]}
            />

            <RowTable
              title="Scheduled tasks"
              value={current.tasks}
              columns={[
                { key: "unit", header: "Unit" },
                { key: "name", header: "Task" },
                { key: "kind", header: "Kind" },
                { key: "schedule", header: "Schedule" },
                { key: "action", header: "Action" },
                { key: "command", header: "Command" },
              ]}
            />
            <RowTable
              title="Established connections"
              value={
                Array.isArray(current.connections)
                  ? current.connections
                  : asRecord(current.listeners).established_sample
              }
              columns={[
                { key: "proto", header: "Proto" },
                { key: "peer", header: "Peer" },
                { key: "state", header: "State" },
              ]}
            />
            <RowTable
              title="Drivers / kernel modules"
              value={driversOf(current)}
              columns={[
                { key: "name", header: "Name" },
                { key: "module_name", header: "Module" },
                { key: "size_bytes", header: "Size" },
                { key: "state", header: "State" },
                { key: "start_mode", header: "Start" },
              ]}
            />
            <RowTable
              title="Passwordless sudo"
              value={asRecord(current.policies).sudoers_nopasswd}
              columns={[
                { key: "principal", header: "Principal" },
                { key: "source", header: "Source" },
                { key: "rule", header: "Rule" },
              ]}
            />
            <DomainBlock title="Policy (sshd + sysctl)" value={asRecord(current.policies).sshd ? { sshd: asRecord(current.policies).sshd, sysctl: asRecord(current.policies).sysctl } : null} />
            <RowTable
              title="Pending updates"
              value={asRecord(current.updates).pending}
              columns={[
                { key: "name", header: "Package" },
                { key: "current", header: "Current" },
                { key: "available", header: "Available" },
              ]}
            />
            <DomainBlock title="Directory service (AD)" value={current.ad} />
            <DomainBlock title="Group Policy (applied)" value={asRecord(current.gpo).applied ? current.gpo : null} />
            <DomainBlock title="DLP control" value={current.dlp} />
          </div>
        ) : null}
      </Modal>
    </section>
  );
}
