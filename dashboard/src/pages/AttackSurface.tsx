import { useEffect, useState } from "react";
import { Activity, Globe, Network, RefreshCw, Server, ShieldAlert, UserPlus } from "lucide-react";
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
import { ScopeControls, clearScopeKeys } from "../components/ScopeSelector";
import { serializeFilters, type ScopeFilters } from "../filters";
import { useScopeFilters } from "../useScopeFilters";

// Attack-surface inventory (README roadmap). Derived from what reports already
// carry: GEN-INV-001's listening-port listing, metadata.users, and the service
// count - with each host diffed against its previous report so new exposure is
// obvious instead of buried in a diff page.

type PortExposure = "wildcard" | "loopback" | "scoped" | "unknown";

type ListeningService = { proto: string; port: number; address: string; process: string | null; exposure: PortExposure };
type SurfaceAccount = { name: string; uid: number | null; privileged: boolean; shell: string | null };

type InventoryHost = {
  hostId: number;
  hostname: string;
  platform: string | null;
  os: string | null;
  reportId: number;
  receivedAt: string;
  previousReportId: number | null;
  previousReceivedAt: string | null;
  surface: { ports: ListeningService[]; accounts: SurfaceAccount[]; serviceCount: number | null };
  delta: {
    newPorts: ListeningService[];
    closedPorts: ListeningService[];
    newExposedPorts: ListeningService[];
    newUsers: SurfaceAccount[];
    removedUsers: SurfaceAccount[];
    newPrivilegedUsers: SurfaceAccount[];
    serviceCountDelta: number | null;
  };
};

type InventoryResponse = {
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

const EXPOSURE_TONE: Record<PortExposure, "critical" | "high" | "neutral" | "accent"> = {
  wildcard: "critical",
  scoped: "high",
  loopback: "neutral",
  unknown: "accent",
};

const EXPOSURE_LABEL: Record<PortExposure, string> = {
  wildcard: "All interfaces",
  scoped: "Specific address",
  loopback: "Loopback",
  unknown: "Unknown",
};

function errorMessage(error: unknown): string {
  return error instanceof ApiError ? error.message : "Request failed. Please retry.";
}

function formatWhen(value: string): string {
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? new Date(parsed).toLocaleString() : value;
}

export function AttackSurface() {
  const { filters, toggle } = useScopeFilters();
  const [inventory, setInventory] = useState<InventoryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<InventoryHost | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    const query = serializeFilters(filters);
    api
      .raw<InventoryResponse>("GET", `/api/inventory${query ? `?${query}` : ""}`)
      .then((response) => {
        if (!alive) return;
        setInventory(response);
        setError(null);
      })
      .catch((err) => {
        if (alive) setError(errorMessage(err));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [filters, reloadKey]);

  const portColumns: Array<TableColumn<ListeningService>> = [
    { key: "port", header: "Port", render: (entry) => <span className="font-mono text-ink">{entry.port}</span> },
    { key: "proto", header: "Proto", render: (entry) => <span className="uppercase text-ink-muted">{entry.proto}</span> },
    {
      key: "exposure",
      header: "Reachable from",
      render: (entry) => (
        <div className="flex flex-col gap-1">
          <Badge tone={EXPOSURE_TONE[entry.exposure]}>{EXPOSURE_LABEL[entry.exposure]}</Badge>
          <span className="font-mono text-2xs text-ink-muted">{sanitizeText(entry.address || "-")}</span>
        </div>
      ),
    },
    { key: "process", header: "Process", render: (entry) => <span className="text-ink-muted">{entry.process ? sanitizeText(entry.process) : "-"}</span> },
  ];

  const accountColumns: Array<TableColumn<SurfaceAccount>> = [
    { key: "name", header: "Account", render: (entry) => <span className="font-mono text-ink">{sanitizeText(entry.name)}</span> },
    { key: "uid", header: "UID", render: (entry) => <span className="text-ink-muted">{entry.uid ?? "-"}</span> },
    {
      key: "privileged",
      header: "Privilege",
      render: (entry) => (entry.privileged ? <Badge tone="critical">privileged</Badge> : <Badge tone="neutral">unprivileged</Badge>),
    },
    { key: "shell", header: "Shell", render: (entry) => <span className="text-ink-muted">{entry.shell ? sanitizeText(entry.shell) : "-"}</span> },
  ];

  return (
    <section className="flex flex-col gap-5">
      <SectionHeader
        eyebrow="Analyze"
        title="Attack surface"
        description="What each host exposes - listening services, accounts, service count - and what changed since its previous scan."
        icon={Network}
        actions={
          <Button variant="ghost" size="sm" onClick={() => setReloadKey((key) => key + 1)}>
            <RefreshCw aria-hidden />
            Refresh
          </Button>
        }
      />

      <ScopeControls filters={filters as ScopeFilters} onToggle={toggle} onClearScope={() => clearScopeKeys(filters as ScopeFilters)} />

      {error ? <p className="text-sm text-critical">{error}</p> : null}

      {loading && !inventory ? (
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
        </div>
      ) : inventory ? (
        <>
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat label="Hosts" value={inventory.totals.hosts} icon={Server} hint={`${inventory.totals.hostsWithPortData} with port data`} />
            <Stat
              label="Exposed services"
              value={inventory.totals.exposedPorts}
              icon={Globe}
              tone={inventory.totals.newExposedPorts > 0 ? "critical" : "default"}
              hint={`${inventory.totals.ports} listening total`}
            />
            <Stat
              label="New since last scan"
              value={inventory.totals.newPorts}
              icon={Activity}
              hint={`${inventory.totals.closedPorts} closed`}
            />
            <Stat
              label="Privileged accounts"
              value={inventory.totals.privilegedAccounts}
              icon={ShieldAlert}
              tone={inventory.totals.newPrivilegedUsers > 0 ? "critical" : "default"}
              hint={`${inventory.totals.newUsers} new / ${inventory.totals.removedUsers} removed`}
            />
          </div>

          {inventory.hosts.length === 0 ? (
            <EmptyState icon={Server} title="No hosts in scope" detail="Widen the scope or upload a report." />
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
              {inventory.hosts.map((host) => {
                const exposed = host.surface.ports.filter((entry) => entry.exposure === "wildcard").length;
                return (
                  <button
                    key={host.hostId}
                    type="button"
                    onClick={() => setSelected(host)}
                    className="flex flex-col gap-2 rounded-control border border-hairline bg-surface-raised p-3 text-left transition hover:border-accent/40"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex flex-col">
                        <span className="font-medium text-ink">{sanitizeText(host.hostname)}</span>
                        <span className="text-2xs text-ink-muted">
                          {sanitizeText(host.os ?? host.platform ?? "unknown")} · report #{host.reportId}
                        </span>
                      </div>
                      {exposed > 0 ? <Badge tone="critical">{exposed} exposed</Badge> : <Badge tone="neutral">no exposure</Badge>}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-2xs text-ink-muted">
                      <span>{host.surface.ports.length} listening</span>
                      <span aria-hidden>·</span>
                      <span>{host.surface.accounts.length} accounts</span>
                      {host.surface.serviceCount !== null ? (
                        <>
                          <span aria-hidden>·</span>
                          <span>{host.surface.serviceCount} services</span>
                        </>
                      ) : null}
                    </div>
                    {host.delta.newExposedPorts.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        <Badge tone="critical">
                          <UserPlus aria-hidden className="size-3" />
                          {host.delta.newExposedPorts.map((entry) => `${entry.proto}/${entry.port}`).join(", ")} newly exposed
                        </Badge>
                      </div>
                    ) : null}
                    {host.delta.newUsers.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        <Badge tone="high">
                          new account{host.delta.newUsers.length > 1 ? "s" : ""}:{" "}
                          {host.delta.newUsers.map((user) => user.name).join(", ")}
                        </Badge>
                      </div>
                    ) : null}
                  </button>
                );
              })}
            </div>
          )}

          <Modal
            open={!!selected}
            onClose={() => setSelected(null)}
            title={selected ? `${selected.hostname} - attack surface` : ""}
            size="lg"
          >
            {selected ? (
              <div className="flex flex-col gap-4">
                <p className="text-sm text-ink-muted">
                  Report #{selected.reportId} · {formatWhen(selected.receivedAt)}
                  {selected.previousReportId
                    ? ` · compared with report #${selected.previousReportId} (${formatWhen(selected.previousReceivedAt ?? "")})`
                    : " · first scan for this host"}
                </p>

                <div className="flex flex-wrap gap-1.5">
                  {selected.delta.newPorts.length > 0 ? (
                    <Badge tone="high">{selected.delta.newPorts.length} new listening</Badge>
                  ) : null}
                  {selected.delta.closedPorts.length > 0 ? (
                    <Badge tone="compliant">{selected.delta.closedPorts.length} closed</Badge>
                  ) : null}
                  {selected.delta.newUsers.length > 0 ? (
                    <Badge tone="high">{selected.delta.newUsers.length} new account</Badge>
                  ) : null}
                  {selected.delta.removedUsers.length > 0 ? (
                    <Badge tone="neutral">{selected.delta.removedUsers.length} removed account</Badge>
                  ) : null}
                  {selected.delta.serviceCountDelta !== null && selected.delta.serviceCountDelta !== 0 ? (
                    <Badge tone={selected.delta.serviceCountDelta > 0 ? "high" : "compliant"}>
                      {selected.delta.serviceCountDelta > 0 ? "+" : ""}
                      {selected.delta.serviceCountDelta} services
                    </Badge>
                  ) : null}
                </div>

                <Card>
                  <CardHeader title="Listening services" description={selected.surface.ports.length > 0 ? "From GEN-INV-001." : "No port data in this report (needs ss or admin rights)."} />
                  {selected.surface.ports.length > 0 ? (
                    <Table
                      label="Listening services"
                      columns={portColumns}
                      rows={selected.surface.ports}
                      rowKey={(row) => `${row.proto}:${row.port}`}
                    />
                  ) : null}
                </Card>

                <Card>
                  <CardHeader title="Local accounts" description={selected.surface.accounts.length > 0 ? "From report metadata." : "No account data in this report."} />
                  {selected.surface.accounts.length > 0 ? (
                    <Table
                      label="Local accounts"
                      columns={accountColumns}
                      rows={selected.surface.accounts}
                      rowKey={(row) => row.name}
                    />
                  ) : null}
                </Card>
              </div>
            ) : null}
          </Modal>
        </>
      ) : null}
    </section>
  );
}
