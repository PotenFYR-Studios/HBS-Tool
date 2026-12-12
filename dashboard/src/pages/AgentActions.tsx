import { useEffect, useMemo, useState } from "react";
import { Camera, CheckCircle2, ShieldCheck, XCircle, Wrench } from "lucide-react";
import { api, ApiError } from "../api";
import { Badge, Button, Card, CardHeader, EmptyState, Modal, SectionHeader, Skeleton, Stat, Table, type TableColumn } from "../components/ui";
import { sanitizeText } from "../components/EvidenceDrawer";

// Remote actions, read-side plus the approval workflow.
//
// Nothing here can change a host on its own: a request is queued, a second person
// approves it, and the agent applies it only if its own actions.json allows it.
// The UI makes that chain visible instead of hiding it behind one button.

type ActionName = "service.start" | "service.stop" | "service.restart" | "file.quarantine" | "screen.frame";

type ActionRow = {
  id: number;
  host: string;
  action: ActionName | string;
  params: Record<string, string>;
  note: string | null;
  requestedBy: string;
  requestedAt: string;
  approvedBy: string | null;
  approvedAt: string | null;
  state: "pending" | "approved" | "dispatched" | "done" | "failed" | "rejected" | "expired";
  dispatchedAt: string | null;
  finishedAt: string | null;
  ok: boolean | null;
  detail: string | null;
};

type AuditEvent = { id: number; action_id: number | null; host: string; actor: string; event: string; detail: string; at: string };

type HostSummary = { host: string; agentVersion: string | null; stale: boolean; capabilities: Record<string, string> };

const STATE_TONE: Record<string, "compliant" | "high" | "critical" | "neutral" | "accent"> = {
  pending: "high",
  approved: "accent",
  dispatched: "accent",
  done: "compliant",
  failed: "critical",
  rejected: "neutral",
  expired: "neutral",
};

const ACTION_LABEL: Record<string, string> = {
  "service.start": "Start service",
  "service.stop": "Stop service",
  "service.restart": "Restart service",
  "file.quarantine": "Quarantine file",
  "screen.frame": "Capture screen frame",
};

function errorMessage(error: unknown): string {
  return error instanceof ApiError ? error.message : "Request failed. Please retry.";
}

function when(value: string | null): string {
  if (!value) return "-";
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? new Date(parsed).toLocaleString() : value;
}

function paramsSummary(row: ActionRow): string {
  const entries = Object.entries(row.params ?? {});
  return entries.length === 0 ? "-" : entries.map(([key, value]) => `${key}=${value}`).join(" ");
}

export function AgentActions() {
  const [actions, setActions] = useState<ActionRow[]>([]);
  const [hosts, setHosts] = useState<HostSummary[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [frameHost, setFrameHost] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  const [form, setForm] = useState<{ host: string; action: ActionName; param: string; note: string }>({
    host: "",
    action: "screen.frame",
    param: "",
    note: "",
  });

  useEffect(() => {
    let alive = true;
    setLoading(true);
    Promise.all([
      api.raw<{ actions: ActionRow[] }>("GET", "/api/agent/actions"),
      api.raw<{ hosts: HostSummary[] }>("GET", "/api/agent/assets"),
      api.raw<{ events: AuditEvent[] }>("GET", "/api/agent/actions/audit"),
    ])
      .then(([actionList, hostList, auditList]) => {
        if (!alive) return;
        setActions(Array.isArray(actionList.actions) ? actionList.actions : []);
        setHosts(Array.isArray(hostList.hosts) ? hostList.hosts : []);
        setAudit(Array.isArray(auditList.events) ? auditList.events : []);
        setError(null);
      })
      .catch((err) => alive && setError(errorMessage(err)))
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [reloadKey]);

  const counts = useMemo(() => {
    const by = (state: string) => actions.filter((row) => row.state === state).length;
    return {
      pending: by("pending"),
      approved: by("approved") + by("dispatched"),
      done: by("done"),
      failed: by("failed"),
    };
  }, [actions]);

  const submit = async () => {
    setNotice(null);
    setError(null);
    const params: Record<string, string> =
      form.action === "screen.frame" ? {} : form.action === "file.quarantine" ? { path: form.param } : { unit: form.param };
    try {
      const response = await api.raw<{ id: number }>("POST", "/api/agent/actions", {
        host: form.host,
        action: form.action,
        params,
        note: form.note || undefined,
      });
      setNotice(`Queued action #${response.id} for approval.`);
      setReloadKey((key) => key + 1);
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const decide = async (id: number, decision: "approve" | "reject") => {
    setNotice(null);
    setError(null);
    try {
      await api.raw("POST", `/api/agent/actions/${id}/${decision}`, decision === "reject" ? { reason: "rejected in console" } : {});
      setNotice(`${decision === "approve" ? "Approved" : "Rejected"} action #${id}.`);
      setReloadKey((key) => key + 1);
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const columns: Array<TableColumn<ActionRow>> = [
    { key: "id", header: "#", render: (row) => <span className="font-mono text-2xs">{row.id}</span>, width: "3rem" },
    { key: "host", header: "Host", render: (row) => <span className="font-mono text-xs">{sanitizeText(row.host)}</span> },
    {
      key: "action",
      header: "Action",
      render: (row) => (
        <div className="flex flex-col">
          <span>{sanitizeText(ACTION_LABEL[row.action] ?? row.action)}</span>
          <span className="font-mono text-2xs text-ink-muted">{sanitizeText(paramsSummary(row))}</span>
        </div>
      ),
    },
    {
      key: "state",
      header: "State",
      render: (row) => (
        <div className="flex flex-col gap-1">
          <Badge tone={STATE_TONE[row.state] ?? "neutral"}>{row.state}</Badge>
          {row.ok === false && row.detail ? (
            <span className="max-w-[22rem] text-2xs text-critical">{sanitizeText(row.detail)}</span>
          ) : null}
          {row.ok === true && row.detail ? (
            <span className="max-w-[22rem] text-2xs text-ink-muted">{sanitizeText(row.detail)}</span>
          ) : null}
        </div>
      ),
    },
    {
      key: "who",
      header: "Requested / approved",
      render: (row) => (
        <div className="flex flex-col text-2xs text-ink-muted">
          <span>{sanitizeText(row.requestedBy)} · {when(row.requestedAt)}</span>
          <span>{row.approvedBy ? `${sanitizeText(row.approvedBy)} · ${when(row.approvedAt)}` : "not approved"}</span>
        </div>
      ),
    },
    {
      key: "controls",
      header: "",
      render: (row) => (
        <div className="flex items-center justify-end gap-1.5">
          {row.state === "pending" ? (
            <>
              <Button variant="ghost" size="sm" onClick={() => void decide(row.id, "approve")}>
                <CheckCircle2 aria-hidden />
                Approve
              </Button>
              <Button variant="ghost" size="sm" onClick={() => void decide(row.id, "reject")}>
                <XCircle aria-hidden />
                Reject
              </Button>
            </>
          ) : null}
          {row.action === "screen.frame" && row.state === "done" ? (
            <Button variant="ghost" size="sm" onClick={() => setFrameHost(row.host)}>
              <Camera aria-hidden />
              View
            </Button>
          ) : null}
        </div>
      ),
    },
  ];

  const selectedHost = hosts.find((host) => host.host === form.host) ?? null;

  return (
    <section className="flex flex-col gap-5">
      <SectionHeader
        eyebrow="Respond"
        title="Remote actions"
        description="Deny-by-default, approved by a second person, sealed to the host's own key, and audited on both ends."
        icon={Wrench}
        actions={
          <Button variant="ghost" size="sm" onClick={() => setReloadKey((key) => key + 1)}>
            Refresh
          </Button>
        }
      />

      {error ? <p className="text-sm text-critical">{error}</p> : null}
      {notice ? <p className="text-sm text-ink-muted">{notice}</p> : null}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Awaiting approval" value={counts.pending} icon={ShieldCheck} tone={counts.pending > 0 ? "high" : "default"} />
        <Stat label="In flight" value={counts.approved} icon={Wrench} hint="approved or dispatched" />
        <Stat label="Completed" value={counts.done} icon={CheckCircle2} />
        <Stat label="Failed" value={counts.failed} icon={XCircle} tone={counts.failed > 0 ? "critical" : "default"} />
      </div>

      <Card>
        <CardHeader
          title="Queue an action"
          description="The host must have pushed an identity, and its actions.json must allow the action - the agent refuses anything else."
        />
        <div className="grid grid-cols-1 gap-3 p-4 md:grid-cols-5">
          <label className="flex flex-col gap-1 md:col-span-2">
            <span className="text-2xs uppercase tracking-wide text-ink-muted">Host</span>
            <select
              className="rounded-control border border-hairline bg-surface px-2 py-1.5 text-sm text-ink"
              value={form.host}
              onChange={(event) => setForm({ ...form, host: event.target.value })}
            >
              <option value="">Select a host…</option>
              {hosts.map((host) => (
                <option key={host.host} value={host.host}>
                  {host.host}
                  {host.stale ? " (stale)" : ""}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-2xs uppercase tracking-wide text-ink-muted">Action</span>
            <select
              className="rounded-control border border-hairline bg-surface px-2 py-1.5 text-sm text-ink"
              value={form.action}
              onChange={(event) => setForm({ ...form, action: event.target.value as ActionName })}
            >
              <option value="screen.frame">Capture screen frame</option>
              <option value="service.restart">Restart service</option>
              <option value="service.start">Start service</option>
              <option value="service.stop">Stop service</option>
              <option value="file.quarantine">Quarantine file</option>
            </select>
          </label>
          <label className="flex flex-col gap-1 md:col-span-2">
            <span className="text-2xs uppercase tracking-wide text-ink-muted">
              {form.action === "screen.frame" ? "Parameter (not used)" : form.action === "file.quarantine" ? "Absolute path" : "Unit name"}
            </span>
            <input
              className="rounded-control border border-hairline bg-surface px-2 py-1.5 text-sm text-ink disabled:opacity-50"
              value={form.param}
              disabled={form.action === "screen.frame"}
              placeholder={form.action === "file.quarantine" ? "/var/tmp/dropper.bin" : "nginx.service"}
              onChange={(event) => setForm({ ...form, param: event.target.value })}
            />
          </label>
          <label className="flex flex-col gap-1 md:col-span-4">
            <span className="text-2xs uppercase tracking-wide text-ink-muted">Note for the approver</span>
            <input
              className="rounded-control border border-hairline bg-surface px-2 py-1.5 text-sm text-ink"
              value={form.note}
              placeholder="Why this is needed (stored in the audit trail)"
              onChange={(event) => setForm({ ...form, note: event.target.value })}
            />
          </label>
          <div className="flex items-end md:col-span-1">
            <Button
              onClick={() => void submit()}
              disabled={!form.host || (form.action !== "screen.frame" && form.param.trim().length === 0)}
            >
              Queue
            </Button>
          </div>
        </div>
        {selectedHost ? (
          <p className="px-4 pb-4 text-2xs text-ink-muted">
            {selectedHost.host} · agent {sanitizeText(selectedHost.agentVersion ?? "?")}
            {selectedHost.stale ? " · not reporting" : " · live"} ·{" "}
            {Object.entries(selectedHost.capabilities ?? {})
              .filter(([, state]) => state !== "ok")
              .map(([domain, state]) => `${domain}:${state}`)
              .join(", ") || "all domains ok"}
          </p>
        ) : null}
      </Card>

      {loading && actions.length === 0 ? (
        <Skeleton className="h-40" />
      ) : actions.length === 0 ? (
        <EmptyState icon={Wrench} title="No actions yet" detail="Queue one above; it appears here pending approval, then travels sealed on the host's next push." />
      ) : (
        <Card>
          <CardHeader title="Action queue" description={`${actions.length} most recent`} />
          <Table label="Remote actions" columns={columns} rows={actions} rowKey={(row) => String(row.id)} />
        </Card>
      )}

      <Card>
        <CardHeader title="Audit trail" description="Requests, approvals, dispatches and host results - both ends." />
        {audit.length === 0 ? (
          <p className="p-4 text-sm text-ink-muted">Nothing recorded yet.</p>
        ) : (
          <ul className="flex flex-col divide-y divide-hairline/60">
            {audit.slice(0, 40).map((event) => (
              <li key={event.id} className="flex flex-wrap items-baseline gap-2 px-4 py-1.5 text-xs">
                <span className="font-mono text-2xs text-ink-muted">{when(event.at)}</span>
                <Badge tone="neutral">{sanitizeText(event.actor)}</Badge>
                <span className="text-ink">{sanitizeText(event.event)}</span>
                <span className="font-mono text-2xs text-ink-muted">
                  {sanitizeText(event.host)}
                  {event.action_id ? ` #${event.action_id}` : ""}
                </span>
                <span className="min-w-0 flex-1 truncate text-ink-muted">{sanitizeText(event.detail)}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>

      <Modal open={!!frameHost} onClose={() => setFrameHost(null)} title={frameHost ? `${frameHost} - screen frame` : ""} size="lg">
        {frameHost ? (
          <div className="flex flex-col gap-2">
            <p className="text-sm text-ink-muted">
              One frame, captured by the agent for an approved <span className="font-mono">screen.frame</span> action. It is not a
              live stream: every frame is a separate, audited request.
            </p>
            <img
              alt={`Screen frame captured on ${frameHost}`}
              className="w-full rounded-control border border-hairline"
              src={`/api/agent/assets/${encodeURIComponent(frameHost)}/screen?t=${Date.now()}`}
            />
          </div>
        ) : null}
      </Modal>
    </section>
  );
}
