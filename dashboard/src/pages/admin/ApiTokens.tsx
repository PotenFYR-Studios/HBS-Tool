import { useEffect, useState } from "react";
import { Check, Copy, KeySquare, Plus, ShieldOff, TerminalSquare } from "lucide-react";
import { api, ApiError } from "../../api";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  Input,
  Modal,
  SectionHeader,
  Skeleton,
  Table,
  type TableColumn,
  useToast,
} from "../../components/ui";
import { sanitizeText } from "../../components/EvidenceDrawer";
import type { ApiTokenSummary, MintedApiToken } from "../../types";
import { AdminGate, useAdminRole, type AdminRole } from "./Users";

// API tokens for CI uploads (README roadmap). A token authenticates
// `POST /api/ingest` from a CI runner instead of a browser session, so the
// operator can scan on a schedule without handing out a login. The plaintext
// is shown exactly once, at creation; the server only stores its sha256.

function errorMessage(error: unknown): string {
  return error instanceof ApiError ? error.message : "Request failed. Please retry.";
}

function formatWhen(value: string | null): string {
  if (!value) return "-";
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return "-";
  return new Date(parsed).toLocaleString();
}

function stateOf(token: ApiTokenSummary): { label: string; tone: "compliant" | "high" | "critical" } {
  if (token.revokedAt) return { label: "Revoked", tone: "critical" };
  if (token.expired) return { label: "Expired", tone: "high" };
  return { label: "Active", tone: "compliant" };
}

function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const toast = useToast();
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      toast.error("Clipboard unavailable", { description: "Select the token text and copy it manually." });
    }
  };
  return (
    <Button variant="ghost" size="sm" onClick={copy} aria-label={label}>
      {copied ? <Check aria-hidden /> : <Copy aria-hidden />}
      {copied ? "Copied" : label}
    </Button>
  );
}

export function ApiTokens({ role: providedRole }: { role?: AdminRole | null } = {}) {
  const { role, loading: roleLoading, error: roleError } = useAdminRole(providedRole);
  const [tokens, setTokens] = useState<ApiTokenSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [expiresAt, setExpiresAt] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [minted, setMinted] = useState<MintedApiToken | null>(null);
  const [revoking, setRevoking] = useState<ApiTokenSummary | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const toast = useToast();

  useEffect(() => {
    if (role !== "super_admin") return;
    let alive = true;
    setLoading(true);
    api
      .listApiTokens()
      .then((response) => {
        if (!alive) return;
        setTokens(Array.isArray(response.tokens) ? response.tokens : []);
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
  }, [role, reloadKey]);

  const create = async () => {
    if (!name.trim()) return;
    setSubmitting(true);
    try {
      const created = await api.createApiToken({
        name: name.trim(),
        expiresAt: expiresAt ? new Date(expiresAt).toISOString() : undefined,
      });
      setMinted(created);
      setCreating(false);
      setName("");
      setExpiresAt("");
      setReloadKey((key) => key + 1);
      toast.success("API token created", { description: "Copy it now - it is never shown again." });
    } catch (err) {
      toast.error("Could not create API token", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const revoke = async () => {
    if (!revoking) return;
    const target = revoking;
    setRevoking(null);
    try {
      await api.revokeApiToken(target.id);
      toast.success("API token revoked", { description: sanitizeText(target.name) });
      setReloadKey((key) => key + 1);
    } catch (err) {
      toast.error("Could not revoke API token", { description: errorMessage(err) });
    }
  };

  const columns: Array<TableColumn<ApiTokenSummary>> = [
    {
      key: "name",
      header: "Token",
      render: (token) => (
        <div className="flex flex-col gap-1">
          <span className="font-medium text-ink">{sanitizeText(token.name)}</span>
          <span className="font-mono text-2xs text-ink-muted">
            {token.prefix ? `${sanitizeText(token.prefix)}...` : "prefix unavailable"}
          </span>
        </div>
      ),
    },
    { key: "scope", header: "Scope", render: (token) => <Badge tone="neutral">{sanitizeText(token.scope)}</Badge> },
    {
      key: "lastUsedAt",
      header: "Last used",
      render: (token) => <span className="text-ink-muted">{token.lastUsedAt ? formatWhen(token.lastUsedAt) : "never"}</span>,
    },
    { key: "createdAt", header: "Created", render: (token) => <span className="text-ink-muted">{formatWhen(token.createdAt)}</span> },
    {
      key: "expiresAt",
      header: "Expires",
      render: (token) => <span className="text-ink-muted">{token.expiresAt ? formatWhen(token.expiresAt) : "no expiry"}</span>,
    },
    {
      key: "state",
      header: "Status",
      render: (token) => {
        const state = stateOf(token);
        return <Badge tone={state.tone}>{state.label}</Badge>;
      },
    },
    {
      key: "actions",
      header: "",
      render: (token) => (
        <Button
          variant="ghost"
          size="sm"
          disabled={!!token.revokedAt}
          onClick={() => setRevoking(token)}
          aria-label={`Revoke ${token.name}`}
        >
          <ShieldOff aria-hidden />
          Revoke
        </Button>
      ),
    },
  ];

  return (
    <AdminGate role={role} loading={roleLoading} error={roleError} allow={["super_admin"]}>
      <section className="flex flex-col gap-5">
        <SectionHeader
          eyebrow="Admin"
          title="API tokens"
          description="Long-lived tokens for CI runners that push sealed reports to /api/ingest."
          icon={KeySquare}
          actions={
            <Button onClick={() => setCreating(true)}>
              <Plus aria-hidden />
              New token
            </Button>
          }
        />

        {minted ? (
          <Card>
            <CardHeader
              title="Copy this token now"
              description="Only its hash is stored. Anyone holding it can upload reports."
              actions={<CopyButton value={minted.token} />}
            />
            <div className="flex flex-col gap-3 p-4">
              <code className="break-all rounded-control border border-hairline-strong bg-surface-sunken px-3 py-2 font-mono text-2xs text-ink">
                {minted.token}
              </code>
              <div className="flex flex-wrap items-center gap-2 text-2xs text-ink-muted">
                <TerminalSquare aria-hidden className="size-4" />
                <span>Use it as</span>
                <code className="rounded bg-surface-sunken px-1.5 py-0.5 font-mono">
                  Authorization: Bearer {minted.prefix}...
                </code>
              </div>
              <div>
                <Button variant="ghost" size="sm" onClick={() => setMinted(null)}>
                  Dismiss
                </Button>
              </div>
            </div>
          </Card>
        ) : null}

        {error ? <p className="text-sm text-critical">{error}</p> : null}

        <Card>
          <CardHeader title="Issued tokens" description="Revoking is immediate; a revoked token stops authenticating CI pushes." />
          {loading ? (
            <div className="flex flex-col gap-2 p-4">
              <Skeleton className="h-8" />
              <Skeleton className="h-8" />
              <Skeleton className="h-8" />
            </div>
          ) : tokens.length === 0 ? (
            <EmptyState
              icon={KeySquare}
              title="No API tokens yet"
              detail="Create one for your CI runner, then set it as a repository secret."
            />
          ) : (
            <Table label="API tokens" columns={columns} rows={tokens} rowKey={(row) => String(row.id)} stickyHeader />
          )}
        </Card>

        <Modal open={creating} onClose={() => setCreating(false)} title="New API token" footer={
          <>
            <Button variant="ghost" onClick={() => setCreating(false)}>
              Cancel
            </Button>
            <Button onClick={create} disabled={!name.trim() || submitting}>
              {submitting ? "Creating..." : "Create token"}
            </Button>
          </>
        }>
          <div className="flex flex-col gap-3">
            <Input
              label="Name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder="gitlab-ci / nightly-scan"
              autoFocus
            />
            <Input
              label="Expires (optional)"
              type="date"
              value={expiresAt}
              onChange={(event) => setExpiresAt(event.target.value)}
            />
          </div>
        </Modal>

        <Modal
          open={!!revoking}
          onClose={() => setRevoking(null)}
          title="Revoke API token"
          footer={
            <>
              <Button variant="ghost" onClick={() => setRevoking(null)}>
                Cancel
              </Button>
              <Button variant="danger" onClick={revoke}>
                Revoke token
              </Button>
            </>
          }
        >
          <p className="text-sm text-ink-muted">
            Any CI job using <span className="font-medium text-ink">{sanitizeText(revoking?.name ?? "")}</span> will start
            failing with <code className="font-mono">INVALID_PUSH_TOKEN</code>.
          </p>
        </Modal>
      </section>
    </AdminGate>
  );
}
