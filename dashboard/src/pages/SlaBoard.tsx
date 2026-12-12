import { useEffect, useMemo, useState } from "react";
import { AlarmClock, CalendarClock, ChevronRight, Clock, RefreshCw, UserRound, Users } from "lucide-react";
import { api, ApiError } from "../api";
import { Badge, Button, Card, CardHeader, EmptyState, SectionHeader, Select, Skeleton, Stat, Table, type TableColumn } from "../components/ui";
import { SeverityBadge } from "../components/badges";
import { sanitizeText } from "../components/EvidenceDrawer";
import { ScopeControls, clearScopeKeys } from "../components/ScopeSelector";
import { serializeFilters, type ScopeFilters } from "../filters";
import { useScopeFilters } from "../useScopeFilters";

// SLA / ownership board (README roadmap). Answers "what has somebody promised
// to fix, by when, and what has no owner at all" from the treatment projection
// that Findings/Treatment already maintain.

type SlaBucket = "overdue" | "due_soon" | "scheduled" | "unscheduled";

type SlaRow = {
  reportId: number;
  hostId: number;
  hostname: string;
  checkId: string;
  title: string;
  severity: string;
  owner: string;
  dueDate: string | null;
  bucket: SlaBucket;
  daysUntil: number | null;
};

type SlaOwner = {
  owner: string;
  total: number;
  overdue: number;
  dueSoon: number;
  scheduled: number;
  unscheduled: number;
  criticals: number;
  worstOverdueDays: number | null;
};

type SlaBoard = {
  dueSoonDays: number;
  totals: {
    findings: number;
    open: number;
    considered: number;
    overdue: number;
    dueSoon: number;
    scheduled: number;
    unscheduled: number;
    unassigned: number;
  };
  owners: SlaOwner[];
  rows: SlaRow[];
  filter: { owner: string | null };
};

const BUCKET_LABEL: Record<SlaBucket, string> = {
  overdue: "Overdue",
  due_soon: "Due this week",
  scheduled: "Scheduled",
  unscheduled: "No due date",
};

const BUCKET_TONE: Record<SlaBucket, "critical" | "high" | "neutral" | "accent"> = {
  overdue: "critical",
  due_soon: "high",
  scheduled: "neutral",
  unscheduled: "accent",
};

function errorMessage(error: unknown): string {
  return error instanceof ApiError ? error.message : "Request failed. Please retry.";
}

function dueLabel(row: SlaRow): string {
  if (!row.dueDate) return "no due date";
  if (row.daysUntil === null) return row.dueDate;
  if (row.daysUntil < 0) return `${Math.abs(row.daysUntil)}d overdue`;
  if (row.daysUntil === 0) return "due today";
  return `in ${row.daysUntil}d`;
}

export function SlaBoard({ onOpenFinding }: { onOpenFinding?: (reportId: number, checkId: string) => void } = {}) {
  const { filters, toggle } = useScopeFilters();
  const [board, setBoard] = useState<SlaBoard | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [owner, setOwner] = useState<string>("");
  const [bucket, setBucket] = useState<SlaBucket | "all">("all");
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    const query = serializeFilters(filters);
    api
      .raw<SlaBoard>("GET", `/api/sla/board${query ? `?${query}` : ""}`)
      .then((response) => {
        if (!alive) return;
        setBoard(response);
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

  const rows = useMemo(() => {
    if (!board) return [];
    return board.rows.filter(
      (row) => (!owner || row.owner === owner) && (bucket === "all" || row.bucket === bucket),
    );
  }, [board, owner, bucket]);

  const columns: Array<TableColumn<SlaRow>> = [
    {
      key: "finding",
      header: "Finding",
      render: (row) => (
        <div className="flex flex-col gap-1">
          <span className="font-medium text-ink">{sanitizeText(row.title)}</span>
          <span className="font-mono text-2xs text-ink-muted">
            {sanitizeText(row.checkId)} · {sanitizeText(row.hostname)}
          </span>
        </div>
      ),
    },
    { key: "severity", header: "Severity", render: (row) => <SeverityBadge severity={row.severity} /> },
    { key: "owner", header: "Owner", render: (row) => <span className="text-ink">{sanitizeText(row.owner)}</span> },
    {
      key: "due",
      header: "Due",
      render: (row) => (
        <div className="flex flex-col gap-1">
          <Badge tone={BUCKET_TONE[row.bucket]}>{BUCKET_LABEL[row.bucket]}</Badge>
          <span className="text-2xs text-ink-muted">{dueLabel(row)}</span>
        </div>
      ),
    },
    {
      key: "open",
      header: "",
      render: (row) => (
        <Button
          variant="ghost"
          size="sm"
          onClick={() => onOpenFinding?.(row.reportId, row.checkId)}
          aria-label={`Open ${row.checkId}`}
        >
          Open
          <ChevronRight aria-hidden />
        </Button>
      ),
    },
  ];

  const ownerOptions = [
    { value: "", label: "All owners" },
    ...(board?.owners ?? []).map((entry) => ({
      value: entry.owner,
      label: `${entry.owner} (${entry.total})`,
    })),
  ];

  const bucketOptions: Array<{ value: string; label: string }> = [
    { value: "all", label: "All buckets" },
    ...(Object.keys(BUCKET_LABEL) as SlaBucket[]).map((key) => ({ value: key, label: BUCKET_LABEL[key] })),
  ];

  return (
    <section className="flex flex-col gap-5">
      <SectionHeader
        eyebrow="Operate"
        title="SLA & ownership"
        description="Outstanding commitments by owner and due date, derived from each finding's treatment."
        icon={CalendarClock}
        actions={
          <Button variant="ghost" size="sm" onClick={() => setReloadKey((key) => key + 1)}>
            <RefreshCw aria-hidden />
            Refresh
          </Button>
        }
      />

      <ScopeControls filters={filters as ScopeFilters} onToggle={toggle} onClearScope={() => clearScopeKeys(filters as ScopeFilters)} />

      {error ? <p className="text-sm text-critical">{error}</p> : null}

      {loading && !board ? (
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
          <Skeleton className="h-24" />
        </div>
      ) : board ? (
        <>
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat
              label="Overdue"
              value={board.totals.overdue}
              icon={AlarmClock}
              tone={board.totals.overdue > 0 ? "critical" : "default"}
              hint="past the promised date"
              onClick={() => setBucket("overdue")}
            />
            <Stat
              label={`Due within ${board.dueSoonDays}d`}
              value={board.totals.dueSoon}
              icon={Clock}
              tone={board.totals.dueSoon > 0 ? "high" : "default"}
              hint="coming up"
              onClick={() => setBucket("due_soon")}
            />
            <Stat
              label="No due date"
              value={board.totals.unscheduled}
              icon={CalendarClock}
              hint="commitment missing"
              onClick={() => setBucket("unscheduled")}
            />
            <Stat
              label="Unassigned"
              value={board.totals.unassigned}
              icon={Users}
              hint="nobody owns it"
              onClick={() => setOwner("unassigned")}
            />
          </div>

          <Card>
            <CardHeader
              title="Owners"
              description="Sorted by overdue work, then by critical count."
              actions={<Badge tone="neutral">{board.owners.length} owners</Badge>}
            />
            {board.owners.length === 0 ? (
              <EmptyState
                icon={UserRound}
                title="Nothing outstanding"
                detail="Every non-compliant finding in scope is treated, accepted, or has no owner yet - assign one from Treatment."
              />
            ) : (
              <div className="grid grid-cols-1 gap-3 p-4 md:grid-cols-2 xl:grid-cols-3">
                {board.owners.map((entry) => (
                  <button
                    key={entry.owner}
                    type="button"
                    onClick={() => setOwner(entry.owner)}
                    className={`flex flex-col gap-2 rounded-control border border-hairline bg-surface-raised p-3 text-left transition hover:border-accent/40 ${
                      owner === entry.owner ? "border-accent/60" : ""
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-medium text-ink">{sanitizeText(entry.owner)}</span>
                      <span className="text-2xs text-ink-muted">{entry.total} open</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {entry.overdue > 0 ? <Badge tone="critical">{entry.overdue} overdue</Badge> : null}
                      {entry.dueSoon > 0 ? <Badge tone="high">{entry.dueSoon} due soon</Badge> : null}
                      {entry.unscheduled > 0 ? <Badge tone="accent">{entry.unscheduled} unscheduled</Badge> : null}
                      {entry.criticals > 0 ? <Badge tone="critical">{entry.criticals} critical</Badge> : null}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </Card>

          <Card>
            <CardHeader
              title="Commitments"
              description={`${rows.length} of ${board.rows.length} outstanding findings`}
              actions={
                <div className="flex items-center gap-2">
                  <Select
                    aria-label="Filter by owner"
                    value={owner}
                    onChange={(value) => setOwner(value)}
                    options={ownerOptions}
                  />
                  <Select
                    aria-label="Filter by bucket"
                    value={bucket}
                    onChange={(value) => setBucket(value as SlaBucket | "all")}
                    options={bucketOptions}
                  />
                </div>
              }
            />
            {rows.length === 0 ? (
              <EmptyState icon={CalendarClock} title="No findings match" detail="Clear the owner or bucket filter." />
            ) : (
              <Table label="SLA commitments" columns={columns} rows={rows} rowKey={(row) => `${row.reportId}:${row.checkId}`} stickyHeader />
            )}
          </Card>
        </>
      ) : null}
    </section>
  );
}
