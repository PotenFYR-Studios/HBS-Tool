import type { Database } from "bun:sqlite";
import type { Hono, MiddlewareHandler } from "hono";
import { parseRequestQuery, collectScope } from "./reports";

// SLA / ownership board (README roadmap).
//
// Treatment already stores an assignee and a due date per finding, but nothing
// turned those into an operational view: which commitments are overdue, which
// are due this week, and which findings have no owner at all. This endpoint
// derives that from the same scoped finding set every other read endpoint uses
// (`collectScope`), so the board always matches Findings/Treatment.
//
// A finding counts toward the board while it is NonCompliant and its treatment
// state is still `open`. Accepted risk, false positives and remediated findings
// are resolved commitments, not outstanding ones.

export const SLA_DUE_SOON_DAYS = 7;
const DAY_MS = 24 * 60 * 60 * 1000;

export type SlaBucket = "overdue" | "due_soon" | "scheduled" | "unscheduled";
export const SLA_BUCKET_ORDER: SlaBucket[] = ["overdue", "due_soon", "scheduled", "unscheduled"];

export type SlaFinding = {
  reportId: number;
  hostId: number;
  hostname: string;
  checkId: string;
  title: string;
  severity: string;
  status: string;
  treatment: string;
  treatmentAssignee: string | null;
  treatmentDueDate: string | null;
  links?: unknown;
};

export type SlaRow = {
  reportId: number;
  hostId: number;
  hostname: string;
  checkId: string;
  title: string;
  severity: string;
  owner: string;
  dueDate: string | null;
  bucket: SlaBucket;
  /** Whole days until the due date; negative = overdue. Null when unscheduled. */
  daysUntil: number | null;
  links?: unknown;
};

const SEVERITY_RANK: Record<string, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Informational: 4,
};

/** UTC-midnight day index so DST and clock time cannot shift a due date. */
function dayIndex(ms: number): number {
  return Math.floor(ms / DAY_MS);
}

function parseDueDate(value: string | null | undefined): number | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  // Accept `YYYY-MM-DD` (what the UI sends) and full ISO timestamps.
  const iso = /^\d{4}-\d{2}-\d{2}$/.test(trimmed) ? `${trimmed}T00:00:00.000Z` : trimmed;
  const parsed = Date.parse(iso);
  return Number.isFinite(parsed) ? parsed : null;
}

/**
 * Bucket a due date. Unparseable or missing due dates are `unscheduled`:
 * the finding still needs an owner decision, so it belongs on the board.
 */
export function bucketFor(
  dueDate: string | null | undefined,
  now: number = Date.now(),
  dueSoonDays: number = SLA_DUE_SOON_DAYS,
): { bucket: SlaBucket; daysUntil: number | null } {
  const due = parseDueDate(dueDate);
  if (due === null) return { bucket: "unscheduled", daysUntil: null };
  const daysUntil = dayIndex(due) - dayIndex(now);
  if (daysUntil < 0) return { bucket: "overdue", daysUntil };
  if (daysUntil <= dueSoonDays) return { bucket: "due_soon", daysUntil };
  return { bucket: "scheduled", daysUntil };
}

export type SlaOwner = {
  owner: string;
  total: number;
  overdue: number;
  dueSoon: number;
  scheduled: number;
  unscheduled: number;
  criticals: number;
  /** Most-negative daysUntil on this owner's overdue findings (null if none). */
  worstOverdueDays: number | null;
};

export type SlaBoard = {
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
};

export function buildSlaBoard(
  findings: readonly SlaFinding[],
  options: { now?: number; dueSoonDays?: number } = {},
): SlaBoard {
  const now = options.now ?? Date.now();
  const dueSoonDays = options.dueSoonDays ?? SLA_DUE_SOON_DAYS;
  const rows: SlaRow[] = [];
  let open = 0;

  for (const finding of findings) {
    if (finding.status !== "NonCompliant") continue;
    if (finding.treatment && finding.treatment !== "open") continue;
    open += 1;
    const { bucket, daysUntil } = bucketFor(finding.treatmentDueDate, now, dueSoonDays);
    const owner = (finding.treatmentAssignee ?? "").trim() || "unassigned";
    rows.push({
      reportId: finding.reportId,
      hostId: finding.hostId,
      hostname: finding.hostname,
      checkId: finding.checkId,
      title: finding.title,
      severity: finding.severity,
      owner,
      dueDate: finding.treatmentDueDate,
      bucket,
      daysUntil,
      links: finding.links,
    });
  }

  rows.sort((a, b) => {
    const bucket = SLA_BUCKET_ORDER.indexOf(a.bucket) - SLA_BUCKET_ORDER.indexOf(b.bucket);
    if (bucket !== 0) return bucket;
    const severity = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
    if (severity !== 0) return severity;
    const days = (a.daysUntil ?? Number.MAX_SAFE_INTEGER) - (b.daysUntil ?? Number.MAX_SAFE_INTEGER);
    if (days !== 0) return days;
    return a.checkId.localeCompare(b.checkId);
  });

  // Owners are grouped case-insensitively; the first spelling seen is shown.
  const owners = new Map<string, SlaOwner & { display: string }>();
  for (const row of rows) {
    const key = row.owner.toLowerCase();
    const entry =
      owners.get(key) ??
      ({
        owner: row.owner,
        display: row.owner,
        total: 0,
        overdue: 0,
        dueSoon: 0,
        scheduled: 0,
        unscheduled: 0,
        criticals: 0,
        worstOverdueDays: null,
      } satisfies SlaOwner & { display: string });
    entry.total += 1;
    if (row.bucket === "overdue") entry.overdue += 1;
    if (row.bucket === "due_soon") entry.dueSoon += 1;
    if (row.bucket === "scheduled") entry.scheduled += 1;
    if (row.bucket === "unscheduled") entry.unscheduled += 1;
    if (row.severity === "Critical") entry.criticals += 1;
    if (row.bucket === "overdue" && row.daysUntil !== null) {
      entry.worstOverdueDays =
        entry.worstOverdueDays === null ? row.daysUntil : Math.min(entry.worstOverdueDays, row.daysUntil);
    }
    owners.set(key, entry);
  }

  const ownerList: SlaOwner[] = [...owners.values()]
    .map(({ display, ...rest }) => ({ ...rest, owner: display }))
    .sort(
      (a, b) =>
        b.overdue - a.overdue ||
        b.criticals - a.criticals ||
        b.total - a.total ||
        a.owner.localeCompare(b.owner),
    );

  return {
    dueSoonDays,
    totals: {
      findings: findings.length,
      open,
      considered: rows.length,
      overdue: rows.filter((row) => row.bucket === "overdue").length,
      dueSoon: rows.filter((row) => row.bucket === "due_soon").length,
      scheduled: rows.filter((row) => row.bucket === "scheduled").length,
      unscheduled: rows.filter((row) => row.bucket === "unscheduled").length,
      unassigned: rows.filter((row) => row.owner === "unassigned").length,
    },
    owners: ownerList,
    rows,
  };
}

export type SlaAuth = { requireRole: (...roles: string[]) => MiddlewareHandler };

export function registerSlaRoutes(app: Hono<any>, db: Database, auth: SlaAuth): void {
  const read = auth.requireRole("super_admin", "auditor", "viewer");

  app.get("/api/sla/board", read, (c) => {
    const parsed = parseRequestQuery(c);
    if (!parsed.ok) return parsed.response;
    const scoped = collectScope(db, parsed.query);
    const owner = c.req.query("owner");
    const board = buildSlaBoard(scoped.findings, { dueSoonDays: SLA_DUE_SOON_DAYS });
    const rows = owner
      ? board.rows.filter((row) => row.owner.toLowerCase() === owner.trim().toLowerCase())
      : board.rows;
    return c.json({
      ...board,
      rows,
      totals: { ...board.totals, considered: rows.length },
      filter: { owner: owner ?? null },
    });
  });
}
