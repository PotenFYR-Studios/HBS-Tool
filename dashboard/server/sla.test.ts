import { describe, expect, it } from "bun:test";
import { Hono } from "hono";
import type { Database } from "bun:sqlite";
import { openDb, runMigrations } from "./db";
import { requireRole, type UserRole } from "./auth";
import { registerSlaRoutes, bucketFor, buildSlaBoard, type SlaFinding } from "./sla";
import { registerReportRoutes } from "./reports";

const DAY = 24 * 60 * 60 * 1000;
// 2026-03-10T12:00:00Z
const NOW = Date.parse("2026-03-10T12:00:00.000Z");

function finding(overrides: Partial<SlaFinding> = {}): SlaFinding {
  return {
    reportId: 1,
    hostId: 1,
    hostname: "web-01",
    checkId: "LIN-SSH-001",
    title: "SSH root login",
    severity: "High",
    status: "NonCompliant",
    treatment: "open",
    treatmentAssignee: null,
    treatmentDueDate: null,
    ...overrides,
  };
}

describe("SLA buckets", () => {
  it("classifies overdue, due soon, scheduled and unscheduled", () => {
    expect(bucketFor("2026-03-09", NOW).bucket).toBe("overdue");
    expect(bucketFor("2026-03-10", NOW).bucket).toBe("due_soon");
    expect(bucketFor("2026-03-17", NOW).bucket).toBe("due_soon");
    expect(bucketFor("2026-03-18", NOW).bucket).toBe("scheduled");
    expect(bucketFor(null, NOW)).toEqual({ bucket: "unscheduled", daysUntil: null });
    expect(bucketFor("", NOW).bucket).toBe("unscheduled");
    expect(bucketFor("not-a-date", NOW).bucket).toBe("unscheduled");
  });

  it("reports whole days, counting today as zero", () => {
    expect(bucketFor("2026-03-10", NOW).daysUntil).toBe(0);
    expect(bucketFor("2026-03-08", NOW).daysUntil).toBe(-2);
    expect(bucketFor("2026-03-20", NOW).daysUntil).toBe(10);
  });

  it("accepts full ISO timestamps as well as dates", () => {
    expect(bucketFor("2026-03-01T23:30:00.000Z", NOW)).toEqual({ bucket: "overdue", daysUntil: -9 });
  });
});

describe("SLA board derivation", () => {
  it("counts only NonCompliant, still-open findings", () => {
    const board = buildSlaBoard(
      [
        finding({ checkId: "A", status: "NonCompliant" }),
        finding({ checkId: "B", status: "Compliant" }),
        finding({ checkId: "C", status: "NonCompliant", treatment: "accepted_risk" }),
        finding({ checkId: "D", status: "NonCompliant", treatment: "remediated" }),
        finding({ checkId: "E", status: "DegradedPartial" }),
      ],
      { now: NOW },
    );
    expect(board.rows.map((row) => row.checkId)).toEqual(["A"]);
    expect(board.totals).toMatchObject({ findings: 5, open: 1, considered: 1, unscheduled: 1 });
  });

  it("sorts overdue first, then by severity and days overdue", () => {
    const board = buildSlaBoard(
      [
        finding({ checkId: "late-low", severity: "Low", treatmentDueDate: "2026-03-01" }),
        finding({ checkId: "late-critical", severity: "Critical", treatmentDueDate: "2026-03-09" }),
        finding({ checkId: "soon", treatmentDueDate: "2026-03-12" }),
        finding({ checkId: "later", treatmentDueDate: "2026-04-30" }),
        finding({ checkId: "none" }),
      ],
      { now: NOW },
    );
    expect(board.rows.map((row) => row.checkId)).toEqual(["late-critical", "late-low", "soon", "later", "none"]);
  });

  it("groups owners case-insensitively and keeps unassigned separate", () => {
    const board = buildSlaBoard(
      [
        finding({ checkId: "A", treatmentAssignee: "Dana" }),
        finding({ checkId: "B", treatmentAssignee: "dana", treatmentDueDate: "2026-03-01" }),
        finding({ checkId: "C", treatmentAssignee: "  " }),
        finding({ checkId: "D", treatmentAssignee: null }),
        finding({ checkId: "E", treatmentAssignee: "Ari" }),
      ],
      { now: NOW },
    );
    const dana = board.owners.find((owner) => owner.owner.toLowerCase() === "dana");
    expect(dana).toMatchObject({ total: 2, overdue: 1, worstOverdueDays: -9 });
    expect(board.totals.unassigned).toBe(2);
    expect(board.owners[0]?.owner.toLowerCase()).toBe("dana");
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
     VALUES (1, 'm-1', 'web-01', 'linux', 'Debian 12', 'x86_64', '2026-01-01', '2026-03-01')`,
  ).run();
  db.query(
    `INSERT INTO host_locations (host_id, location_id, first_seen_at, last_seen_at)
     VALUES (1, 1, '2026-01-01', '2026-03-01')`,
  ).run();
  const report = {
    schemaVersion: 1,
    scan: { extractorVersion: "0.1.0", machineId: "m-1", hostname: "web-01", platform: "linux" },
    metadata: {},
    results: [
      { id: "LIN-SSH-001", title: "SSH root login", status: "NonCompliant", severity: "Critical", category: "SSH" },
      { id: "LIN-SSH-002", title: "SSH protocol", status: "NonCompliant", severity: "Low", category: "SSH" },
    ],
    summary: { compliant: 0, nonCompliant: 2, notApplicable: 0, error: 0, degraded: 0, informational: 0 },
    selfAudit: { commands: [], filesRead: [] },
  };
  db.query(
    `INSERT INTO reports (id, issuance_id, host_id, location_id, campaign_id, extractor_id, scan_id,
        report_json, score, coverage, summary_json, received_at)
     VALUES (1, 'iss-1', 1, 1, 1, 'ext-1', 'scan-1', ?, 40, 100, '{}', '2026-03-10T08:00:00.000Z')`,
  ).run(JSON.stringify(report));
  db.query(
    `INSERT INTO finding_states (report_id, check_id, state, assignee, due_date, updated_at)
     VALUES (1, 'LIN-SSH-001', 'open', 'Dana', '2026-03-01', '2026-03-10T08:00:00.000Z')`,
  ).run();
  db.query(
    `INSERT INTO finding_states (report_id, check_id, state, assignee, due_date, updated_at)
     VALUES (1, 'LIN-SSH-002', 'open', NULL, NULL, '2026-03-10T08:00:00.000Z')`,
  ).run();
}

function app(db: Database) {
  const a = new Hono();
  a.use("*", async (c, next) => {
    (c as any).set("user", { id: 1, username: "auditor1", role: "auditor" });
    await next();
  });
  registerReportRoutes(a, db, { requireRole: (...roles: string[]) => requireRole(...(roles as UserRole[])) as any });
  registerSlaRoutes(a, db, { requireRole: (...roles: string[]) => requireRole(...(roles as UserRole[])) as any });
  return a;
}

describe("GET /api/sla/board", () => {
  it("returns bucketed, owner-grouped commitments for the scoped findings", async () => {
    const db = openDb(":memory:");
    runMigrations(db);
    seed(db);
    const response = await app(db).request("/api/sla/board?campaignId=1");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      totals: Record<string, number>;
      owners: Array<{ owner: string; overdue: number; total: number }>;
      rows: Array<{ checkId: string; bucket: string; owner: string }>;
    };
    expect(body.totals).toMatchObject({ considered: 2, overdue: 1, unscheduled: 1, unassigned: 1 });
    expect(body.owners).toEqual([
      expect.objectContaining({ owner: "Dana", overdue: 1, total: 1 }),
      expect.objectContaining({ owner: "unassigned", overdue: 0, total: 1 }),
    ]);
    expect(body.rows.map((row) => [row.checkId, row.bucket])).toEqual([
      ["LIN-SSH-001", "overdue"],
      ["LIN-SSH-002", "unscheduled"],
    ]);
    db.close();
  });

  it("filters by owner without losing the rest of the board", async () => {
    const db = openDb(":memory:");
    runMigrations(db);
    seed(db);
    const response = await app(db).request("/api/sla/board?campaignId=1&owner=dana");
    const body = (await response.json()) as {
      rows: Array<{ checkId: string }>;
      owners: unknown[];
      filter: { owner: string };
    };
    expect(body.rows.map((row) => row.checkId)).toEqual(["LIN-SSH-001"]);
    expect(body.owners).toHaveLength(2);
    expect(body.filter.owner).toBe("dana");
    db.close();
  });
});

describe("due-date boundaries", () => {
  it("uses the configured due-soon window", () => {
    const due = new Date(NOW + 30 * DAY).toISOString().slice(0, 10);
    expect(bucketFor(due, NOW, 7).bucket).toBe("scheduled");
    expect(bucketFor(due, NOW, 45).bucket).toBe("due_soon");
  });
});
