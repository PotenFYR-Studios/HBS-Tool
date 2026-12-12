import { describe, expect, it } from "bun:test";
import { Hono } from "hono";
import type { Database } from "bun:sqlite";
import { openDb, runMigrations } from "./db";
import { requireRole, type UserRole } from "./auth";
import { ATTACK_MAPPINGS, TECHNIQUES, isMapped, techniquesForCheck } from "./attack-map";
import { buildAttackCoverage, registerAttackRoutes } from "./attack";
import { registerReportRoutes } from "./reports";

type Observed = { checkId: string; title: string; status: string; severity: string; hostId: number };

function observed(overrides: Partial<Observed> = {}): Observed {
  return { checkId: "LIN-SSH-001", title: "SSH root login", status: "Compliant", severity: "High", hostId: 1, ...overrides };
}

describe("attack mapping table", () => {
  it("only references techniques that exist and are not duplicated", () => {
    const ids = TECHNIQUES.map((technique) => technique.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const mapping of ATTACK_MAPPINGS) {
      for (const technique of mapping.techniques) expect(ids).toContain(technique);
    }
  });

  it("resolves exact ids, families, and the union of both", () => {
    expect(techniquesForCheck("LIN-SSH-003")).toEqual(["T1021.004"]);
    // Family + specific entry combine.
    expect(techniquesForCheck("LIN-SSH-001").sort()).toEqual(["T1021.004", "T1078.003"]);
    expect(techniquesForCheck("GEN-INV-001")).toEqual([]);
    expect(isMapped("GEN-INV-001")).toBe(false);
  });

  it("does not let a family prefix swallow a different family", () => {
    expect(techniquesForCheck("LIN-SSHX-001")).toEqual([]);
    expect(techniquesForCheck("WIN-UR-016")).toEqual(["T1134"]);
  });

  it("maps the threat-heavy families to real techniques", () => {
    expect(techniquesForCheck("LIN-TH-019")).toEqual(["T1098.004"]);
    expect(techniquesForCheck("WIN-TH-011").sort()).toEqual(["T1021.002", "T1047"]);
    expect(techniquesForCheck("WIN-EVT-002")).toEqual(["T1070.001"]);
  });
});

describe("coverage aggregation", () => {
  it("marks a technique failing when any mapped check is non-compliant", () => {
    const coverage = buildAttackCoverage([
      observed({ status: "NonCompliant", severity: "High" }),
      observed({ checkId: "LIN-SSH-003", status: "Compliant", hostId: 2 }),
    ]);
    const ssh = coverage.tactics
      .flatMap((group) => group.techniques)
      .find((technique) => technique.id === "T1021.004");
    expect(ssh).toMatchObject({ status: "partial", nonCompliant: 1, compliant: 1, hosts: 2, worstSeverity: "High" });
    expect(ssh?.checks).toEqual(["LIN-SSH-001", "LIN-SSH-003"]);
  });

  it("reports unobserved techniques honestly instead of claiming coverage", () => {
    const coverage = buildAttackCoverage([observed({ checkId: "LIN-SSH-003" })]);
    expect(coverage.totals.observedChecks).toBe(1);
    expect(coverage.totals.unobserved).toBeGreaterThan(0);
    const lsass = coverage.tactics
      .flatMap((group) => group.techniques)
      .find((technique) => technique.id === "T1003.001");
    expect(lsass?.status).toBe("unobserved");
    expect(lsass?.checks).toEqual([]);
  });

  it("keeps unmapped checks visible with their counts", () => {
    const coverage = buildAttackCoverage([
      observed({ checkId: "GEN-INV-001", title: "Listening ports", status: "Compliant" }),
      observed({ checkId: "GEN-INV-001", title: "Listening ports", status: "NonCompliant", hostId: 2 }),
    ]);
    expect(coverage.totals.unmappedObservedChecks).toBe(1);
    expect(coverage.unmapped).toEqual([
      { checkId: "GEN-INV-001", title: "Listening ports", status: "NonCompliant", count: 2, hosts: 2 },
    ]);
  });

  it("assigns each technique to every tactic it belongs to", () => {
    const coverage = buildAttackCoverage([]);
    const valid = coverage.tactics.flatMap((group) => group.techniques.map((technique) => technique.id));
    expect(new Set(valid).size).toBe(TECHNIQUES.length);
    const validAccounts = coverage.tactics.filter((group) =>
      group.techniques.some((technique) => technique.id === "T1078"),
    );
    expect(validAccounts.map((group) => group.tactic).sort()).toEqual([
      "defense-evasion",
      "initial-access",
      "persistence",
      "privilege-escalation",
    ]);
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
      { id: "LIN-SSH-001", title: "Root login", status: "NonCompliant", severity: "High", category: "SSH" },
      { id: "LIN-AU-001", title: "auditd enabled", status: "Compliant", severity: "Medium", category: "Audit" },
      { id: "GEN-INV-001", title: "Listening ports", status: "Compliant", severity: "Informational", category: "Inventory" },
    ],
    summary: { compliant: 2, nonCompliant: 1, notApplicable: 0, error: 0, degraded: 0, informational: 0 },
    selfAudit: { commands: [], filesRead: [] },
  };
  db.query(
    `INSERT INTO reports (id, issuance_id, host_id, location_id, campaign_id, extractor_id, scan_id,
        report_json, score, coverage, summary_json, received_at)
     VALUES (1, 'iss-1', 1, 1, 1, 'ext-1', 'scan-1', ?, 40, 100, '{}', '2026-03-10T08:00:00.000Z')`,
  ).run(JSON.stringify(report));
}

function app(db: Database) {
  const a = new Hono();
  a.use("*", async (c, next) => {
    (c as any).set("user", { id: 1, username: "viewer1", role: "viewer" });
    await next();
  });
  registerReportRoutes(a, db, { requireRole: (...roles: string[]) => requireRole(...(roles as UserRole[])) as any });
  registerAttackRoutes(a, db, { requireRole: (...roles: string[]) => requireRole(...(roles as UserRole[])) as any });
  return a;
}

describe("GET /api/attack/coverage", () => {
  it("aggregates observed coverage from the scoped reports", async () => {
    const db = openDb(":memory:");
    runMigrations(db);
    seed(db);
    const response = await app(db).request("/api/attack/coverage?campaignId=1");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      totals: Record<string, number>;
      tactics: Array<{ techniques: Array<{ id: string; status: string; checks: string[] }> }>;
      unmapped: Array<{ checkId: string }>;
    };
    expect(body.totals).toMatchObject({ techniques: TECHNIQUES.length, observedChecks: 3, unmappedObservedChecks: 1 });
    const ssh = body.tactics.flatMap((group) => group.techniques).find((technique) => technique.id === "T1021.004");
    expect(ssh).toMatchObject({ status: "failing", checks: ["LIN-SSH-001"] });
    const audit = body.tactics.flatMap((group) => group.techniques).find((technique) => technique.id === "T1562.006");
    expect(audit).toMatchObject({ status: "covered", checks: ["LIN-AU-001"] });
    expect(body.unmapped.map((entry) => entry.checkId)).toEqual(["GEN-INV-001"]);
    db.close();
  });

  it("exposes the mapping so a technique can be explained", async () => {
    const db = openDb(":memory:");
    runMigrations(db);
    seed(db);
    const response = await app(db).request("/api/attack/mapping");
    const body = (await response.json()) as {
      techniques: Array<{ id: string }>;
      mappings: Array<{ match: string; techniques: string[] }>;
    };
    expect(body.techniques.length).toBe(TECHNIQUES.length);
    expect(body.mappings.find((mapping) => mapping.match === "LIN-TH-019")).toEqual({
      match: "LIN-TH-019",
      techniques: ["T1098.004"],
    });
    db.close();
  });
});
