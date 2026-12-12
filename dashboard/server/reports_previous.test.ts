import { describe, expect, it } from "bun:test";
import { Hono } from "hono";
import type { Database } from "bun:sqlite";
import { openDb, runMigrations } from "./db";
import { requireRole, type UserRole } from "./auth";
import { registerReportRoutes } from "./reports";

// `GET /api/reports/:id/previous` backs the Compare deep link: the client knows
// one report id and needs the scan before it for the same host.

function seed(db: Database): void {
  db.query("INSERT INTO campaigns (id,name,status,tags,created_at,updated_at) VALUES (1,'Acme','active','[]','2026-01-01','2026-01-01')").run();
  db.query("INSERT INTO locations (id,campaign_id,name,tags,created_at,updated_at) VALUES (1,1,'HQ','[]','2026-01-01','2026-01-01')").run();
  db.query(`INSERT INTO issuances (id,extractor_id,campaign_id,location_id,key_id,created_at)
            VALUES ('iss-1','ext-1',1,1,'1','2026-01-01')`).run();
  db.query(`INSERT INTO hosts (id,machine_id,hostname,platform,os,arch,first_seen_at,last_seen_at)
            VALUES (1,'m-1','web-01','linux','Debian 12','x86_64','2026-01-01','2026-03-01')`).run();
  db.query(`INSERT INTO hosts (id,machine_id,hostname,platform,os,arch,first_seen_at,last_seen_at)
            VALUES (2,'m-2','db-01','linux','Debian 12','x86_64','2026-01-01','2026-03-01')`).run();

  const doc = (id: string) =>
    JSON.stringify({
      schemaVersion: 1,
      scan: { extractorVersion: "0.1.0", machineId: "m", hostname: "h", platform: "linux" },
      metadata: {},
      results: [{ id, title: "t", status: "Compliant", severity: "Low", category: "Test" }],
      summary: { compliant: 1, nonCompliant: 0, notApplicable: 0, error: 0, degraded: 0, informational: 0 },
      selfAudit: { commands: [], filesRead: [] },
    });

  const insert = db.query(
    `INSERT INTO reports (id,issuance_id,host_id,location_id,campaign_id,extractor_id,scan_id,report_json,score,coverage,summary_json,received_at)
     VALUES (?, 'iss-1', ?, 1, 1, 'ext-1', ?, ?, 100, 100, '{}', ?)`,
  );
  insert.run(1, 1, "scan-1", doc("LIN-SSH-001"), "2026-03-01T00:00:00.000Z");
  insert.run(2, 1, "scan-2", doc("LIN-SSH-001"), "2026-03-05T00:00:00.000Z");
  insert.run(3, 1, "scan-3", doc("LIN-SSH-001"), "2026-03-09T00:00:00.000Z");
  insert.run(4, 2, "scan-4", doc("LIN-SSH-001"), "2026-03-09T00:00:00.000Z");
}

function app(db: Database) {
  const a = new Hono();
  a.use("*", async (c, next) => {
    (c as any).set("user", { id: 1, username: "viewer1", role: "viewer" });
    await next();
  });
  registerReportRoutes(a, db, { requireRole: (...roles: string[]) => requireRole(...(roles as UserRole[])) as any });
  return a;
}

describe("GET /api/reports/:id/previous", () => {
  it("returns the scan before this one for the same host", async () => {
    const db = openDb(":memory:");
    runMigrations(db);
    seed(db);
    const response = await app(db).request("/api/reports/3/previous");
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      reportId: 3,
      hostId: 1,
      previousReportId: 2,
    });
    db.close();
  });

  it("is null for the oldest scan of a host, and never crosses hosts", async () => {
    const db = openDb(":memory:");
    runMigrations(db);
    seed(db);
    const oldest = await app(db).request("/api/reports/1/previous");
    expect(await oldest.json()).toMatchObject({ previousReportId: null });
    // Report 4 is the only one for host 2, even though it shares a timestamp.
    const otherHost = await app(db).request("/api/reports/4/previous");
    expect(await otherHost.json()).toMatchObject({ hostId: 2, previousReportId: null });
    db.close();
  });

  it("404s for an unknown report", async () => {
    const db = openDb(":memory:");
    runMigrations(db);
    seed(db);
    const response = await app(db).request("/api/reports/999/previous");
    expect(response.status).toBe(404);
    db.close();
  });
});
