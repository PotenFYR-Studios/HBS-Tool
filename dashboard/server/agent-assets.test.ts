import { describe, expect, it } from "bun:test";
import { Hono } from "hono";
import type { MiddlewareHandler } from "hono";
import { openDb, runMigrations } from "./db";
import { mintApiToken, revokeApiToken } from "./api-tokens";
import { generateSealKeypair, parseSealKey, resetSealKeyCache, sealEnvelope } from "./seal";
import {
  AGENT_RETENTION_PER_HOST,
  MAX_AGENT_DOC_BYTES,
  listAgentHosts,
  parseAgentPush,
  registerAgentAssetRoutes,
  registerAgentIngestRoute,
  storeAgentSnapshot,
} from "./agent-assets";

function harness() {
  const db = openDb(":memory:");
  runMigrations(db);
  db.query(
    `INSERT INTO users (id, username, password_hash, role, active, created_at, updated_at)
     VALUES (1, 'root', 'x', 'super_admin', 1, '2026-01-01', '2026-01-01')`,
  ).run();
  const minted = mintApiToken(db, { name: "agent", userId: 1 });
  if (!minted.ok) throw new Error(minted.error);
  const auth = {
    requireRole: () =>
      (async (c: any, next: any) => {
        c.set("user", { id: 1, username: "root", role: "super_admin" });
        await next();
      }) as MiddlewareHandler,
  };
  const app = new Hono();
  registerAgentIngestRoute(app, db);
  registerAgentAssetRoutes(app, db, auth);
  return { db, app, token: minted.result.token, tokenId: minted.result.id };
}

function snapshot(host: string, seq: number, extra: Record<string, unknown> = {}) {
  return {
    agent: { host, version: "0.1.0", seq, collectedAt: "2026-03-10T00:00:00.000Z" },
    assets: {
      version: 1,
      detail: "full",
      capabilities: { hardware: "ok", gpo: "unavailable" },
      counts: { services: 143, listeners: 24, packages: 1450 },
      truncated: { packages: true },
      errors: ["gpo: collector not implemented yet (P1)"],
      ...extra,
    },
  };
}

function fragment(host: string, seq: number) {
  return snapshot(host, seq, { checksum: `payload-${seq}` });
}

describe("agent push validation", () => {
  it("rejects a body without an agent or assets block", () => {
    expect(parseAgentPush(null).ok).toBe(false);
    expect(parseAgentPush({}).ok).toBe(false);
    expect(parseAgentPush({ agent: { host: "h", seq: 1 } }).ok).toBe(false);
    expect(parseAgentPush({ assets: { version: 1 } }).ok).toBe(false);
  });

  it("requires a host, a non-negative integer seq and assets.version", () => {
    expect(parseAgentPush({ agent: { host: "  ", seq: 1 }, assets: { version: 1 } }).ok).toBe(false);
    expect(parseAgentPush({ agent: { host: "h", seq: -1 }, assets: { version: 1 } }).ok).toBe(false);
    expect(parseAgentPush({ agent: { host: "h", seq: 1.5 }, assets: { version: 1 } }).ok).toBe(false);
    expect(parseAgentPush({ agent: { host: "h", seq: 1 }, assets: { version: 0 } }).ok).toBe(false);
    expect(parseAgentPush({ agent: { host: "h", seq: 0 }, assets: { version: 1 } }).ok).toBe(true);
  });
});

describe("agent snapshot storage", () => {
  it("stores one row per (host, seq) and treats a retry as a no-op", () => {
    const { db } = harness();
    const first = storeAgentSnapshot(db, parseAgentPush(snapshot("web-01", 1)).ok ? (parseAgentPush(snapshot("web-01", 1)) as any).push : null!);
    expect(first).toMatchObject({ ok: true, duplicate: false, host: "web-01", seq: 1 });
    const retry = storeAgentSnapshot(db, (parseAgentPush(snapshot("web-01", 1)) as any).push);
    expect(retry).toMatchObject({ ok: true, duplicate: true });
    expect(db.query("SELECT COUNT(*) AS n FROM agent_snapshots").get()).toEqual({ n: 1 });
    db.close();
  });

  it("refuses a reused seq with a different payload", () => {
    const { db } = harness();
    storeAgentSnapshot(db, (parseAgentPush(fragment("web-01", 1)) as any).push);
    const conflict = storeAgentSnapshot(db, (parseAgentPush(fragment("web-01", 1).assets ? { agent: { host: "web-01", seq: 1 }, assets: { version: 1, marker: "changed" } } : null) as any).push);
    expect(conflict).toMatchObject({ ok: false, status: 409, code: "SEQ_CONFLICT" });
    db.close();
  });

  it("prunes a host to the retention bound", () => {
    const { db } = harness();
    for (let seq = 1; seq <= AGENT_RETENTION_PER_HOST + 5; seq += 1) {
      storeAgentSnapshot(db, (parseAgentPush(snapshot("web-01", seq, { marker: seq })) as any).push);
    }
    const row = db.query("SELECT COUNT(*) AS n FROM agent_snapshots WHERE host = 'web-01'").get() as { n: number };
    expect(row.n).toBe(AGENT_RETENTION_PER_HOST);
    db.close();
  });
});

describe("agent ingest auth", () => {
  it("requires a bearer token and rejects an unknown one", async () => {
    const { db, app } = harness();
    const missing = await app.request("/api/agent/asset", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(snapshot("web-01", 1)),
    });
    expect(missing.status).toBe(401);
    expect(((await missing.json()) as { code: string }).code).toBe("AUTH_REQUIRED");

    const wrong = await app.request("/api/agent/asset", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer hbs_pat_nope" },
      body: JSON.stringify(snapshot("web-01", 1)),
    });
    expect(wrong.status).toBe(401);
    expect(((await wrong.json()) as { code: string }).code).toBe("INVALID_TOKEN");
    db.close();
  });

  it("accepts a valid token, stores the snapshot and touches last_used_at", async () => {
    const { db, app, token } = harness();
    const response = await app.request("/api/agent/asset", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify(snapshot("web-01", 1)),
    });
    expect(response.status).toBe(201);
    expect(await response.json()).toMatchObject({ ok: true, duplicate: false, host: "web-01", seq: 1 });
    const row = db.query("SELECT last_used_at FROM tokens").get() as { last_used_at: string | null };
    expect(row.last_used_at).toMatch(/^\d{4}-/);
    db.close();
  });

  it("rejects a revoked token, invalid JSON, a bad shape and an oversized body", async () => {
    const { db, app, token, tokenId } = harness();
    const headers = { "content-type": "application/json", authorization: `Bearer ${token}` };

    const invalidJson = await app.request("/api/agent/asset", { method: "POST", headers, body: "{not json" });
    expect(invalidJson.status).toBe(400);
    expect(((await invalidJson.json()) as { code: string }).code).toBe("INVALID_JSON");

    const badShape = await app.request("/api/agent/asset", { method: "POST", headers, body: JSON.stringify({ agent: {} }) });
    expect(badShape.status).toBe(400);
    expect(((await badShape.json()) as { code: string }).code).toBe("INVALID_SNAPSHOT");

    const huge = `${"x".repeat(MAX_AGENT_DOC_BYTES + 1)}`;
    const oversized = await app.request("/api/agent/asset", { method: "POST", headers, body: huge });
    expect(oversized.status).toBe(413);

    revokeApiToken(db, tokenId);
    const revoked = await app.request("/api/agent/asset", { method: "POST", headers, body: JSON.stringify(snapshot("web-01", 2)) });
    expect(revoked.status).toBe(401);
    db.close();
  });
});

describe("agent read API", () => {
  it("lists the latest snapshot per host with counts, capabilities and staleness", async () => {
    const { db, app, token } = harness();
    for (const [host, seq] of [["web-01", 1], ["web-01", 2], ["db-01", 1]] as const) {
      await app.request("/api/agent/asset", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
        body: JSON.stringify(snapshot(host, seq)),
      });
    }
    const response = await app.request("/api/agent/assets");
    expect(response.status).toBe(200);
    const body = (await response.json()) as { hosts: Array<Record<string, unknown>> };
    expect(body.hosts.map((host) => host.host)).toEqual(["db-01", "web-01"]);
    const web = body.hosts.find((host) => host.host === "web-01")!;
    expect(web.seq).toBe(2);
    expect(web.snapshotCount).toBe(2);
    expect(web.counts).toMatchObject({ services: 143, packages: 1450 });
    expect(web.capabilities).toMatchObject({ hardware: "ok" });
    expect(web.truncated).toEqual(["packages"]);
    expect(web.errors).toEqual(["gpo: collector not implemented yet (P1)"]);
    expect(typeof web.ageSeconds).toBe("number");
    db.close();
  });

  it("returns current and previous documents for a host", async () => {
    const { db, app, token } = harness();
    for (const seq of [1, 2]) {
      await app.request("/api/agent/asset", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
        body: JSON.stringify(snapshot("web-01", seq, { marker: seq })),
      });
    }
    const response = await app.request("/api/agent/assets/web-01");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      current: { counts: Record<string, number>; marker: number };
      previous: { marker: number } | null;
      previousReceivedAt: string | null;
    };
    expect(body.current.marker).toBe(2);
    expect(body.previous?.marker).toBe(1);
    expect(body.previousReceivedAt).toMatch(/^\d{4}-/);

    const missing = await app.request("/api/agent/assets/nope");
    expect(missing.status).toBe(404);
    db.close();
  });

  it("reports a stale host once its last snapshot is old", () => {
    const { db } = harness();
    storeAgentSnapshot(db, (parseAgentPush(snapshot("old-host", 1)) as any).push, Date.now() - 60 * 60 * 1000);
    const [host] = listAgentHosts(db);
    expect(host?.host).toBe("old-host");
    expect(host?.stale).toBe(true);
    expect(host?.ageSeconds).toBeGreaterThan(3500);
    db.close();
  });
});

describe("sealed agent push", () => {
  const sealed = (token: string, payload: unknown, pair: { public: string }) =>
    sealEnvelope(
      Buffer.from(JSON.stringify({ token, snapshot: payload })),
      parseSealKey(pair.public),
    );

  it("authenticates from inside the ciphertext and stores the snapshot", async () => {
    const { db, app, token } = harness();
    const pair = generateSealKeypair();
    process.env.HBS_SEAL_KEY = pair.secret;
    resetSealKeyCache();
    try {
      const response = await app.request("/api/agent/asset", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(sealed(token, snapshot("sealed-01", 1), pair)),
      });
      expect(response.status).toBe(201);
      expect(await response.json()).toMatchObject({ ok: true, host: "sealed-01", seq: 1, duplicate: false });
      const row = db.query("SELECT host, seq FROM agent_snapshots").get();
      expect(row).toEqual({ host: "sealed-01", seq: 1 });
    } finally {
      delete process.env.HBS_SEAL_KEY;
      resetSealKeyCache();
      db.close();
    }
  });

  it("rejects a tampered envelope, an unknown inner token and a key-less dashboard", async () => {
    const { db, app, token } = harness();
    const pair = generateSealKeypair();
    process.env.HBS_SEAL_KEY = pair.secret;
    resetSealKeyCache();
    try {
      const envelope = sealed(token, snapshot("sealed-01", 1), pair);
      const tampered = { ...envelope, ct: envelope.ct.slice(0, -4) + (envelope.ct.endsWith("AAAA") ? "BBBB" : "AAAA") };
      const bad = await app.request("/api/agent/asset", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(tampered),
      });
      expect(bad.status).toBe(400);
      expect(((await bad.json()) as { code: string }).code).toBe("SEAL_INVALID");

      const unknown = await app.request("/api/agent/asset", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(sealed("hbs_pat_nope", snapshot("sealed-02", 1), pair)),
      });
      expect(unknown.status).toBe(401);
      expect(((await unknown.json()) as { code: string }).code).toBe("INVALID_TOKEN");

      delete process.env.HBS_SEAL_KEY;
      resetSealKeyCache();
      const unconfigured = await app.request("/api/agent/asset", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(sealed(token, snapshot("sealed-03", 1), pair)),
      });
      expect(unconfigured.status).toBe(503);
      expect(((await unconfigured.json()) as { code: string }).code).toBe("SEAL_NOT_CONFIGURED");
    } finally {
      delete process.env.HBS_SEAL_KEY;
      resetSealKeyCache();
      db.close();
    }
  });

  it("keeps the plain bearer path working next to the sealed one", async () => {
    const { db, app, token } = harness();
    const response = await app.request("/api/agent/asset", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify(snapshot("plain-01", 1)),
    });
    expect(response.status).toBe(201);
    db.close();
  });
});
