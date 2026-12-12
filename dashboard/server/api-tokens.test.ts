import { describe, expect, it } from "bun:test";
import { Hono } from "hono";
import type { MiddlewareHandler } from "hono";
import { openDb, runMigrations } from "./db";
import {
  API_TOKEN_PREFIX,
  listApiTokens,
  mintApiToken,
  resolveApiToken,
  revokeApiToken,
  registerApiTokenRoutes,
} from "./api-tokens";

function harness() {
  const db = openDb(":memory:");
  runMigrations(db);
  db.query(
    `INSERT INTO users (id, username, password_hash, role, active, created_at, updated_at)
     VALUES (1, 'root', 'x', 'super_admin', 1, '2026-01-01', '2026-01-01')`,
  ).run();
  const auth = {
    requireRole: () =>
      (async (c: any, next: any) => {
        c.set("user", { id: 1, username: "root", role: "super_admin" });
        await next();
      }) as MiddlewareHandler,
  };
  const app = new Hono();
  registerApiTokenRoutes(app, db, auth);
  return { db, app };
}

describe("API token store", () => {
  it("stores only the hash and never returns the plaintext after creation", () => {
    const { db } = harness();
    const minted = mintApiToken(db, { name: "ci", userId: 1 });
    if (!minted.ok) throw new Error(minted.error);
    expect(minted.result.token.startsWith(API_TOKEN_PREFIX)).toBe(true);
    expect(minted.result.prefix.startsWith(API_TOKEN_PREFIX)).toBe(true);

    const row = db.query("SELECT token_hash, token_prefix FROM tokens").get() as {
      token_hash: string;
      token_prefix: string;
    };
    expect(row.token_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(row.token_hash).not.toContain(minted.result.token);
    expect(row.token_prefix).toBe(minted.result.prefix);

    const listed = listApiTokens(db);
    expect(listed).toHaveLength(1);
    expect(listed[0]).not.toHaveProperty("token_hash");
    expect(JSON.stringify(listed)).not.toContain(minted.result.token);
    expect(listed[0]?.createdBy).toBe("root");
    db.close();
  });

  it("rejects empty names, unknown scopes, past expiries and malformed dates", () => {
    const { db } = harness();
    expect(mintApiToken(db, { name: "  ", userId: 1 })).toEqual({ ok: false, error: "name is required" });
    expect(mintApiToken(db, { name: "x".repeat(101), userId: 1 }).ok).toBe(false);
    expect(mintApiToken(db, { name: "ci", userId: 1, scope: "admin" }).ok).toBe(false);
    expect(mintApiToken(db, { name: "ci", userId: 1, expiresAt: "not-a-date" }).ok).toBe(false);
    expect(
      mintApiToken(db, { name: "ci", userId: 1, expiresAt: "2020-01-01T00:00:00.000Z" }).ok,
    ).toBe(false);
    db.close();
  });

  it("resolves only live, ingest-scoped tokens", () => {
    const { db } = harness();
    const minted = mintApiToken(db, { name: "ci", userId: 1 });
    if (!minted.ok) throw new Error(minted.error);
    const token = minted.result.token;

    expect(resolveApiToken(db, token)?.name).toBe("ci");
    expect(resolveApiToken(db, "bare-campaign-push-token")).toBeNull();
    expect(resolveApiToken(db, `${API_TOKEN_PREFIX}unknown`)).toBeNull();

    // Expired and revoked tokens stop resolving.
    db.query("UPDATE tokens SET expires_at = '2020-01-01T00:00:00.000Z'").run();
    expect(resolveApiToken(db, token)).toBeNull();
    db.query("UPDATE tokens SET expires_at = NULL").run();
    revokeApiToken(db, minted.result.id);
    expect(resolveApiToken(db, token)).toBeNull();
    db.close();
  });
});

describe("API token routes", () => {
  it("mints, lists and revokes over HTTP with audit entries", async () => {
    const { db, app } = harness();

    const created = await app.request("/api/admin/api-tokens", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "gitlab-ci" }),
    });
    expect(created.status).toBe(201);
    const body = (await created.json()) as { id: number; token: string; prefix: string };
    expect(body.token.startsWith(API_TOKEN_PREFIX)).toBe(true);
    expect(body.prefix).toBe(body.token.slice(0, body.prefix.length));
    expect(body.id).toBeGreaterThan(0);

    const list = await app.request("/api/admin/api-tokens");
    expect(list.status).toBe(200);
    const listed = (await list.json()) as { tokens: Array<{ id: number; name: string; prefix: string }> };
    expect(listed.tokens).toEqual([
      expect.objectContaining({ id: body.id, name: "gitlab-ci", prefix: body.prefix }),
    ]);
    expect(JSON.stringify(listed)).not.toContain(body.token);

    const revoked = await app.request(`/api/admin/api-tokens/${body.id}`, { method: "DELETE" });
    expect(revoked.status).toBe(200);
    expect(resolveApiToken(db, body.token)).toBeNull();

    const again = await app.request("/api/admin/api-tokens/9999", { method: "DELETE" });
    expect(again.status).toBe(404);

    const actions = db
      .query("SELECT action FROM audit_log ORDER BY id")
      .all() as Array<{ action: string }>;
    expect(actions.map((row) => row.action)).toEqual(["api_token.create", "api_token.revoke"]);
    // The audit trail must never carry the plaintext token.
    const details = db.query("SELECT details FROM audit_log").all() as Array<{ details: string }>;
    for (const row of details) expect(row.details).not.toContain(body.token);
    db.close();
  });

  it("rejects a token whose payload is not an object", async () => {
    const { db, app } = harness();
    const response = await app.request("/api/admin/api-tokens", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "not json",
    });
    expect(response.status).toBe(400);
    db.close();
  });
});
