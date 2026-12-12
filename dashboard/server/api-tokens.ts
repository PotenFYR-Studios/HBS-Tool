import type { Database } from "bun:sqlite";
import type { Hono, MiddlewareHandler } from "hono";
import { hashToken } from "./auth";

// API tokens for CI uploads (README roadmap).
//
// A CI job gets one long-lived token instead of a session cookie, and pushes
// sealed reports to POST /api/ingest with `Authorization: Bearer <token>`.
// Unlike the per-campaign push token, an API token is installation-wide, so it
// is created and revoked by a super_admin only and every use is audited.
//
// Storage mirrors sessions: sha256(token) hex, never the token itself. The
// plaintext is returned exactly once, at creation. The `***`
// prefix keeps API tokens distinguishable from campaign push tokens, which are
// bare base64url.

export const API_TOKEN_PREFIX = "hbs_pat_";

/** Token kinds; `ingest` may push reports, nothing else yet. */
export type ApiTokenScope = "ingest";
export const API_TOKEN_SCOPES: ApiTokenScope[] = ["ingest"];

export type ApiTokenRow = {
  id: number;
  user_id: number;
  name: string;
  scope: string;
  token_prefix: string | null;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
};

/** What the admin list exposes: never the hash, never the plaintext. */
export type ApiTokenSummary = {
  id: number;
  name: string;
  scope: string;
  prefix: string | null;
  createdAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  createdBy: string | null;
  /** Convenience flag so the UI does not have to compare dates. */
  expired: boolean;
};

export type MintResult = { id: number; name: string; token: string; prefix: string; expiresAt: string | null };

type AuditActor = { actor: string; actorIp?: string | null };

const MAX_NAME = 100;

export function isApiToken(value: string): boolean {
  return value.startsWith(API_TOKEN_PREFIX);
}

function newToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return API_TOKEN_PREFIX + Buffer.from(bytes).toString("base64url");
}

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function audit(db: Database, actor: AuditActor, action: string, resource: string, details: object): void {
  db.query(
    `INSERT INTO audit_log (actor, actor_ip, action, resource, details, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(
    actor.actor,
    actor.actorIp ?? null,
    action,
    resource,
    JSON.stringify(details),
    new Date().toISOString(),
  );
}

/** Mint a token. Returns the plaintext once; only its hash is stored. */
export function mintApiToken(
  db: Database,
  input: { name: unknown; userId: number; scope?: unknown; expiresAt?: unknown; now?: number },
): { ok: true; result: MintResult } | { ok: false; error: string } {
  const name = typeof input.name === "string" ? input.name.trim() : "";
  if (!name) return { ok: false, error: "name is required" };
  if (name.length > MAX_NAME) return { ok: false, error: `name must be at most ${MAX_NAME} characters` };

  const scope = input.scope === undefined ? "ingest" : String(input.scope);
  if (!API_TOKEN_SCOPES.includes(scope as ApiTokenScope)) {
    return { ok: false, error: `scope must be one of ${API_TOKEN_SCOPES.join(", ")}` };
  }

  const now = input.now ?? Date.now();
  let expiresAt: string | null = null;
  if (input.expiresAt !== undefined && input.expiresAt !== null && input.expiresAt !== "") {
    if (typeof input.expiresAt !== "string") return { ok: false, error: "expiresAt must be an ISO timestamp" };
    const parsed = Date.parse(input.expiresAt);
    if (!Number.isFinite(parsed)) return { ok: false, error: "expiresAt must be an ISO timestamp" };
    if (parsed <= now) return { ok: false, error: "expiresAt must be in the future" };
    expiresAt = iso(parsed);
  }

  const token = newToken();
  const prefix = token.slice(0, API_TOKEN_PREFIX.length + 6);
  const inserted = db
    .query(
      `INSERT INTO tokens (user_id, name, token_hash, created_at, scope, token_prefix, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(input.userId, name, hashToken(token), iso(now), scope, prefix, expiresAt);
  return {
    ok: true,
    result: { id: Number(inserted.lastInsertRowid), name, token, prefix, expiresAt },
  };
}

export function listApiTokens(db: Database, now: number = Date.now()): ApiTokenSummary[] {
  const rows = db
    .query(
      `SELECT tokens.id, tokens.name, tokens.scope, tokens.token_prefix, tokens.created_at,
              tokens.expires_at, tokens.revoked_at, tokens.last_used_at, users.username
       FROM tokens LEFT JOIN users ON users.id = tokens.user_id
       ORDER BY tokens.id DESC`,
    )
    .all() as Array<{
      id: number;
      name: string;
      scope: string;
      token_prefix: string | null;
      created_at: string;
      expires_at: string | null;
      revoked_at: string | null;
      last_used_at: string | null;
      username: string | null;
    }>;
  return rows.map((row) => ({
    id: row.id,
    name: row.name,
    scope: row.scope,
    prefix: row.token_prefix,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    lastUsedAt: row.last_used_at,
    createdBy: row.username,
    expired: !!row.expires_at && Date.parse(row.expires_at) <= now,
  }));
}

/** Revoke by id. Returns the row that was revoked, or null if already gone. */
export function revokeApiToken(db: Database, id: number, now: number = Date.now()): { id: number; name: string } | null {
  const row = db.query("SELECT id, name FROM tokens WHERE id = ?").get(id) as { id: number; name: string } | null;
  if (!row) return null;
  db.query("UPDATE tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?").run(iso(now), id);
  return row;
}

/**
 * Resolve a presented bearer token to an active ingest token, or null.
 * Rejected: wrong prefix (a campaign push token), unknown hash, revoked,
 * expired, or a scope other than `ingest`.
 */
export function resolveApiToken(db: Database, token: string, now: number = Date.now()): ApiTokenRow | null {
  if (!token || !isApiToken(token)) return null;
  const row = db
    .query(
      `SELECT id, user_id, name, scope, token_prefix, created_at, expires_at, revoked_at, last_used_at
       FROM tokens WHERE token_hash = ?`,
    )
    .get(hashToken(token)) as ApiTokenRow | null;
  if (!row) return null;
  if (row.revoked_at) return null;
  if (row.scope !== "ingest") return null;
  if (row.expires_at && Date.parse(row.expires_at) <= now) return null;
  return row;
}

export function touchApiToken(db: Database, id: number, now: number = Date.now()): void {
  try {
    db.query("UPDATE tokens SET last_used_at = ? WHERE id = ?").run(iso(now), id);
  } catch {
    // Usage accounting must never break an ingest.
  }
}

/** Audit record for a push that authenticated with an API token. */
export function auditApiTokenIngest(
  db: Database,
  token: ApiTokenRow,
  reportId: number | null,
  campaignId: number,
): void {
  try {
    audit(
      db,
      { actor: `token:${token.name}` },
      "ingest.api_token",
      reportId ? `report:${reportId}` : `campaign:${campaignId}`,
      { tokenId: token.id, tokenPrefix: token.token_prefix },
    );
  } catch {
    // never mask the ingest outcome
  }
}

export type ApiTokenAuth = { requireRole: (...roles: string[]) => MiddlewareHandler };

export function registerApiTokenRoutes(app: Hono<any>, db: Database, auth: ApiTokenAuth): void {
  const superAdmin = auth.requireRole("super_admin");

  const actorOf = (c: any): AuditActor => {
    const user = c.get("user") as { username?: string } | undefined;
    return {
      actor: user?.username ?? "unknown",
      actorIp: c.req.header("x-forwarded-for")?.split(",", 1)[0]?.trim() ?? null,
    };
  };
  const userIdOf = (c: any): number => Number((c.get("user") as { id?: number } | undefined)?.id ?? 0);

  app.get("/api/admin/api-tokens", superAdmin, (c) => c.json({ tokens: listApiTokens(db) }));

  app.post("/api/admin/api-tokens", superAdmin, async (c) => {
    const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body) return c.json({ error: "expected a JSON object" }, 400);
    const minted = mintApiToken(db, {
      name: body.name,
      userId: userIdOf(c),
      scope: body.scope,
      expiresAt: body.expiresAt,
    });
    if (!minted.ok) return c.json({ error: minted.error }, 400);
    audit(db, actorOf(c), "api_token.create", `api_token:${minted.result.id}`, {
      name: minted.result.name,
      prefix: minted.result.prefix,
      expiresAt: minted.result.expiresAt,
    });
    // The only time the plaintext token is ever returned.
    return c.json(minted.result, 201);
  });

  app.delete("/api/admin/api-tokens/:id", superAdmin, (c) => {
    const id = Number(c.req.param("id"));
    if (!Number.isSafeInteger(id) || id <= 0) return c.json({ error: "invalid token id" }, 400);
    const revoked = revokeApiToken(db, id);
    if (!revoked) return c.json({ error: "token not found" }, 404);
    audit(db, actorOf(c), "api_token.revoke", `api_token:${id}`, { name: revoked.name });
    return c.json({ revoked: true, id });
  });
}
