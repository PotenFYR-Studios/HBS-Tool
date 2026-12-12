import type { Database } from "bun:sqlite";
import type { Hono, MiddlewareHandler } from "hono";
import { createHash } from "node:crypto";
import { resolveApiToken, touchApiToken } from "./api-tokens";
import { SealError, isSealedEnvelope, loadSealKey, openEnvelope } from "./seal";
import { applyResults, dispatchForHost, upsertAgentKey, type ActionResult } from "./agent-actions";

// Asset-agent ingest and read API.
//
// The `hbs-agent` service on each host pushes a JSON snapshot
// (`{ agent: {...}, assets: {...} }`) here on an interval. This endpoint is the
// one place in the dashboard that authenticates with an API token instead of a
// session, because the caller is a service, not a person.
//
// Deliberate choices:
//   * the document is stored whole - counts, capabilities and deltas are
//     re-derived here, so the agent cannot inflate them and a schema addition on
//     the agent side does not need a dashboard migration;
//   * `(host, seq)` is unique, so a retried push is idempotent;
//   * retention is bounded (last N snapshots per host) because a 5-minute
//     interval is 288 snapshots a day per host.

/** Hard cap on one snapshot body; the agent's full inventory is ~100 KB. */
export const MAX_AGENT_DOC_BYTES = 16 * 1024 * 1024;
/** Snapshots kept per host (2 days at a 10-minute interval). */
export const AGENT_RETENTION_PER_HOST = 288;

export type AgentPush = {
  agent: {
    host: string;
    version?: string | null;
    seq: number;
    collectedAt?: string | null;
    /** X25519 public key, so commands can be sealed for this host. */
    pubkey?: string | null;
  };
  assets: Record<string, unknown>;
  /** What this host's `actions.json` permits; advisory, the agent enforces it. */
  policy?: Record<string, unknown> | null;
  /** Outcomes of the previous command batch. */
  results: ActionResult[];
};

export type AgentSnapshotRow = {
  id: number;
  host: string;
  agent_version: string | null;
  seq: number;
  collected_at: string | null;
  received_at: string;
  doc_sha256: string;
  doc_json: string;
};

export type AgentHostSummary = {
  host: string;
  agentVersion: string | null;
  seq: number;
  collectedAt: string | null;
  receivedAt: string;
  ageSeconds: number;
  stale: boolean;
  counts: Record<string, unknown>;
  capabilities: Record<string, unknown>;
  truncated: string[];
  errors: string[];
  snapshotCount: number;
};

/** Age beyond which a host is reported as not reporting (2 intervals + slack). */
export const AGENT_STALE_SECONDS = 15 * 60;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Validate the pushed shape; returns a normalized value or an error string. */
export function parseAgentPush(body: unknown): { ok: true; push: AgentPush } | { ok: false; error: string } {
  if (!isRecord(body)) return { ok: false, error: "expected a JSON object" };
  const agent = body.agent;
  const assets = body.assets;
  if (!isRecord(agent)) return { ok: false, error: "agent block is required" };
  if (!isRecord(assets)) return { ok: false, error: "assets block is required" };

  const host = typeof agent.host === "string" ? agent.host.trim() : "";
  if (!host) return { ok: false, error: "agent.host is required" };
  if (host.length > 255) return { ok: false, error: "agent.host is too long" };

  const seq = agent.seq;
  if (typeof seq !== "number" || !Number.isSafeInteger(seq) || seq < 0) {
    return { ok: false, error: "agent.seq must be a non-negative integer" };
  }

  const version = assets.version;
  if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 1) {
    return { ok: false, error: "assets.version must be a positive integer" };
  }

  return {
    ok: true,
    push: {
      agent: {
        host,
        version: typeof agent.version === "string" ? agent.version : null,
        seq,
        collectedAt: typeof agent.collectedAt === "string" ? agent.collectedAt : null,
        pubkey: typeof agent.pubkey === "string" && agent.pubkey.trim() ? agent.pubkey.trim() : null,
      },
      assets,
      policy: isRecord(body.actions) ? body.actions : null,
      results: Array.isArray(body.actionResults)
        ? (body.actionResults.filter((item) => isRecord(item)) as ActionResult[])
        : [],
    },
  };
}

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Prune a host's history to the retention bound. */
function prune(db: Database, host: string): void {
  db.query(
    `DELETE FROM agent_snapshots
     WHERE host = ? AND id NOT IN (
       SELECT id FROM agent_snapshots WHERE host = ? ORDER BY received_at DESC, id DESC LIMIT ?
     )`,
  ).run(host, host, AGENT_RETENTION_PER_HOST);
}

export type AgentStoreResult =
  | { ok: true; duplicate: boolean; host: string; seq: number }
  | { ok: false; status: number; code: string; error: string };

/** Store one validated snapshot (idempotent on `(host, seq)`). */
export function storeAgentSnapshot(db: Database, push: AgentPush, now: number = Date.now()): AgentStoreResult {
  const receivedAt = new Date(now).toISOString();
  const docJson = JSON.stringify(push.assets);
  const hash = sha256(docJson);
  const existing = db
    .query("SELECT id, doc_sha256 FROM agent_snapshots WHERE host = ? AND seq = ?")
    .get(push.agent.host, push.agent.seq) as { id: number; doc_sha256: string } | null;
  if (existing) {
    // Same sequence = retry; a different payload with a reused sequence is a bug
    // on the agent side, and overwriting history would hide it.
    if (existing.doc_sha256 !== hash) {
      return {
        ok: false,
        status: 409,
        code: "SEQ_CONFLICT",
        error: "this host already pushed a different snapshot with the same seq",
      };
    }
    return { ok: true, duplicate: true, host: push.agent.host, seq: push.agent.seq };
  }

  db.query(
    `INSERT INTO agent_snapshots (host, agent_version, seq, collected_at, received_at, doc_sha256, doc_json, actions_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    push.agent.host,
    push.agent.version ?? null,
    push.agent.seq,
    push.agent.collectedAt ?? null,
    receivedAt,
    hash,
    docJson,
    push.policy ? JSON.stringify(push.policy) : null,
  );
  prune(db, push.agent.host);
  return { ok: true, duplicate: false, host: push.agent.host, seq: push.agent.seq };
}

function document(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw);
    return isRecord(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/** Latest snapshot per host, newest first - what the Assets page lists. */
export function listAgentHosts(db: Database, now: number = Date.now()): AgentHostSummary[] {
  // `ROW_NUMBER` rather than MAX(received_at): two snapshots can share a
  // timestamp (a retried push, a fast interval), and a join on the max would
  // then return the host twice.
  const rows = db
    .query(
      `SELECT id, host, agent_version, seq, collected_at, received_at, doc_sha256, doc_json
       FROM (
         SELECT *, ROW_NUMBER() OVER (
           PARTITION BY host ORDER BY received_at DESC, id DESC
         ) AS rn
         FROM agent_snapshots
       )
       WHERE rn = 1
       ORDER BY host ASC`,
    )
    .all() as AgentSnapshotRow[];
  const counts = db
    .query("SELECT host, COUNT(*) AS n FROM agent_snapshots GROUP BY host")
    .all() as Array<{ host: string; n: number }>;
  const countByHost = new Map(counts.map((row) => [row.host, row.n]));

  return rows.map((row) => {
    const doc = document(row.doc_json);
    const receivedMs = Date.parse(row.received_at);
    const ageSeconds = Number.isFinite(receivedMs) ? Math.max(0, Math.round((now - receivedMs) / 1000)) : 0;
    const capabilities = isRecord(doc.capabilities) ? doc.capabilities : {};
    const truncated = isRecord(doc.truncated)
      ? Object.entries(doc.truncated)
          .filter(([, value]) => value === true)
          .map(([key]) => key)
      : [];
    return {
      host: row.host,
      agentVersion: row.agent_version,
      seq: row.seq,
      collectedAt: row.collected_at,
      receivedAt: row.received_at,
      ageSeconds,
      stale: ageSeconds > AGENT_STALE_SECONDS,
      counts: isRecord(doc.counts) ? doc.counts : {},
      capabilities,
      truncated,
      errors: Array.isArray(doc.errors) ? doc.errors.map(String) : [],
      snapshotCount: countByHost.get(row.host) ?? 1,
    };
  });
}

/** Current + previous snapshot for one host, for the detail view and deltas. */
export function agentHostHistory(
  db: Database,
  host: string,
): { current: AgentSnapshotRow | null; previous: AgentSnapshotRow | null } {
  const rows = db
    .query(
      `SELECT * FROM agent_snapshots WHERE host = ? ORDER BY received_at DESC, id DESC LIMIT 2`,
    )
    .all(host) as AgentSnapshotRow[];
  return { current: rows[0] ?? null, previous: rows[1] ?? null };
}

export type AgentAssetAuth = { requireRole: (...roles: string[]) => MiddlewareHandler };

/**
 * The push route authenticates with an API token, so it must be registered
 * *before* the session middleware (`app.use("/api/*", requireAuth)`); otherwise
 * the browser-session guard rejects the agent. The read routes stay behind it.
 */
export function registerAgentIngestRoute(app: Hono<any>, db: Database): void {
  app.post("/api/agent/asset", async (c) => {
    const raw = await c.req.text();
    if (raw.length > MAX_AGENT_DOC_BYTES) {
      return c.json({ ok: false, code: "PAYLOAD_TOO_LARGE", error: `snapshot exceeds ${MAX_AGENT_DOC_BYTES} bytes` }, 413);
    }
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      return c.json({ ok: false, code: "INVALID_JSON", error: "body is not valid JSON" }, 400);
    }

    // Two accepted shapes on one route:
    //   * plain - `Authorization: Bearer <token>` and the snapshot as the body;
    //   * sealed - an X25519+AES-256-GCM envelope whose plaintext is
    //     `{token, snapshot}`, so a passive observer sees neither the credential
    //     nor the inventory.
    let token = "";
    let sealed = false;
    if (isSealedEnvelope(body)) {
      sealed = true;
      const secret = loadSealKey();
      if (!secret) {
        return c.json(
          {
            ok: false,
            code: "SEAL_NOT_CONFIGURED",
            error: "this dashboard has no HBS_SEAL_KEY; send a plain bearer-token push instead",
          },
          503,
        );
      }
      let plaintext: Buffer;
      try {
        plaintext = openEnvelope(body, secret);
      } catch (error) {
        const message = error instanceof SealError ? error.message : "sealed payload rejected";
        return c.json({ ok: false, code: "SEAL_INVALID", error: message }, 400);
      }
      let inner: unknown;
      try {
        inner = JSON.parse(plaintext.toString("utf8"));
      } catch {
        return c.json({ ok: false, code: "SEAL_INVALID", error: "sealed payload is not JSON" }, 400);
      }
      if (typeof inner !== "object" || inner === null) {
        return c.json({ ok: false, code: "SEAL_INVALID", error: "sealed payload has no token" }, 400);
      }
      const sealedToken = (inner as { token?: unknown }).token;
      token = typeof sealedToken === "string" ? sealedToken.trim() : "";
      if (!token) {
        return c.json({ ok: false, code: "AUTH_REQUIRED", error: "sealed payload carries no token" }, 401);
      }
      body = (inner as { snapshot?: unknown }).snapshot;
    } else {
      const header = c.req.header("authorization") ?? "";
      token = header.toLowerCase().startsWith("bearer ") ? header.slice(7).trim() : "";
      if (!token) {
        return c.json({ ok: false, code: "AUTH_REQUIRED", error: "bearer token required" }, 401);
      }
    }

    const apiToken = resolveApiToken(db, token);
    if (!apiToken) {
      return c.json({ ok: false, code: "INVALID_TOKEN", error: "token is unknown, revoked or expired" }, 401);
    }
    const parsed = parseAgentPush(body);
    if (!parsed.ok) return c.json({ ok: false, code: "INVALID_SNAPSHOT", error: parsed.error }, 400);

    const stored = storeAgentSnapshot(db, parsed.push);
    if (!stored.ok) return c.json({ ok: false, code: stored.code, error: stored.error }, stored.status as 400 | 409);
    touchApiToken(db, apiToken.id);

    // Actions: learn the host key, apply the previous batch's outcomes, and hand
    // out whatever was approved since. Commands only travel sealed - a plain push
    // has no confidentiality, so it never carries an instruction to change a host.
    let commands: unknown = null;
    if (sealed && parsed.push.agent.pubkey) {
      upsertAgentKey(db, stored.host, parsed.push.agent.pubkey);
      if (parsed.push.results.length > 0) {
        applyResults(db, stored.host, parsed.push.results);
      }
      const dispatch = dispatchForHost(db, stored.host);
      if (dispatch) commands = dispatch.sealed;
    }

    return c.json(
      {
        ok: true,
        duplicate: stored.duplicate,
        host: stored.host,
        seq: stored.seq,
        ...(commands ? { commands } : {}),
      },
      stored.duplicate ? 200 : 201,
    );
  });
}

/** Session-gated reads: fleet view and one host's current/previous snapshot. */
export function registerAgentAssetRoutes(app: Hono<any>, db: Database, auth: AgentAssetAuth): void {
  const read = auth.requireRole("super_admin", "auditor", "viewer");

  app.get("/api/agent/assets", read, (c) => c.json({ hosts: listAgentHosts(db) }));

  app.get("/api/agent/assets/:host", read, (c) => {
    const host = c.req.param("host");
    const { current, previous } = agentHostHistory(db, host);
    if (!current) return c.json({ error: "no snapshots for this host", code: "NOT_FOUND" }, 404);
    return c.json({
      host,
      agent: {
        version: current.agent_version,
        seq: current.seq,
        collectedAt: current.collected_at,
        receivedAt: current.received_at,
      },
      current: document(current.doc_json),
      previous: previous ? document(previous.doc_json) : null,
      previousReceivedAt: previous?.received_at ?? null,
    });
  });
}
