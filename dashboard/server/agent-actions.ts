import type { Database } from "bun:sqlite";
import type { Hono, MiddlewareHandler } from "hono";
import { createHash, randomBytes } from "node:crypto";
import { sealEnvelope, parseSealKey } from "./seal";

// Remote actions: request -> approve -> sealed dispatch -> result.
//
// The dashboard never holds a shell. `ACTIONS` is the whole vocabulary the agent
// implements, and the agent independently refuses anything its own
// `<data-dir>/actions.json` does not allow. Two independent gates, plus:
//
//   * two-person rule - the approver must not be the requester, unless the org
//     has exactly one super_admin (then the self-approval is audited as such);
//   * one-time nonce - minted at approval, refused by the agent on replay;
//   * short leash - a command expires 10 minutes after approval;
//   * audit on both ends - `action_audit` here, `actions.log` on the host.

/** The closed action vocabulary. Mirrors `Action` in `agent/src/actions.rs`. */
export const ACTIONS = ["service.start", "service.stop", "service.restart", "file.quarantine", "screen.frame"] as const;
export type ActionName = (typeof ACTIONS)[number];

/** Actions that need a second person's approval when more than one admin exists. */
export const TWO_PERSON_ACTIONS: ActionName[] = ["service.stop", "file.quarantine"];

/** How long an approved command stays valid. */
export const COMMAND_TTL_SECONDS = 600;
/** A dispatched command with no result after this is reported as lost. */
export const DISPATCH_TIMEOUT_SECONDS = 15 * 60;
/** Commands per push. */
export const MAX_COMMANDS_PER_PUSH = 5;
/** Largest stored frame (raw PNG before base64). */
export const MAX_FRAME_BYTES = 4 * 1024 * 1024;

export type ActionState = "pending" | "approved" | "dispatched" | "done" | "failed" | "rejected" | "expired";

export type ActionRow = {
  id: number;
  host: string;
  action: string;
  params_json: string;
  params_sha256: string;
  note: string | null;
  requested_by: string;
  requested_at: string;
  approved_by: string | null;
  approved_at: string | null;
  state: ActionState;
  nonce: string | null;
  dispatched_at: string | null;
  finished_at: string | null;
  result_ok: number | null;
  result_detail: string | null;
};

function nowIso(now: number): string {
  return new Date(now).toISOString();
}

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function audit(db: Database, actionId: number | null, host: string, actor: string, event: string, detail: string, now = Date.now()): void {
  db.query(
    `INSERT INTO action_audit (action_id, host, actor, event, detail, at) VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(actionId, host, actor, event, detail.slice(0, 500), nowIso(now));
}

export function isActionName(value: unknown): value is ActionName {
  return typeof value === "string" && (ACTIONS as readonly string[]).includes(value);
}

/** Parameter validation, mirroring the agent's `Command::resolve`. */
export function validateParams(action: ActionName, params: unknown): { ok: true; params: Record<string, string> } | { ok: false; error: string } {
  const record = typeof params === "object" && params !== null ? (params as Record<string, unknown>) : {};
  const single = (key: string): string | null => {
    const value = record[key];
    return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
  };
  if (action === "screen.frame") return { ok: true, params: {} };
  if (action === "file.quarantine") {
    const path = single("path");
    if (!path) return { ok: false, error: "file.quarantine needs a path" };
    if (!path.startsWith("/") && !/^[A-Za-z]:\\/.test(path)) return { ok: false, error: "path must be absolute" };
    if (path.includes("..")) return { ok: false, error: "path must not contain .." };
    return { ok: true, params: { path } };
  }
  const unit = single("unit");
  if (!unit) return { ok: false, error: `${action} needs a unit` };
  // Mirrors the agent: only unit-name characters, and never a leading dash
  // (systemctl would read it as an option) or dot (a hidden/relative path).
  if (!/^[A-Za-z0-9._@:-]+$/.test(unit) || unit.startsWith("-") || unit.startsWith(".")) {
    return { ok: false, error: "unit name has characters systemd would reject" };
  }
  return { ok: true, params: { unit } };
}

function countSuperAdmins(db: Database): number {
  const row = db
    .query(`SELECT COUNT(*) AS n FROM users WHERE role = 'super_admin' AND active = 1`)
    .get() as { n: number } | null;
  return row?.n ?? 0;
}

export type RequestActionInput = {
  host: string;
  action: string;
  params?: unknown;
  note?: string;
  user: { id: number; username: string };
  now?: number;
};

/** Queue an action for approval. Refuses hosts that have never reported a key. */
export function requestAction(db: Database, input: RequestActionInput): { ok: true; id: number } | { ok: false; status: number; code: string; error: string } {
  const now = input.now ?? Date.now();
  const host = String(input.host ?? "").trim();
  if (!host) return { ok: false, status: 400, code: "BAD_HOST", error: "host is required" };
  if (!isActionName(input.action)) {
    return { ok: false, status: 400, code: "UNKNOWN_ACTION", error: `action must be one of ${ACTIONS.join(", ")}` };
  }
  const validated = validateParams(input.action, input.params);
  if (!validated.ok) return { ok: false, status: 400, code: "BAD_PARAMS", error: validated.error };

  const key = db.query(`SELECT public_key FROM agent_keys WHERE host = ?`).get(host) as { public_key: string } | null;
  if (!key) {
    return {
      ok: false,
      status: 409,
      code: "AGENT_HAS_NO_KEY",
      error: "this host has not pushed an identity yet, so no command can be sealed for it",
    };
  }

  const paramsJson = JSON.stringify(validated.params);
  const result = db
    .query(
      `INSERT INTO agent_actions (host, action, params_json, params_sha256, note, requested_by, requested_at, state)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')`,
    )
    .run(host, input.action, paramsJson, sha256(paramsJson), input.note?.slice(0, 300) ?? null, input.user.username, nowIso(now));
  const id = Number(result.lastInsertRowid);
  audit(db, id, host, input.user.username, "requested", `${input.action} ${paramsJson}`, now);
  return { ok: true, id };
}

export function approveAction(
  db: Database,
  id: number,
  user: { id: number; username: string },
  now = Date.now(),
): { ok: true; nonce: string } | { ok: false; status: number; code: string; error: string } {
  const row = db.query(`SELECT * FROM agent_actions WHERE id = ?`).get(id) as ActionRow | null;
  if (!row) return { ok: false, status: 404, code: "NOT_FOUND", error: "no such action" };
  if (row.state !== "pending") {
    return { ok: false, status: 409, code: "WRONG_STATE", error: `action is ${row.state}, not pending` };
  }
  const singleAdmin = countSuperAdmins(db) <= 1;
  const sameUser = row.requested_by === user.username;
  if (sameUser && !singleAdmin) {
    return {
      ok: false,
      status: 403,
      code: "TWO_PERSON_RULE",
      error: "the approver must not be the requester (two-person rule); ask another super admin",
    };
  }
  const nonce = randomBytes(18).toString("base64url");
  db.query(
    `UPDATE agent_actions SET state = 'approved', approved_by = ?, approved_at = ?, nonce = ? WHERE id = ?`,
  ).run(user.username, nowIso(now), nonce, id);
  audit(
    db,
    id,
    row.host,
    user.username,
    sameUser ? "approved_self_single_admin" : "approved",
    `${row.action} (ttl ${COMMAND_TTL_SECONDS}s)`,
    now,
  );
  return { ok: true, nonce };
}

export function rejectAction(db: Database, id: number, user: { username: string }, reason: string, now = Date.now()): boolean {
  const row = db.query(`SELECT * FROM agent_actions WHERE id = ?`).get(id) as ActionRow | null;
  if (!row || row.state !== "pending") return false;
  db.query(`UPDATE agent_actions SET state = 'rejected', approved_by = ?, approved_at = ? WHERE id = ?`).run(
    user.username,
    nowIso(now),
    id,
  );
  audit(db, id, row.host, user.username, "rejected", reason.slice(0, 300), now);
  return true;
}

/** Mark approved actions whose nonce has aged out, so the queue never lies. */
export function expireStale(db: Database, now = Date.now()): number {
  const cutoff = nowIso(now - COMMAND_TTL_SECONDS * 1000);
  const stale = db
    .query(`SELECT id FROM agent_actions WHERE state = 'approved' AND approved_at < ?`)
    .all(cutoff) as Array<{ id: number }>;
  for (const row of stale) {
    db.query(`UPDATE agent_actions SET state = 'expired' WHERE id = ?`).run(row.id);
  }
  const lost = db
    .query(`SELECT id FROM agent_actions WHERE state = 'dispatched' AND dispatched_at < ?`)
    .all(nowIso(now - DISPATCH_TIMEOUT_SECONDS * 1000)) as Array<{ id: number }>;
  for (const row of lost) {
    db.query(`UPDATE agent_actions SET state = 'failed', result_ok = 0, result_detail = ? WHERE id = ?`).run(
      "dispatched but never reported back (agent offline or restarted)",
      row.id,
    );
  }
  return stale.length + lost.length;
}

export type DispatchResult = { sealed: unknown; ids: number[] };

/**
 * Build the `commands` block for one push: every approved action for this host,
 * sealed to the agent's own key. Nothing is dispatched when the agent has no key.
 */
export function dispatchForHost(db: Database, host: string, now = Date.now()): DispatchResult | null {
  const key = db.query(`SELECT public_key FROM agent_keys WHERE host = ?`).get(host) as { public_key: string } | null;
  if (!key) return null;
  const rows = db
    .query(`SELECT * FROM agent_actions WHERE host = ? AND state = 'approved' ORDER BY id ASC LIMIT ?`)
    .all(host, MAX_COMMANDS_PER_PUSH) as ActionRow[];
  if (rows.length === 0) return null;

  const commands = rows.map((row) => ({
    id: row.id,
    action: row.action,
    params: JSON.parse(row.params_json) as Record<string, string>,
    nonce: row.nonce,
    notAfter: Math.floor(Date.now() / 1000) + COMMAND_TTL_SECONDS,
  }));
  const envelope = sealEnvelope(Buffer.from(JSON.stringify({ commands })), parseSealKey(key.public_key));
  const stamp = nowIso(now);
  for (const row of rows) {
    db.query(`UPDATE agent_actions SET state = 'dispatched', dispatched_at = ? WHERE id = ?`).run(stamp, row.id);
    audit(db, row.id, host, "dashboard", "dispatched", row.action, now);
  }
  return { sealed: envelope, ids: rows.map((row) => row.id) };
}

export type ActionResult = { id: number; action?: string; target?: string; ok?: boolean; detail?: string; frame?: string; finishedAt?: unknown };

/** Apply the `actionResults` a push carries back. */
export function applyResults(db: Database, host: string, results: ActionResult[], now = Date.now()): { applied: number; frames: number } {
  let applied = 0;
  let frames = 0;
  for (const result of results) {
    const id = Number(result?.id);
    if (!Number.isInteger(id)) continue;
    const row = db.query(`SELECT * FROM agent_actions WHERE id = ? AND host = ?`).get(id, host) as ActionRow | null;
    if (!row) continue;
    const ok = result.ok === true;
    db.query(
      `UPDATE agent_actions SET state = ?, result_ok = ?, result_detail = ?, finished_at = ? WHERE id = ?`,
    ).run(ok ? "done" : "failed", ok ? 1 : 0, String(result.detail ?? "").slice(0, 500), nowIso(now), id);
    audit(db, id, host, "agent", ok ? "succeeded" : "failed", String(result.detail ?? ""), now);
    applied += 1;

    if (row.action === "screen.frame" && ok && typeof result.frame === "string" && result.frame.length > 0) {
      const png = Buffer.from(result.frame, "base64");
      if (png.length > 0 && png.length <= MAX_FRAME_BYTES) {
        db.query(`DELETE FROM agent_frames WHERE host = ?`).run(host);
        db.query(`INSERT INTO agent_frames (host, received_at, bytes, png) VALUES (?, ?, ?, ?)`).run(
          host,
          nowIso(now),
          png.length,
          png,
        );
        frames += 1;
      }
    }
  }
  return { applied, frames };
}

export function upsertAgentKey(db: Database, host: string, publicKey: string, now = Date.now()): void {
  db.query(
    `INSERT INTO agent_keys (host, public_key, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(host) DO UPDATE SET public_key = excluded.public_key, updated_at = excluded.updated_at`,
  ).run(host, publicKey, nowIso(now));
}

export function listActions(db: Database, filter: { host?: string; state?: string; limit?: number } = {}): ActionRow[] {
  expireStale(db);
  const clauses: string[] = [];
  const params: unknown[] = [];
  if (filter.host) {
    clauses.push("host = ?");
    params.push(filter.host);
  }
  if (filter.state) {
    clauses.push("state = ?");
    params.push(filter.state);
  }
  const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  const limit = Math.min(Math.max(filter.limit ?? 100, 1), 500);
  return db
    .query(`SELECT * FROM agent_actions ${where} ORDER BY id DESC LIMIT ${limit}`)
    .all(...(params as never[])) as ActionRow[];
}

/** The session user, as `requireRole` placed it on the context. */
function currentUser(c: unknown): { id: number; username: string } {
  return (c as { get: (key: string) => unknown }).get("user") as { id: number; username: string };
}

export type AgentActionsAuth = { requireRole: (...roles: string[]) => MiddlewareHandler };

export function registerAgentActionRoutes(app: Hono<any>, db: Database, auth: AgentActionsAuth): void {
  const read = auth.requireRole("super_admin", "auditor", "viewer");
  const write = auth.requireRole("super_admin");

  app.get("/api/agent/actions", read, (c) => {
    const rows = listActions(db, {
      host: c.req.query("host"),
      state: c.req.query("state"),
    });
    return c.json({
      actions: rows.map((row) => ({
        id: row.id,
        host: row.host,
        action: row.action,
        params: JSON.parse(row.params_json) as unknown,
        note: row.note,
        requestedBy: row.requested_by,
        requestedAt: row.requested_at,
        approvedBy: row.approved_by,
        approvedAt: row.approved_at,
        state: row.state,
        dispatchedAt: row.dispatched_at,
        finishedAt: row.finished_at,
        ok: row.result_ok === null ? null : row.result_ok === 1,
        detail: row.result_detail,
      })),
      vocabulary: ACTIONS,
    });
  });

  app.post("/api/agent/actions", write, async (c) => {
    const body = await c.req.json().catch(() => null);
    const user = currentUser(c);
    const result = requestAction(db, {
      host: (body as { host?: string })?.host ?? "",
      action: (body as { action?: string })?.action ?? "",
      params: (body as { params?: unknown })?.params,
      note: (body as { note?: string })?.note,
      user,
    });
    if (!result.ok) return c.json({ ok: false, code: result.code, error: result.error }, result.status as 400);
    return c.json({ ok: true, id: result.id, state: "pending" }, 201);
  });

  app.post("/api/agent/actions/:id/approve", write, (c) => {
    const id = Number(c.req.param("id"));
    const user = currentUser(c);
    const result = approveAction(db, id, user);
    if (!result.ok) return c.json({ ok: false, code: result.code, error: result.error }, result.status as 400);
    return c.json({ ok: true, state: "approved", expiresIn: COMMAND_TTL_SECONDS });
  });

  app.post("/api/agent/actions/:id/reject", write, async (c) => {
    const id = Number(c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const user = currentUser(c);
    const reason = typeof (body as { reason?: string })?.reason === "string" ? (body as { reason: string }).reason : "rejected";
    if (!rejectAction(db, id, user, reason)) {
      return c.json({ ok: false, code: "WRONG_STATE", error: "only a pending action can be rejected" }, 409);
    }
    return c.json({ ok: true, state: "rejected" });
  });

  app.get("/api/agent/actions/audit", read, (c) => {
    const rows = db
      .query(`SELECT * FROM action_audit ORDER BY id DESC LIMIT 200`)
      .all() as Array<Record<string, unknown>>;
    return c.json({ events: rows });
  });

  app.get("/api/agent/assets/:host/screen", read, (c) => {
    const host = c.req.param("host");
    const row = db.query(`SELECT png, received_at FROM agent_frames WHERE host = ?`).get(host) as
      | { png: Uint8Array; received_at: string }
      | null;
    if (!row) return c.json({ ok: false, code: "NO_FRAME", error: "no frame captured for this host yet" }, 404);
    return new Response(row.png as unknown as BodyInit, {
      headers: {
        "content-type": "image/png",
        "cache-control": "no-store",
        "x-frame-captured-at": row.received_at,
      },
    });
  });
}
