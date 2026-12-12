import { describe, expect, it } from "bun:test";
import { Hono } from "hono";
import type { MiddlewareHandler } from "hono";
import { openDb, runMigrations } from "./db";
import { generateSealKeypair, sealEnvelope, parseSealKey, openEnvelope } from "./seal";
import {
  ACTIONS,
  COMMAND_TTL_SECONDS,
  MAX_COMMANDS_PER_PUSH,
  applyResults,
  approveAction,
  dispatchForHost,
  expireStale,
  listActions,
  rejectAction,
  registerAgentActionRoutes,
  requestAction,
  upsertAgentKey,
  validateParams,
} from "./agent-actions";

function harness() {
  const db = openDb(":memory:");
  runMigrations(db);
  db.query(
    `INSERT INTO users (id, username, password_hash, role, active, created_at, updated_at)
     VALUES (1, 'root', 'x', 'super_admin', 1, '2026-01-01', '2026-01-01')`,
  ).run();
  const agentPair = generateSealKeypair();
  upsertAgentKey(db, "web-01", agentPair.public);
  const auth = {
    requireRole: () =>
      (async (c: any, next: any) => {
        c.set("user", { id: 1, username: "root", role: "super_admin" });
        await next();
      }) as MiddlewareHandler,
  };
  const app = new Hono();
  registerAgentActionRoutes(app, db, auth);
  return { db, app, agentPair };
}

const root = { id: 1, username: "root" };
const dana = { id: 2, username: "dana" };

function addSecondAdmin(db: ReturnType<typeof openDb>) {
  db.query(
    `INSERT INTO users (id, username, password_hash, role, active, created_at, updated_at)
     VALUES (2, 'dana', 'x', 'super_admin', 1, '2026-01-01', '2026-01-01')`,
  ).run();
}

describe("action vocabulary and parameters", () => {
  it("mirrors the agent's closed action set", () => {
    expect(ACTIONS).toEqual(["service.start", "service.stop", "service.restart", "file.quarantine", "screen.frame"]);
  });

  it("validates parameters the way the agent does", () => {
    expect(validateParams("service.restart", { unit: "nginx" }).ok).toBe(true);
    expect(validateParams("service.restart", { unit: "--now" }).ok).toBe(false);
    expect(validateParams("service.restart", {}).ok).toBe(false);
    expect(validateParams("file.quarantine", { path: "/tmp/x" }).ok).toBe(true);
    expect(validateParams("file.quarantine", { path: "relative/x" }).ok).toBe(false);
    expect(validateParams("file.quarantine", { path: "/tmp/../etc/passwd" }).ok).toBe(false);
    expect(validateParams("screen.frame", null).ok).toBe(true);
  });
});

describe("requesting an action", () => {
  it("refuses a host that has never pushed an identity", () => {
    const { db } = harness();
    const result = requestAction(db, { host: "ghost", action: "screen.frame", user: root });
    expect(result).toMatchObject({ ok: false, status: 409, code: "AGENT_HAS_NO_KEY" });
    db.close();
  });

  it("refuses an action outside the vocabulary and bad parameters", () => {
    const { db } = harness();
    expect(requestAction(db, { host: "web-01", action: "run.shell", user: root })).toMatchObject({
      ok: false,
      code: "UNKNOWN_ACTION",
    });
    expect(requestAction(db, { host: "web-01", action: "service.stop", params: { unit: "a b" }, user: root })).toMatchObject({
      ok: false,
      code: "BAD_PARAMS",
    });
    db.close();
  });

  it("queues a valid action as pending and audits the request", () => {
    const { db } = harness();
    const result = requestAction(db, {
      host: "web-01",
      action: "service.restart",
      params: { unit: "nginx" },
      note: "restart after config change",
      user: root,
    });
    expect(result.ok).toBe(true);
    const rows = listActions(db, { host: "web-01" });
    expect(rows[0]).toMatchObject({ state: "pending", action: "service.restart", requested_by: "root" });
    const audit = db.query("SELECT event FROM action_audit").all() as Array<{ event: string }>;
    expect(audit.map((row) => row.event)).toEqual(["requested"]);
    db.close();
  });
});

describe("approval", () => {
  it("enforces the two-person rule when more than one super admin exists", () => {
    const { db } = harness();
    addSecondAdmin(db);
    const { id } = requestAction(db, { host: "web-01", action: "service.stop", params: { unit: "nginx" }, user: root }) as {
      id: number;
    };
    expect(approveAction(db, id, root)).toMatchObject({ ok: false, status: 403, code: "TWO_PERSON_RULE" });
    expect(approveAction(db, id, dana).ok).toBe(true);
    db.close();
  });

  it("allows self-approval only when the org has a single super admin, and says so", () => {
    const { db } = harness();
    const { id } = requestAction(db, { host: "web-01", action: "screen.frame", user: root }) as { id: number };
    expect(approveAction(db, id, root).ok).toBe(true);
    const events = (db.query("SELECT event FROM action_audit ORDER BY id").all() as Array<{ event: string }>).map(
      (row) => row.event,
    );
    expect(events).toContain("approved_self_single_admin");
    db.close();
  });

  it("refuses to approve twice and to reject an approved action", () => {
    const { db } = harness();
    const { id } = requestAction(db, { host: "web-01", action: "screen.frame", user: root }) as { id: number };
    expect(approveAction(db, id, root).ok).toBe(true);
    expect(approveAction(db, id, root)).toMatchObject({ ok: false, code: "WRONG_STATE" });
    expect(rejectAction(db, id, root, "too late")).toBe(false);
    db.close();
  });

  it("rejects a pending action", () => {
    const { db } = harness();
    const { id } = requestAction(db, { host: "web-01", action: "screen.frame", user: root }) as { id: number };
    expect(rejectAction(db, id, root, "not needed")).toBe(true);
    expect(listActions(db, { host: "web-01" })[0].state).toBe("rejected");
    db.close();
  });
});

describe("dispatch", () => {
  it("seals the approved commands to the agent key and marks them dispatched", () => {
    const { db, agentPair } = harness();
    const { id } = requestAction(db, {
      host: "web-01",
      action: "service.restart",
      params: { unit: "nginx" },
      user: root,
    }) as { id: number };
    approveAction(db, id, root);

    const dispatch = dispatchForHost(db, "web-01");
    expect(dispatch).not.toBeNull();
    expect(dispatch!.ids).toEqual([id]);

    // The agent's half of the contract: open it with its own secret.
    const plaintext = openEnvelope(dispatch!.sealed as never, parseSealKey(agentPair.secret));
    const inner = JSON.parse(plaintext.toString("utf8")) as {
      commands: Array<{ id: number; action: string; params: Record<string, string>; nonce: string; notAfter: number }>;
    };
    expect(inner.commands).toHaveLength(1);
    expect(inner.commands[0]).toMatchObject({ id, action: "service.restart", params: { unit: "nginx" } });
    expect(inner.commands[0].nonce.length).toBeGreaterThan(16);
    expect(inner.commands[0].notAfter).toBeGreaterThan(Math.floor(Date.now() / 1000));

    expect(listActions(db, { host: "web-01" })[0].state).toBe("dispatched");
    // A second push must not resend it.
    expect(dispatchForHost(db, "web-01")).toBeNull();
    db.close();
  });

  it("caps one push at MAX_COMMANDS_PER_PUSH", () => {
    const { db } = harness();
    for (let i = 0; i < MAX_COMMANDS_PER_PUSH + 2; i += 1) {
      const { id } = requestAction(db, { host: "web-01", action: "screen.frame", user: root }) as { id: number };
      approveAction(db, id, root);
    }
    expect(dispatchForHost(db, "web-01")!.ids).toHaveLength(MAX_COMMANDS_PER_PUSH);
    expect(dispatchForHost(db, "web-01")!.ids).toHaveLength(2);
    expect(dispatchForHost(db, "web-01")).toBeNull();
    db.close();
  });

  it("returns nothing for a host without a key", () => {
    const { db } = harness();
    expect(dispatchForHost(db, "unknown-host")).toBeNull();
    db.close();
  });
});

describe("results", () => {
  it("closes the loop, stores the frame and audits both sides", () => {
    const { db } = harness();
    const { id } = requestAction(db, { host: "web-01", action: "screen.frame", user: root }) as { id: number };
    approveAction(db, id, root);
    dispatchForHost(db, "web-01");

    const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);
    const applied = applyResults(db, "web-01", [
      { id, action: "screen.frame", ok: true, detail: "12 bytes PNG", frame: png.toString("base64") },
    ]);
    expect(applied).toEqual({ applied: 1, frames: 1 });

    const row = listActions(db, { host: "web-01" })[0];
    expect(row.state).toBe("done");
    expect(row.result_ok).toBe(1);

    const frame = db.query("SELECT bytes FROM agent_frames WHERE host = 'web-01'").get() as { bytes: number };
    expect(frame.bytes).toBe(png.length);

    const events = (db.query("SELECT event FROM action_audit ORDER BY id").all() as Array<{ event: string }>).map(
      (r) => r.event,
    );
    expect(events).toContain("dispatched");
    expect(events).toContain("succeeded");
    db.close();
  });

  it("records a refusal as failed with the agent's reason", () => {
    const { db } = harness();
    const { id } = requestAction(db, { host: "web-01", action: "service.stop", params: { unit: "nginx" }, user: root }) as {
      id: number;
    };
    approveAction(db, id, root);
    dispatchForHost(db, "web-01");
    applyResults(db, "web-01", [
      { id, ok: false, detail: "service.stop is not permitted by this host's actions.json" },
    ]);
    const row = listActions(db, { host: "web-01" })[0];
    expect(row.state).toBe("failed");
    expect(row.result_detail).toContain("not permitted");
    db.close();
  });

  it("ignores results for another host or an unknown id", () => {
    const { db } = harness();
    const { id } = requestAction(db, { host: "web-01", action: "screen.frame", user: root }) as { id: number };
    expect(applyResults(db, "other-host", [{ id, ok: true }])).toEqual({ applied: 0, frames: 0 });
    expect(applyResults(db, "web-01", [{ id: 9999, ok: true }])).toEqual({ applied: 0, frames: 0 });
    db.close();
  });
});

describe("staleness", () => {
  it("expires an approved command past its TTL and fails a lost dispatch", () => {
    const { db } = harness();
    // One command goes out and is never reported back...
    const dispatched = requestAction(db, { host: "web-01", action: "screen.frame", user: root }) as { id: number };
    approveAction(db, dispatched.id, root);
    dispatchForHost(db, "web-01");

    // ...and one is approved but the agent never comes back for it.
    const approved = requestAction(db, { host: "web-01", action: "screen.frame", user: root }) as { id: number };
    approveAction(db, approved.id, root);

    db.query("UPDATE agent_actions SET approved_at = ? WHERE id = ?").run("2020-01-01T00:00:00.000Z", approved.id);
    db.query("UPDATE agent_actions SET dispatched_at = ? WHERE id = ?").run("2020-01-01T00:00:00.000Z", dispatched.id);
    expect(expireStale(db)).toBe(2);

    const rows = listActions(db, { host: "web-01" });
    expect(rows.find((row) => row.id === approved.id)!.state).toBe("expired");
    expect(rows.find((row) => row.id === dispatched.id)!.state).toBe("failed");
    expect(COMMAND_TTL_SECONDS).toBeGreaterThan(60);
    db.close();
  });
});

describe("routes", () => {
  it("queues, approves and lists over HTTP", async () => {
    const { db, app } = harness();
    const created = await app.request("/api/agent/actions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ host: "web-01", action: "service.restart", params: { unit: "nginx" }, note: "t" }),
    });
    expect(created.status).toBe(201);
    const { id } = (await created.json()) as { id: number };

    const approved = await app.request(`/api/agent/actions/${id}/approve`, { method: "POST" });
    expect(approved.status).toBe(200);

    const listed = (await (await app.request("/api/agent/actions?host=web-01")).json()) as {
      actions: Array<{ state: string }>;
      vocabulary: string[];
    };
    expect(listed.actions[0].state).toBe("approved");
    expect(listed.vocabulary).toContain("screen.frame");

    const audit = (await (await app.request("/api/agent/actions/audit")).json()) as { events: unknown[] };
    expect(audit.events.length).toBeGreaterThan(1);
    db.close();
  });

  it("answers 404 for a host with no captured frame, then serves the PNG", async () => {
    const { db, app } = harness();
    expect((await app.request("/api/agent/assets/web-01/screen")).status).toBe(404);

    const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 9, 9]);
    db.query("INSERT INTO agent_frames (host, received_at, bytes, png) VALUES (?, ?, ?, ?)").run(
      "web-01",
      "2026-01-01T00:00:00.000Z",
      png.length,
      png,
    );
    const response = await app.request("/api/agent/assets/web-01/screen");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("image/png");
    expect(new Uint8Array(await response.arrayBuffer())).toEqual(new Uint8Array(png));
    db.close();
  });
});
