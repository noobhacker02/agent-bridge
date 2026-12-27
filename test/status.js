// `cli.js status`: rows, wording, --json, and what a backend doesn't know.
//   node test/status.js      (no Postgres needed)
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { connectAgent, runCli, summary, test } from "./harness.js";
import { relayLocalBackend, sqliteBackend } from "./backends.js";
import { ACTIVE_MS, ago, collectStatus, renderStatus } from "../status.js";

console.log("\n=== status ===");
const rowOf = (out, name) => out.split("\n").find((l) => l.startsWith(name + " "));

await test("local: active agents, everyone's unread count, and mail for an agent that never started", async () => {
  const b = await sqliteBackend();
  const env = b.envFor("human");
  try {
    assert.match((await runCli(["status"], env)).out, /No agents on the bridge yet/);
    const a = await connectAgent(b, "api", { AGENT_DESCRIPTION: "the API" });
    await runCli(["send", "api", "one"], env);
    await runCli(["send", "api", "two"], env);
    await runCli(["send", "later", "for later"], env);
    const out = await runCli(["status"], env);
    assert.equal(out.code, 0, out.err);
    assert.match(rowOf(out.out, "api"), /active\s+just now\s+2\s+the API/);
    assert.match(rowOf(out.out, "later"), /never started\s+-\s+1/);
    assert.doesNotMatch(out.out, /^\?/m);
    await a.call("check_inbox");
    const rows = JSON.parse((await runCli(["status", "--json"], env)).out);
    assert.deepEqual(rows.map((r) => [r.name, r.unread]), [["api", 0], ["later", 1]]);
    await a.close();
  } finally {
    await b.cleanup();
  }
});

await test("relay: other agents' unread counts are shown as unknown, never as 0", async () => {
  const b = await relayLocalBackend();
  try {
    await b.addAgent("api");
    await b.addAgent("web");
    const a = await connectAgent(b, "api");
    await a.call("send_message", { to: b.nameOf("web"), body: "hi" });
    await a.close();
    const out = await runCli(["status"], b.envFor("web"));
    assert.equal(out.code, 0, out.err);
    assert.match(rowOf(out.out, b.nameOf("web")), /\s1\s/);
    assert.match(rowOf(out.out, b.nameOf("api")), /\s\?\s/);
    assert.match(out.out, /only tells an agent its own unread count/);
  } finally {
    await b.cleanup();
  }
});

await test("states: active up to 5 minutes, then idle; no last-seen time is unknown, not idle", async () => {
  const now = Date.parse("2026-01-10T12:00:00Z");
  const seen = (ms) => new Date(now - ms).toISOString();
  const store = {
    unreadCounts: () => ({}),
    listAgents: async () => [{ name: "a", last_seen: seen(ACTIVE_MS) }, { name: "b", last_seen: seen(ACTIVE_MS + 1) }, { name: "c", last_seen: null }],
  };
  assert.deepEqual((await collectStatus(store, now)).map((r) => r.state), ["active", "idle", "unknown"]);
  assert.deepEqual([0, 59_999, 60_000, 3_599_999, 3_600_000, 47 * 3_600_000, 72 * 3_600_000].map(ago), ["just now", "just now", "1 min ago", "59 min ago", "1 h ago", "47 h ago", "3 days ago"]);
});

await test("looking doesn't make a local agent active; elsewhere the caller's row says that it does", async () => {
  const b = await sqliteBackend();
  try {
    await (await connectAgent(b, "api")).close();
    const db = new DatabaseSync(b.envFor("api").AGENT_BRIDGE_DB);
    const old = new Date(Date.now() - 2 * 3_600_000).toISOString();
    db.prepare("UPDATE agents SET last_seen = ? WHERE name = 'api'").run(old);
    assert.match(rowOf((await runCli(["status"], b.envFor("api"))).out, "api"), /idle\s+2 h ago/);
    assert.equal(db.prepare("SELECT last_seen FROM agents WHERE name = 'api'").get().last_seen, old);
    db.close();
  } finally {
    await b.cleanup();
  }
  const now = Date.now();
  const rows = await collectStatus({
    whoami: async () => ({ agent: "a", unread: 0 }),
    listAgents: async () => ["a", "b"].map((name) => ({ name, last_seen: new Date(now).toISOString() })),
  }, now);
  assert.deepEqual(rows.map((r) => r.self), [true, undefined]);
  assert.match(renderStatus(rows, { backend: "relay", now }), /^a = you: this look counts/m);
});

await test("an agent named like a built-in property has 0 unread, not a function", async () => {
  const [row] = await collectStatus({ unreadCounts: () => ({}), listAgents: async () => [{ name: "constructor", last_seen: null }] });
  assert.equal(row.unread, 0);
});

await test("a count the backend calls incomplete is shown with its warning, in the table and in the rows", async () => {
  const rows = await collectStatus({
    whoami: async () => ({ agent: "a", unread: 0, warnings: ["The channel scan is INCOMPLETE"] }),
    listAgents: async () => [{ name: "a", last_seen: null }, { name: "b", last_seen: null }],
  });
  assert.deepEqual(rows.map((r) => r.warnings), [["The channel scan is INCOMPLETE"], undefined]);
  assert.match(renderStatus(rows, { backend: "slack" }), /^WARNING \(a\): The channel scan is INCOMPLETE$/m);
});

await test("another agent's description can't move the cursor, add a line or fill the screen", () => {
  const out = renderStatus([{ name: "a", state: "idle", last_seen: null, unread: 0, description: "x\u001b[2J\r\nfake  active\u202e" + "y".repeat(500) }], { backend: "test" });
  assert.doesNotMatch(out, /[\u001b\r\u202e]/);
  assert.ok(!out.split("\n").some((l) => l.startsWith("fake") || l.length > 130));
});

process.exit(summary() ? 1 : 0);
