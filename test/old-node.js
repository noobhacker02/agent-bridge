// Old Node (22.5-22.12 has node:sqlite only behind --experimental-sqlite): flag logic, init, hook, doctor.
//   node test/old-node.js        (no Postgres needed)
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { needsSqliteFlag, sqliteNodeOptions, hasSqliteFlag, SQLITE_FLAG } from "../sqlite-flag.js";
import { peekHook } from "../clients/common.js";
import { nodeCheck } from "../doctor.js";
import { rmrf, runCli, summary, test } from "./harness.js";

await test("needsSqliteFlag: only Node older than 22.13", () => {
  for (const v of ["20.11.0", "22.5.0", "22.12.0", "22.12.9"]) assert.equal(needsSqliteFlag(v), true, v);
  for (const v of ["22.13.0", "22.14.1", "23.0.0", "24.1.0"]) assert.equal(needsSqliteFlag(v), false, v);
  assert.equal(sqliteNodeOptions("22.12.0"), SQLITE_FLAG);
  assert.equal(sqliteNodeOptions("22.13.0"), undefined);
});

await test("hasSqliteFlag reads NODE_OPTIONS and execArgv", () => {
  assert.equal(hasSqliteFlag("--max-old-space-size=100 --experimental-sqlite"), true);
  assert.equal(hasSqliteFlag("", [SQLITE_FLAG]), true);
  assert.equal(hasSqliteFlag("--experimental-sqlitex"), false);
  assert.equal(hasSqliteFlag(undefined), false);
});

await test("doctor nodeCheck: old Node needs the flag on the local backend only", () => {
  assert.equal(nodeCheck({}, [], "22.12.0").level, "fail");
  assert.match(nodeCheck({}, [], "22.12.0").fix, /NODE_OPTIONS=--experimental-sqlite/);
  assert.equal(nodeCheck({ NODE_OPTIONS: SQLITE_FLAG }, [], "22.12.0").level, "ok");
  assert.equal(nodeCheck({}, [SQLITE_FLAG], "22.12.0").level, "ok");
  assert.equal(nodeCheck({ AGENT_BRIDGE_BACKEND: "relay", RELAY_URL: "https://x.test" }, [], "22.12.0").level, "ok");
  assert.equal(nodeCheck({}, [], "22.13.0").level, "ok");
});

await test("exec-form hook carries the flag only when this Node needs it", () => {
  const h = peekHook({ form: "exec", name: "a", env: { AGENT_NAME: "a", AGENT_BRIDGE_DB: "/x/db" } });
  assert.equal(h.args.includes(SQLITE_FLAG), needsSqliteFlag());
  const r = peekHook({ form: "exec", name: "a", env: { AGENT_NAME: "a", AGENT_BRIDGE_BACKEND: "relay" } });
  assert.equal(r.args.includes(SQLITE_FLAG), false);
});

await test("init writes NODE_OPTIONS into every client's config exactly when this Node needs it", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "agent-bridge-oldnode-"));
  try {
    const home = join(tmp, "home");
    const repo = join(tmp, "repo");
    mkdirSync(home);
    mkdirSync(repo);
    const r = await runCli(["init", repo, "alpha", "--client", "all", "--hook"], { HOME: home, AGENT_BRIDGE_DB: join(tmp, "db.sqlite") });
    assert.equal(r.code, 0, r.err + r.out);
    const want = needsSqliteFlag();
    const mcp = JSON.parse(readFileSync(join(repo, ".mcp.json"), "utf8")).mcpServers.bridge.env;
    const cursor = JSON.parse(readFileSync(join(repo, ".cursor", "mcp.json"), "utf8")).mcpServers.bridge.env;
    const codex = readFileSync(join(repo, ".codex", "config.toml"), "utf8");
    assert.equal(mcp.NODE_OPTIONS, want ? SQLITE_FLAG : undefined);
    assert.equal(cursor.NODE_OPTIONS, want ? SQLITE_FLAG : undefined);
    assert.equal(codex.includes("NODE_OPTIONS"), want);
  } finally {
    rmrf(tmp);
  }
});

await test("doctor <repo> accepts the flag init wrote,", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "agent-bridge-oldnode-"));
  try {
    const home = join(tmp, "home");
    const repo = join(tmp, "repo");
    mkdirSync(home);
    mkdirSync(repo);
    const env = { HOME: home, AGENT_BRIDGE_DB: join(tmp, "db.sqlite") };
    assert.equal((await runCli(["init", repo, "alpha"], env)).code, 0);
    const d = await runCli(["doctor", repo], env);
    assert.doesNotMatch(d.out, /FAILs+Node.js/, d.out);
    assert.doesNotMatch(d.out, /ignored settings/, d.out);
  } finally {
    rmrf(tmp);
  }
});

process.exit(summary() ? 1 : 0);
