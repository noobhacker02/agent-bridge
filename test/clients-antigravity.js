// Antigravity client suite: `init --client antigravity`, and the hook run the way Antigravity documents it.
//   node test/clients-antigravity.js      (no Postgres needed)
//
// The contract comes from Google's docs (antigravity.google/docs/hooks and /docs/mcp, read 2026-12-27; see
// docs/clients/antigravity.md): the command runs through sh or cmd.exe, gets camelCase JSON on stdin, and answers with
// JSON on stdout. The real Antigravity is not started here (it needs a Google sign-in); docs/clients/antigravity.md says what
// was checked with it by hand.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { IS_WIN, baseEnv, connectAgent, rmrf, runCli, skip, summary, test } from "./harness.js";
import * as antigravity from "../clients/antigravity.js";

const tmp = mkdtempSync(join(tmpdir(), "agent-bridge-antigravity-"));
const HOME = join(tmp, "home");
mkdirSync(HOME);
const STATE = join(HOME, ".agent-bridge", "hook-state");
let n = 0;
const repo = () => {
  const d = join(tmp, `it's repo ${++n}`); // a space and a quote: the hook command must survive both
  mkdirSync(d);
  return d;
};
const newEnv = () => ({ HOME, AGENT_BRIDGE_DB: join(tmp, `bridge ${++n}.db`) });
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));
const mcpPath = (r) => join(r, ".agents", "mcp_config.json");
const hooksPath = (r) => join(r, ".agents", "hooks.json");
const init = (r, env, ...more) => runCli(["init", r, "web", "--client", "antigravity", "--hook", ...more], env);
const send = (env, text) => runCli(["send", "web", text], env);
const input = (conversationId, invocationNum = 0, extra = {}) => ({
  invocationNum, initialNumSteps: 1, hookEventName: "PreInvocation", conversationId, rootConversationId: conversationId, ...extra,
});

// Runs the hooks.json command through the platform's shell with `payload` on stdin; stdout must be one JSON object
// that holds only documented fields. Returns the injected text, or null.
async function runHook(r, payload) {
  const [handler] = readJson(hooksPath(r))["agent-bridge"].PreInvocation;
  const { out, err, code } = await new Promise((resolve) => {
    const p = spawn(handler.command, { shell: true, cwd: r, env: baseEnv(HOME) });
    let out = "", err = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (err += d));
    p.stdin.on("error", () => {});
    p.stdin.end(typeof payload === "string" ? payload : JSON.stringify(payload));
    p.on("close", (code) => resolve({ out, err, code }));
  });
  assert.equal(code, 0, err);
  assert.equal(out.trim().split("\n").length, 1, out);
  const o = JSON.parse(out);
  if (!Object.keys(o).length) return null;
  assert.deepEqual(Object.keys(o), ["injectSteps"]);
  assert.equal(o.injectSteps.length, 1);
  assert.deepEqual(Object.keys(o.injectSteps[0]), ["systemMessage"], "ephemeralMessage is deprecated");
  return o.injectSteps[0].systemMessage.systemMessage;
}

try {
  console.log("\n=== antigravity: init ===");

  await test("init writes .agents/mcp_config.json, hooks.json and the skill, and no other tool's files", async () => {
    const r = repo(), env = newEnv();
    const out = await init(r, env);
    assert.equal(out.code, 0, out.err);
    const e = readJson(mcpPath(r)).mcpServers.bridge;
    assert.equal(e.command, process.execPath);
    assert.match(e.args[0], /server\.js$/);
    assert.equal(e.env.AGENT_NAME, "web");
    assert.equal(e.cwd, r);
    const h = readJson(hooksPath(r));
    assert.deepEqual(Object.keys(h), ["agent-bridge"]);
    assert.deepEqual(Object.keys(h["agent-bridge"]), ["PreInvocation"]);
    assert.equal(h["agent-bridge"].PreInvocation[0].type, "command");
    assert.equal(h["agent-bridge"].PreInvocation[0].timeout, 10);
    assert.ok(existsSync(join(r, ".agents", "skills", "agent-bridge", "SKILL.md")));
    for (const f of [".mcp.json", ".claude", ".cursor", ".codex"]) assert.ok(!existsSync(join(r, f)), f);
    assert.match(out.out, /trust the workspace/);
  });

  await test("the user's servers, hooks and unknown keys are kept and reported; re-running init changes nothing", async () => {
    const r = repo(), env = newEnv();
    mkdirSync(join(r, ".agents"));
    writeFileSync(mcpPath(r), JSON.stringify({ x: 1, mcpServers: { mine: { command: "my-server" }, far: { serverUrl: "https://far.example/mcp" } } }));
    writeFileSync(hooksPath(r), JSON.stringify({ lint: { PreToolUse: [{ matcher: "run_command", hooks: [{ command: "./lint.sh" }] }] } }));
    const out = await init(r, env);
    assert.equal(out.code, 0, out.err);
    assert.match(out.out, /WARNING[\s\S]*my-server[\s\S]*far\.example[\s\S]*lint\.sh/);
    assert.equal(readJson(mcpPath(r)).x, 1);
    assert.deepEqual(readJson(mcpPath(r)).mcpServers.mine, { command: "my-server" });
    assert.equal(readJson(hooksPath(r)).lint.PreToolUse[0].hooks[0].command, "./lint.sh");
    const before = [readFileSync(mcpPath(r), "utf8"), readFileSync(hooksPath(r), "utf8")];
    assert.equal((await init(r, env)).code, 0);
    assert.deepEqual([readFileSync(mcpPath(r), "utf8"), readFileSync(hooksPath(r), "utf8")], before);
    const h = readJson(hooksPath(r)); // our own hook, turned off by the user: --hook says that it turns it on
    h["agent-bridge"].enabled = false;
    writeFileSync(hooksPath(r), JSON.stringify(h));
    assert.match((await init(r, env)).out, /was turned off/);
    assert.equal(readFileSync(hooksPath(r), "utf8"), before[1]);
  });

  await test("a file init can't merge into, or someone else's \"agent-bridge\" hook, is refused and nothing is written", async () => {
    for (const [file, text] of [
      [mcpPath, "{ nope"], [mcpPath, "[]"], [mcpPath, '{"mcpServers":[]}'], [hooksPath, "[]"],
      [hooksPath, '{"agent-bridge":{"Stop":[{"command":"other"}]}}'], [hooksPath, '{"agent-bridge":7}'],
      [hooksPath, '{"agent-bridge":{"PreInvocation":"custom-command","enabled":false}}'], [hooksPath, '{"agent-bridge":{"Stop":"my-script"}}'],
      [hooksPath, '{"agent-bridge":{"PreInvocation":[{"command":"node /other/cli.js peek-cache"}]}}'],
      [hooksPath, '{"agent-bridge":{"PreInvocation":[{"command":"node /other/cli.js peek web --format cursor"}]}}'],
    ]) {
      const r = repo();
      mkdirSync(join(r, ".agents"));
      writeFileSync(file(r), text);
      const out = await init(r, newEnv());
      assert.notEqual(out.code, 0, text);
      assert.equal(readFileSync(file(r), "utf8"), text);
      assert.deepEqual(readdirSync(join(r, ".agents")).length, 1, text);
    }
  });

  if (IS_WIN) skip("init refuses to write through a symlinked .agents", "symlinks need extra rights on Windows");
  else
    await test("init refuses to write through a symlinked .agents", async () => {
      const r = repo(), elsewhere = repo();
      symlinkSync(elsewhere, join(r, ".agents"));
      const out = await init(r, newEnv());
      assert.notEqual(out.code, 0);
      assert.match(out.err, /symlink/);
      assert.deepEqual(readdirSync(elsewhere), []);
    });

  await test("--client codex,antigravity: one shared skill file, written once, no backup", async () => {
    const r = repo();
    const out = await runCli(["init", r, "web", "--client", "codex,antigravity"], newEnv());
    assert.equal(out.code, 0, out.err);
    assert.equal(out.out.match(/agent-bridge skill/g).length, 1);
    assert.deepEqual(readdirSync(join(r, ".agents", "skills", "agent-bridge")), ["SKILL.md"]);
  });

  await test("doctor --client antigravity reads the generated file", async () => {
    const r = repo(), env = newEnv();
    await init(r, env);
    const out = await runCli(["doctor", r, "--client", "antigravity"], env);
    assert.match(out.out, /mcp_config\.json/);
    assert.match(out.out, /web/);
  });

  await test("the Windows command starts with `call`, quotes every word, and refuses what cmd.exe can't quote", () => {
    const cmd = (nodePath) => antigravity.hookCommand({ form: "exec", name: "web", env: { AGENT_BRIDGE_DB: "C:\\My Data\\b.db" }, platform: "win32", nodePath });
    const c = cmd("C:\\Program Files\\nodejs\\node.exe");
    assert.ok(c.startsWith('call "C:\\Program Files\\nodejs\\node.exe" "'), c);
    assert.match(c, /"AGENT_BRIDGE_DB=C:\\My Data\\b\.db"$/);
    for (const bad of ["C:\\%TEMP%\\node.exe", 'C:\\a"b\\node.exe', "C:\\a^b\\node.exe"]) assert.throws(() => cmd(bad), /cannot be quoted safely/, bad);
  });

  console.log("\n=== antigravity: the unread-mail hook ===");

  await test("mail is announced once per conversation, again when it changes, and again after it was read", async () => {
    const r = repo(), env = newEnv();
    await init(r, env);
    assert.equal(await runHook(r, input("c1")), null, "no mail");
    await send(env, "one");
    assert.match(await runHook(r, input("c1", 1)), /1 from human/);
    assert.equal(await runHook(r, input("c1", 2)), null, "the note is already in the conversation");
    assert.match(await runHook(r, input("c2")), /1 from human/, "another conversation hasn't seen it");
    await send(env, "two");
    assert.match(await runHook(r, input("c1", 3)), /2 from human/);
    const web = await connectAgent({ envFor: () => ({ AGENT_NAME: "web", AGENT_BRIDGE_DB: env.AGENT_BRIDGE_DB }) }, "web");
    await web.call("check_inbox");
    await web.close();
    assert.equal(await runHook(r, input("c1", 4)), null, "all read");
    await send(env, "three");
    await send(env, "four");
    assert.match(await runHook(r, input("c1", 5)), /2 from human/, "same wording as before, but new mail");
    // read and replaced between two model calls: the hook never sees an empty mailbox, and the note reads the same
    const again = await connectAgent({ envFor: () => ({ AGENT_NAME: "web", AGENT_BRIDGE_DB: env.AGENT_BRIDGE_DB }) }, "web");
    await again.call("check_inbox");
    await again.close();
    await send(env, "five");
    await send(env, "six");
    assert.match(await runHook(r, input("c1", 6)), /2 from human/, "other messages behind the same wording");
    assert.equal(await runHook(r, input("c1", 7)), null);
  });

  await test("--hook-form exec works too", async () => {
    const r = repo(), env = newEnv();
    assert.equal((await init(r, env, "--hook-form", "exec")).code, 0);
    await send(env, "hi");
    assert.match(await runHook(r, input("exec")), /1 from human/);
  });

  await test("a subagent is not told about the mail", async () => {
    const r = repo(), env = newEnv();
    await init(r, env);
    await send(env, "hi");
    assert.equal(await runHook(r, input("child", 0, { rootConversationId: "parent" })), null);
  });

  await test("without a usable conversation id only the first model call is told", async () => {
    const r = repo(), env = newEnv();
    await init(r, env);
    await send(env, "hi");
    assert.match(await runHook(r, input(undefined, 0)), /1 from human/);
    assert.equal(await runHook(r, input(undefined, 1)), null);
    assert.equal(await runHook(r, "not json"), null);
    assert.equal(await runHook(r, ""), null);
  });

  await test("a broken bridge answers {} and doesn't make the hook forget what it announced", async () => {
    const r = repo(), env = newEnv();
    await init(r, env);
    await send(env, "hi");
    assert.match(await runHook(r, input("flaky")), /1 from human/);
    const good = readFileSync(hooksPath(r), "utf8");
    const h = JSON.parse(good);
    const file = env.AGENT_BRIDGE_DB.split(/[\\/]/).pop();
    h["agent-bridge"].PreInvocation[0].command = h["agent-bridge"].PreInvocation[0].command.replace(file, `${file}${IS_WIN ? "\\" : "/"}no.db`);
    writeFileSync(hooksPath(r), JSON.stringify(h));
    assert.equal(await runHook(r, input("flaky", 1)), null);
    writeFileSync(hooksPath(r), good);
    assert.equal(await runHook(r, input("flaky", 2)), null, "announced twice");
  });

  await test("the remembered state is a hash under ~/.agent-bridge with a safe name, and old entries go away", async () => {
    const dir = join(tmp, "state");
    const say = (id, text = "note") => JSON.parse(antigravity.peekOutput([text], { input: input(id), agent: "web", stateDir: dir }));
    assert.ok(say("../../evil").injectSteps);
    const [f, ...rest] = readdirSync(dir);
    assert.deepEqual(rest, []);
    assert.match(f, /^antigravity-[0-9a-f]{32}$/);
    assert.match(readFileSync(join(dir, f), "utf8"), /^[0-9a-f]{64}$/);
    utimesSync(join(dir, f), 1, 1);
    say("new");
    assert.ok(!existsSync(join(dir, f)));
    assert.ok(readdirSync(STATE).length > 0, "the real hook keeps its state in the user's home");
  });

  await test("an unwritable state folder falls back to the first model call; a huge note is capped", () => {
    const file = join(tmp, "not-a-dir");
    writeFileSync(file, "");
    const at = (num, text = "note") => JSON.parse(antigravity.peekOutput([text], { input: input("c", num), agent: "web", stateDir: file }));
    assert.ok(at(0).injectSteps);
    assert.deepEqual(at(1), {});
    assert.equal(at(0, "x".repeat(50_000)).injectSteps[0].systemMessage.systemMessage.length, 8000);
  });
} finally {
  rmrf(tmp);
}

process.exit(summary() ? 1 : 0);
