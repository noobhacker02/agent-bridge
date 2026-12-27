// Google Antigravity (App, CLI `agy`, IDE): .agents/mcp_config.json (workspace MCP servers) and .agents/hooks.json
// (unread-mail hook). See clients/common.js for the module interface and docs/clients/antigravity.md for the sources.
//
// The hook is PreInvocation: Antigravity runs it before EVERY model call, passes JSON on stdin and expects JSON on
// stdout. What it injects stays in the conversation, so the same note must not be repeated on each call: the note last
// given to a conversation is remembered in ~/.agent-bridge/hook-state (as a hash, with the unread messages' ids) and only a
// changed one is injected.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { hookCommandLine } from "./codex.js";
import {
  FileTx, SERVER_JS, SERVER_NAME, foreignHooks, foreignServers, hookText, isObject, peekHook, readConfigObject, readText,
  refuseSymlink, warnForeign,
} from "./common.js";

export const label = "Antigravity";

// hooks.json is { "<hook name>": { "<event>": [handlers] } }; this is our hook's name.
export const HOOK_NAME = "agent-bridge";
export const EVENT = "PreInvocation";
const HOOK_TIMEOUT_SEC = 10;
const MAX_TEXT = 8000;
const STATE_MAX_AGE_MS = 7 * 24 * 3600 * 1000;
// Exactly what hookCommand() writes, so another tool's `cli.js peek-something` isn't taken for ours.
const PEEK_COMMAND = /cli\.js["']?\s+["']?peek["']?\s.*--format["']?\s+["']?antigravity\b/;

const paths = (repoDir) => ({
  dir: join(repoDir, ".agents"),
  mcp: join(repoDir, ".agents", "mcp_config.json"),
  hooks: join(repoDir, ".agents", "hooks.json"),
});

// One command string, run by sh (macOS/Linux) or cmd.exe (Windows). cmd.exe strips the first and last quote of a line
// that starts with one, so the Windows form starts with `call`; `call` doubles a ^, which is therefore refused.
export function hookCommand({ form, name, env, platform = process.platform, nodePath = process.execPath }) {
  const extra = ["--format", "antigravity"];
  if (platform !== "win32" && form === "shell") return peekHook({ form, name, env, extra, nodePath }).command;
  const h = peekHook({ form: "exec", name, env, extra, nodePath });
  const tokens = [h.command, ...h.args];
  if (platform !== "win32") return hookCommandLine(tokens, "posix");
  const bad = tokens.find((t) => t.includes("^"));
  if (bad) throw new Error(`hook command: ${JSON.stringify(bad)} cannot be quoted safely for cmd.exe (a ^)`);
  return "call " + hookCommandLine(tokens, "cmd");
}

export function writeConfig({ repoDir, name, env, withHook, hookForm, summary = "", notes = [], log = console.log, tx }) {
  const own = !tx;
  tx ??= new FileTx();
  const p = paths(repoDir);
  // Everything is checked and merged in memory first, so a refusal leaves the repo untouched.
  refuseSymlink(p.dir);
  refuseSymlink(p.mcp);
  if (withHook) refuseSymlink(p.hooks);

  const mcp = readConfigObject(p.mcp);
  mcp.mcpServers ??= {};
  if (!isObject(mcp.mcpServers)) throw new Error(`${p.mcp}: "mcpServers" must be an object. Fix the file, then re-run init.`);
  const foreign = foreignServers(mcp.mcpServers, ".agents/mcp_config.json");
  mcp.mcpServers[SERVER_NAME] = { command: process.execPath, args: [SERVER_JS], env, cwd: repoDir };

  let hooks;
  if (withHook) {
    hooks = readConfigObject(p.hooks);
    const isOurs = (x) => PEEK_COMMAND.test(hookText(x));
    // Somebody else's hook that happens to use our name is not ours to replace, nor is anything we can't read as ours.
    const { enabled, ...events } = isObject(hooks[HOOK_NAME]) ? hooks[HOOK_NAME] : {};
    if (
      hooks[HOOK_NAME] !== undefined &&
      (!isObject(hooks[HOOK_NAME]) || Object.values(events).some((v) => !Array.isArray(v)) || foreignHooks(events, "", isOurs).length)
    ) {
      throw new Error(`${p.hooks}: "${HOOK_NAME}" holds something agent-bridge didn't write. Rename it, then re-run init.`);
    }
    for (const [n, h] of Object.entries(hooks)) if (n !== HOOK_NAME) foreign.push(...foreignHooks(h, `.agents/hooks.json "${n}"`, () => false));
    if (enabled === false) log(`${p.hooks}: the "${HOOK_NAME}" hook was turned off ("enabled": false); --hook turns it on again.`);
    hooks[HOOK_NAME] = { [EVENT]: [{ type: "command", command: hookCommand({ form: hookForm, name, env }), timeout: HOOK_TIMEOUT_SEC }] };
  }

  tx.write(p.mcp, JSON.stringify(mcp, null, 2) + "\n");
  const written = [p.mcp];
  log(`wrote ${p.mcp}  (agent "${name}"${summary ? ", " + summary : ""})`);
  for (const n of notes) log(n);
  if (withHook) {
    tx.write(p.hooks, JSON.stringify(hooks, null, 2) + "\n");
    log(`wrote ${p.hooks}  (unread-mail hook: ${EVENT})`);
    written.push(p.hooks);
  }
  warnForeign(log, foreign);
  log(
    "next (Antigravity): open the repo in Antigravity (or run `agy` in it) and trust the workspace; until then it ignores\n" +
      "  .agents/mcp_config.json and .agents/hooks.json. /mcp should list 'bridge'. Its tools ask for approval by default.\n" +
      "tip: both files now hold absolute paths for this machine; add them to .gitignore if you don't want to commit them."
  );
  return own ? tx.commit() : written;
}

// { path, env }, null without a file; a file that can't be read or parsed gives an empty env and `error` (R4-05).
export function readServerEnv(repoDir) {
  const path = paths(repoDir).mcp;
  try {
    const t = readText(path);
    if (t == null) return null;
    const env = JSON.parse(t)?.mcpServers?.[SERVER_NAME]?.env;
    return { path, env: Object.fromEntries(Object.entries(isObject(env) ? env : {}).filter(([, v]) => typeof v === "string")) };
  } catch (e) {
    return { path, env: {}, error: e.message.split("\n")[0] };
  }
}

// ------------------------------------------------------------------ what the hook prints
const json = (o) => JSON.stringify(o) + "\n";
const sha = (t) => createHash("sha256").update(t).digest("hex");

// Is `text` about the messages `ids` new for this conversation? Remembers it if so. The ids matter: "1 from api" can be
// about another message than last time, read and replaced between two model calls. Throws if the state can't be stored.
function isNews(text, ids, conversation, agent, dir) {
  const file = join(dir, `antigravity-${sha(`${agent ?? ""}\n${conversation}`).slice(0, 32)}`);
  let last = null;
  try {
    last = readFileSync(file, "utf8");
  } catch {}
  const now = sha(JSON.stringify([text, ids]));
  if (last === now) return false;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, now, { mode: 0o600 });
  renameSync(tmp, file);
  for (const f of readdirSync(dir)) {
    if (!f.startsWith("antigravity-")) continue;
    try {
      if (Date.now() - statSync(join(dir, f)).mtimeMs > STATE_MAX_AGE_MS) rmSync(join(dir, f), { force: true });
    } catch {}
  }
  return true;
}

// Always one line of valid JSON; {} when there is nothing to say. `ids`: the unread messages the notes are about.
export function peekOutput(notes, { input, agent, ids = [], stateDir = join(homedir(), ".agent-bridge", "hook-state") } = {}) {
  const text = notes.join("\n").slice(0, MAX_TEXT).toWellFormed();
  if (!text) return json({});
  const conversation = typeof input?.conversationId === "string" ? input.conversationId : "";
  // A subagent shares this agent's mailbox; only the top-level conversation is told, or both would answer the mail.
  if (conversation && typeof input.rootConversationId === "string" && input.rootConversationId && input.rootConversationId !== conversation) return json({});
  let news;
  try {
    if (!conversation) throw new Error("no conversation to remember");
    news = isNews(text, ids, conversation, agent, stateDir);
  } catch {
    news = input?.invocationNum === 0; // nothing to compare with: the first model call only
  }
  return json(news ? { injectSteps: [{ systemMessage: { systemMessage: text } }] } : {});
}
