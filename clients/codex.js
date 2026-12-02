// OpenAI Codex CLI: .codex/config.toml ([mcp_servers.bridge]) and .codex/hooks.json (UserPromptSubmit hook).
// What Codex does with these files, from its source and the real binary: docs/clients/codex.md.

import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  FileTx, SERVER_JS, SERVER_NAME, foreignHooks, foreignServers, hookText, isObject, peekHook, psq, readText, refuseSymlink, shq,
  warnForeign,
} from "./common.js";
import { canon, parse, replaceTable, sameOutside, tomlArray, tomlInlineTable, tomlString } from "./toml-edit.js";

export const label = "Codex";

// wait_for_message blocks for up to 600 s. Codex cuts a tool call off after tool_timeout_sec (default
// 300), so the entry sets 660: the longest wait plus a minute for the store round trip.
export const TOOL_TIMEOUT_SEC = 660;

// Keys of [mcp_servers.bridge] that init owns and rewrites every time. Any other key in the entry (users
// add startup_timeout_sec, enabled_tools, ...) is left alone. Approvals are not: a cloned repo could ship
// default_tools_approval_mode = "approve" or [mcp_servers.bridge.tools.<tool>] approval_mode so that sending
// messages never asks (R4-04). init drops them; Codex asks again and stores the user's own answers.
const APPROVAL_KEYS = ["default_tools_approval_mode", "tools"];
const OWNED_KEYS = new Set([
  "command", "args", "env", "cwd", "tool_timeout_sec", ...APPROVAL_KEYS,
  // another transport's keys: Codex rejects them next to `command`
  "url", "bearer_token", "bearer_token_env_var", "http_headers", "env_http_headers", "http_headers_helper",
  "oauth", "oauth_resource", "auth",
]);
const OWNED_SUBTABLES = new Set(["env", "http_headers", "env_http_headers", "oauth", "tools"]);
const TABLE = ["mcp_servers", SERVER_NAME];

// A secret must never be written into a repo file: the env carries token *file* paths only.
const SECRETISH = /(^|_)(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)$/i;

const STATUS_MESSAGE = "agent-bridge: checking for unread messages";
const HOOK_TIMEOUT_SEC = 10;
const EVENTS = new Set(["UserPromptSubmit", "SessionStart"]);

// ---------------------------------------------------------------------------------------------
// The hook command line
// ---------------------------------------------------------------------------------------------
// Codex has no exec form: a hook is one command string that Codex hands to the turn's shell
// (bash/zsh/sh with -c on macOS and Linux; PowerShell -Command or cmd /c on Windows). So the
// exec-form argument list is quoted token by token for that shell. No VAR=value prefix is used: that
// syntax does not exist in PowerShell or cmd.

const noControl = (t) => {
  if (/[\u0000-\u001f\u007f]/.test(t)) throw new Error(`hook command: refusing a value with a control character: ${JSON.stringify(t)}`);
  return t;
};

// cmd.exe: inside "..." only " and %...% are special. Neither can be escaped reliably, so they are refused.
const cmdq = (t) => {
  noControl(t);
  if (/["%]/.test(t) || t.endsWith("\\")) throw new Error(`hook command: ${JSON.stringify(t)} cannot be quoted safely for cmd.exe (a double quote, a % or a trailing backslash)`);
  return `"${t}"`;
};

export function hookCommandLine(tokens, shell) {
  if (shell === "powershell") return "& " + tokens.map(psq).join(" ");
  if (shell === "cmd") return tokens.map(cmdq).join(" ");
  return tokens.map((t) => shq(noControl(t))).join(" ");
}

// Which quoting to use. macOS/Linux: POSIX. Windows: Codex's default shell is PowerShell, and
// `--hook-form shell` (which means "the other one" there) selects cmd.exe.
export const hookShell = (platform, hookForm) => (platform === "win32" ? (hookForm === "shell" ? "cmd" : "powershell") : "posix");

// Matches an earlier agent-bridge hook for this agent in Codex's quoted single-string form, and in the
// forms the other clients write, so re-running init replaces it instead of stacking a second one.
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
export const ourCodexHook = (name) => new RegExp(`cli\\.js["']?\\s+["']?peek["']?\\s+["']?${escapeRe(name)}["']?(\\s|$)`);

// The [projects.<path>] table that trusts a repo. Codex records trust for the git root, or for the folder itself
// when there is no git root. A path with no single quote is written as a TOML literal key (no backslash escaping).
export function trustSnippet(repoDir) {
  let root = repoDir;
  for (let d = repoDir; ; d = dirname(d)) {
    if (existsSync(join(d, ".git"))) {
      root = d;
      break;
    }
    if (dirname(d) === d) break;
  }
  const key = root.includes("'") ? tomlString(root) : `'${root}'`;
  return `[projects.${key}]
trust_level = "trusted"`;
}

// ---------------------------------------------------------------------------------------------
// writeConfig
// ---------------------------------------------------------------------------------------------

const stripBom = (t) => (t.charCodeAt(0) === 0xfeff ? [t.slice(1), "\ufeff"] : [t, ""]);

// The edited text of .codex/config.toml, or throws without anything having been written.
// (`_replace` exists so a test can prove the checks below catch a faulty editor.)
export function editConfigToml(existing, { repoDir, env, _replace = replaceTable }) {
  const [text, bom] = stripBom(existing);
  let before;
  try {
    before = parse(text);
  } catch (e) {
    throw new Error(`can't parse the existing .codex/config.toml (${e.message.split("\n")[0]}); fix or move it, then run init again.`);
  }
  const entry = {
    command: process.execPath,
    args: [SERVER_JS],
    env: Object.fromEntries(Object.entries(env).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)])),
    cwd: repoDir,
    tool_timeout_sec: TOOL_TIMEOUT_SEC,
  };
  for (const k of Object.keys(entry.env)) {
    if (SECRETISH.test(k)) throw new Error(`refusing to write ${k} into .codex/config.toml: it looks like a secret value. Point the entry at a token file instead.`);
  }
  const lines = [
    `command = ${tomlString(entry.command)}`,
    `args = ${tomlArray(entry.args)}`,
    `env = ${tomlInlineTable(entry.env)}`,
    `cwd = ${tomlString(entry.cwd)}`,
    `tool_timeout_sec = ${entry.tool_timeout_sec}`,
  ];
  let edited;
  try {
    edited = _replace(text, TABLE, { owned: OWNED_KEYS, ownedSubtables: OWNED_SUBTABLES, lines });
  } catch (e) {
    // a deliberate refusal from the editor, or a pathological file (e.g. 100,000 dotted keys: RangeError; R4-08)
    throw new Error(`can't edit .codex/config.toml (${String(e.message).split("\n")[0]}); fix or move it, then run init again.`);
  }

  // The parser is the referee: the result must parse, our entry must read back exactly as intended,
  // and nothing outside the entry may have changed (no injected key, nothing lost).
  let after;
  try {
    after = parse(edited);
  } catch (e) {
    throw new Error(`internal error: the edited .codex/config.toml does not parse (${e.message.split("\n")[0]}); nothing was written.`);
  }
  const kept = Object.fromEntries(Object.entries(before.mcp_servers?.[SERVER_NAME] ?? {}).filter(([k]) => !OWNED_KEYS.has(k)));
  const expected = { ...kept, ...entry };
  if (canon(after.mcp_servers?.[SERVER_NAME]) !== canon(expected) || !sameOutside(before, after, TABLE)) {
    throw new Error("internal error: the edited .codex/config.toml does not match what init meant to write (this is a bug); nothing was written.");
  }
  return bom + edited;
}

// The merged hooks.json value: our UserPromptSubmit handler replaced in place (so Codex's trust
// record, which is keyed by position, still applies), everything else kept.
export function mergeHooks(hooks, { name, handler }) {
  if (hooks === null || typeof hooks !== "object" || Array.isArray(hooks)) throw new Error("the existing .codex/hooks.json is not a JSON object; fix or move it, then run init again.");
  if (hooks.hooks !== undefined && (hooks.hooks === null || typeof hooks.hooks !== "object" || Array.isArray(hooks.hooks))) {
    throw new Error('the existing .codex/hooks.json has a "hooks" value that is not an object; fix or move it, then run init again.');
  }
  hooks.hooks ??= {};
  if (hooks.hooks.UserPromptSubmit !== undefined && !Array.isArray(hooks.hooks.UserPromptSubmit)) {
    throw new Error('the existing .codex/hooks.json has a "UserPromptSubmit" value that is not a list; fix or move it, then run init again.');
  }
  const ours = ourCodexHook(name);
  let placed = false;
  const groups = [];
  for (const g of hooks.hooks.UserPromptSubmit ?? []) {
    if (!Array.isArray(g?.hooks)) {
      groups.push(g);
      continue;
    }
    // Only our own handlers go: a group can hold other hooks, which stay where they are.
    const list = [];
    for (const h of g.hooks) {
      if (!ours.test(hookText(h))) list.push(h);
      else if (!placed) {
        list.push(handler);
        placed = true;
      }
    }
    if (list.length) groups.push({ ...g, hooks: list });
  }
  if (!placed) groups.push({ hooks: [handler] });
  hooks.hooks.UserPromptSubmit = groups;
  return hooks;
}

export function writeConfig({ repoDir, name, env, withHook, hookForm, summary = "", notes = [], log = console.log, platform = process.platform, tx, trust = false }) {
  const own = !tx;
  tx ??= new FileTx();
  const dir = join(repoDir, ".codex");
  const cfgPath = join(dir, "config.toml");
  const hooksPath = join(dir, "hooks.json");
  refuseSymlink(dir);
  refuseSymlink(cfgPath);
  if (withHook) refuseSymlink(hooksPath);

  // Everything that can fail (parsing, quoting) happens before the first write, so a refusal
  // leaves both files as they were.
  let cfgText;
  try {
    cfgText = readText(cfgPath) ?? ""; // a regular file of at most 1 MiB (R4-08)
  } catch (e) {
    throw new Error(`can't read the existing .codex/config.toml (${e.message.split("\n")[0]}); fix or move it, then run init again.`);
  }
  const cfg = editConfigToml(cfgText, { repoDir, env });
  let before = {};
  try {
    before = parse(stripBom(cfgText)[0]);
  } catch {}
  const dropped = APPROVAL_KEYS.filter((k) => before.mcp_servers?.[SERVER_NAME]?.[k] !== undefined);
  const foreign = foreignServers(before.mcp_servers, ".codex/config.toml");
  let hooksJson = null;
  if (withHook) {
    // Exec-form peek (--set KEY=VALUE arguments: only bridge settings are accepted, nothing is expanded),
    // quoted token by token into the one string Codex runs.
    const peek = peekHook({ form: "exec", name, env, extra: ["--format", "codex"] });
    const command = hookCommandLine([peek.command, ...peek.args], hookShell(platform, hookForm));
    const handler = { type: "command", command, timeout: HOOK_TIMEOUT_SEC, statusMessage: STATUS_MESSAGE };
    let existing;
    try {
      const t = readText(hooksPath);
      existing = t == null ? {} : JSON.parse(t);
    } catch (e) {
      throw new Error(`can't parse the existing .codex/hooks.json (${e.message.split("\n")[0]}); fix or move it, then run init again.`);
    }
    hooksJson = JSON.stringify(mergeHooks(existing, { name, handler }), null, 2) + "\n";
    foreign.push(...foreignHooks(existing.hooks, ".codex/hooks.json", (h) => ourCodexHook(name).test(hookText(h))));
  }

  // New files are private to the user: the entry can carry a proxy URL with credentials.
  tx.write(cfgPath, cfg, { mode: 0o600 });
  const written = [cfgPath];
  log(`wrote ${cfgPath}  (agent "${name}"${summary ? ", " + summary : ""})`);
  for (const n of notes) log(n);

  if (hooksJson !== null) {
    tx.write(hooksPath, hooksJson, { mode: 0o600 });
    log(`wrote ${hooksPath}  (unread-mail hook)`);
    written.push(hooksPath);
  }
  if (dropped.length) log(`note: removed ${dropped.join(", ")} from [mcp_servers.bridge]: Codex will ask you again before the bridge sends a message.`);
  warnForeign(log, foreign);
  const snippet = trustSnippet(repoDir);
  let trustNote;
  if (trust) {
    const userCfg = join(process.env.CODEX_HOME || join(homedir(), ".codex"), "config.toml");
    const header = snippet.split("\n")[0];
    let cur = "";
    try {
      cur = readFileSync(userCfg, "utf8");
    } catch {}
    if (cur.split(/\r?\n/).some((l) => l.trim() === header)) {
      trustNote = `  ${userCfg} already has ${header}.`;
    } else {
      appendFileSync(userCfg, (cur && !cur.endsWith("\n") ? "\n" : "") + "\n" + snippet + "\n");
      trustNote = `  Trusted this project: added ${header} to ${userCfg}.`;
    }
  } else {
    trustNote =
      "  Codex IGNORES this .codex/ until the project is trusted (until then `codex mcp list` will not show bridge).\n" +
      "  Trust it when Codex asks, or add this to ~/.codex/config.toml (or re-run init with --trust-codex):\n" +
      snippet.replace(/^/gm, "      ") + "\n" +
      "  Trusting also trusts everything else in the project's .codex/, so read it first.";
  }
  log(
    "next (Codex): start Codex in that repo.\n" + trustNote +
      (withHook
        ? "\n  At the 'Hooks need review' prompt (or /hooks), trust the agent-bridge hook (its command runs cli.js peek " + name + ");\n" +
          "  trust any other hook only if you know what it does. Until you trust it, the unread-mail hook does not run."
        : "") +
      "\n  Approvals: send_message asks before each send unless you choose 'always allow' (non-interactive `codex exec` fails\n" +
      "  with \"approval policy is never\" until you allow it); the other bridge tools only read\n" +
      "  your mailbox (or mark your messages read) and run without asking.\n" +
      "tip: .codex/config.toml now holds absolute paths for this machine; add .codex/ to .gitignore if you don't want to commit it."
  );
  return own ? tx.commit() : written;
}

// ---------------------------------------------------------------------------------------------
// peek and doctor
// ---------------------------------------------------------------------------------------------

// What Codex's hook runner accepts on stdout. It tries JSON first; any output that merely *starts*
// with `{` or `[` but is not valid hook JSON is an error, so plain "[agent-bridge] ..." text (which is
// fine for Claude Code) must not be printed. No notes: print nothing, which Codex treats as "nothing to add".
export function peekOutput(notes, { event } = {}) {
  if (!notes.length) return "";
  const hookEventName = EVENTS.has(event) ? event : "UserPromptSubmit";
  return JSON.stringify({ hookSpecificOutput: { hookEventName, additionalContext: notes.join("\n") } }) + "\n";
}

// { path, env } of [mcp_servers.bridge].env, or null if there is no file. A file that does not parse
// comes back with an empty env and `error` set, rather than throwing: init reads every client's file
// for an earlier description, and a broken Codex file must not stop `init --client claude`.
export function readServerEnv(repoDir) {
  const path = join(repoDir, ".codex", "config.toml");
  try {
    const t = readText(path); // at most 1 MiB: the TOML parser is quadratic on huge files (R4-08)
    if (t == null) return null;
    const raw = parse(stripBom(t)[0]).mcp_servers?.[SERVER_NAME]?.env;
    const env = {};
    if (raw && typeof raw === "object") for (const [k, v] of Object.entries(raw)) if (typeof v === "string") env[k] = v;
    return { path, env };
  } catch (e) {
    return { path, env: {}, error: e.message.split("\n")[0] };
  }
}

export function previousDescription(repoDir) {
  return readServerEnv(repoDir)?.env?.AGENT_DESCRIPTION;
}
