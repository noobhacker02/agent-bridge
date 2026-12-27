// Mutations for the Antigravity client and `cli.js status`. Same shape as the entries in test/mutations.js.
const AG = ["test/clients-antigravity.js"];
const ST = ["test/status.js"];
const F = "clients/antigravity.js";

export default [
  { name: "AG the deprecated ephemeralMessage is used", file: F, find: `{ systemMessage: { systemMessage: text } }`, replace: `{ ephemeralMessage: text }`, suite: AG },
  { name: "AG the same note is injected before every model call", file: F, find: `  if (last === now) return false;\n`, replace: ``, suite: AG },
  { name: "AG subagents are told too", file: F, find: `input.rootConversationId !== conversation) return json({});`, replace: `false) return json({});`, suite: AG },
  { name: "AG no conversation id: told on every call", file: F, find: `input?.invocationNum === 0;`, replace: `true;`, suite: AG },
  { name: "AG old state is never removed", file: F, find: `> STATE_MAX_AGE_MS)`, replace: `> Infinity)`, suite: AG },
  { name: "AG note text not capped", file: F, find: `.slice(0, MAX_TEXT)`, replace: ``, suite: AG },
  { name: "AG the user's other servers are dropped", file: F, find: `  mcp.mcpServers ??= {};`, replace: `  mcp.mcpServers = {};`, suite: AG },
  { name: "AG someone else's agent-bridge hook is overwritten", file: F, find: `foreignHooks(events, "", isOurs).length)`, replace: `false)`, suite: AG },
  { name: "AG other hooks in the repo aren't reported", file: F, find: `    for (const [n, h] of Object.entries(hooks)) if (n !== HOOK_NAME)`, replace: `    for (const [n, h] of []) if (n !== HOOK_NAME)`, suite: AG },
  { name: "AG the Windows command starts with a quote", file: F, find: `return "call " + `, replace: `return `, suite: AG },
  { name: "AG a ^ is passed to call", file: F, find: `  if (bad) throw`, replace: `  if (false) throw`, suite: AG },
  { name: "AG the message ids aren't part of what is remembered", file: F, find: `sha(JSON.stringify([text, ids]))`, replace: `sha(text)`, suite: AG },
  { name: "AG the ids aren't fetched", file: "cli.js", find: `if (format === "antigravity" && s.length) ids =`, replace: `if (false) ids =`, suite: AG },
  { name: "AG any cli.js peek... command counts as ours", file: F, find: `peek["']?\\s.*--format["']?\\s+["']?antigravity\\b/`, replace: `peek/`, suite: AG },
  { name: "AG an unreadable hook under our name is overwritten", file: F, find: `Object.values(events).some((v) => !Array.isArray(v))`, replace: `false`, suite: AG },
  { name: "AG the shared skill is planned twice", file: "clients/skill.js", find: `  if (tx.files.some((f) => f.path === dest)) return null;`, replace: `  if (false) return null;`, suite: AG },
  { name: "AG the hook's stdin isn't read", file: "cli.js", find: `      if (format === "antigravity") hookInput = await cursorClient.readHookInput();\n      else if`, replace: `      if`, suite: AG },
  { name: "ST an unknown unread count is shown as 0", file: "status.js", find: `r.unread == null ? "?" : String(r.unread)`, replace: `String(r.unread ?? 0)`, suite: ST },
  { name: "ST mail for an agent that never started is hidden", file: "status.js", find: `    if (!agents.some((a) => a.name === name)) rows.push(`, replace: `    if (false) rows.push(`, suite: ST },
  { name: "ST no last-seen time counts as idle", file: "status.js", find: `Number.isNaN(seen) ? "unknown" :`, replace: ``, suite: ST },
  { name: "ST counts are looked up on the prototype", file: "status.js", find: `(Object.hasOwn(counts, a.name) ? counts[a.name] : 0)`, replace: `(counts[a.name] ?? 0)`, suite: ST },
  { name: "ST the backend's warnings are dropped", file: "status.js", find: `me?.warnings?.length && a.name === me.agent`, replace: `false`, suite: ST },
  { name: "ST status makes the caller's agent active", file: "status.js", find: `store.listAgents({ touch: false })`, replace: `store.listAgents()`, suite: ST },
  { name: "ST control characters reach the terminal", file: "status.js", find: `.replace(/[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]+/gu, " ")`, replace: ``, suite: ST },
];
