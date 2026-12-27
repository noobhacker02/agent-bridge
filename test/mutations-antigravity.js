// Mutations for the Antigravity client and `cli.js status`. Same shape as the entries in test/mutations.js.
const AG = ["test/clients-antigravity.js"];
const ST = ["test/status.js"];
const F = "clients/antigravity.js";

export default [
  { name: "AG the deprecated ephemeralMessage is used", file: F, find: `{ systemMessage: { systemMessage: text } }`, replace: `{ ephemeralMessage: text }`, suite: AG },
  { name: "AG the same note is injected before every model call", file: F, find: `  if (last === now) return false;\n`, replace: ``, suite: AG },
  { name: "AG read mail isn't forgotten (new mail with the same wording is missed)", file: F, find: `    rmSync(file, { force: true });\n    return false;`, replace: `    return false;`, suite: AG },
  { name: "AG a broken bridge counts as no mail (announced twice)", file: F, find: `  if (!text && !checked) return json({});\n`, replace: ``, suite: AG },
  { name: "AG subagents are told too", file: F, find: `input.rootConversationId !== conversation) return json({});`, replace: `false) return json({});`, suite: AG },
  { name: "AG no conversation id: told on every call", file: F, find: `text !== "" && input?.invocationNum === 0;`, replace: `text !== "";`, suite: AG },
  { name: "AG old state is never removed", file: F, find: `> STATE_MAX_AGE_MS)`, replace: `> Infinity)`, suite: AG },
  { name: "AG note text not capped", file: F, find: `.slice(0, MAX_TEXT)`, replace: ``, suite: AG },
  { name: "AG the user's other servers are dropped", file: F, find: `  mcp.mcpServers ??= {};`, replace: `  mcp.mcpServers = {};`, suite: AG },
  { name: "AG someone else's agent-bridge hook is overwritten", file: F, find: `    if (hooks[HOOK_NAME] !== undefined && (`, replace: `    if (false && (`, suite: AG },
  { name: "AG other hooks in the repo aren't reported", file: F, find: `    for (const [n, h] of Object.entries(hooks)) if (n !== HOOK_NAME)`, replace: `    for (const [n, h] of []) if (n !== HOOK_NAME)`, suite: AG },
  { name: "AG the Windows command starts with a quote", file: F, find: `return "call " + `, replace: `return `, suite: AG },
  { name: "AG a ^ is passed to call", file: F, find: `  if (bad) throw`, replace: `  if (false) throw`, suite: AG },
  { name: "AG the shared skill is planned twice", file: "clients/skill.js", find: `  if (tx.files.some((f) => f.path === dest)) return null;`, replace: `  if (false) return null;`, suite: AG },
  { name: "AG the hook's stdin isn't read", file: "cli.js", find: `      if (format === "antigravity") hookInput = await cursorClient.readHookInput();\n      else if`, replace: `      if`, suite: AG },
  { name: "ST an unknown unread count is shown as 0", file: "status.js", find: `r.unread == null ? "?" : String(r.unread)`, replace: `String(r.unread ?? 0)`, suite: ST },
  { name: "ST mail for an agent that never started is hidden", file: "status.js", find: `    if (!agents.some((a) => a.name === name)) rows.push(`, replace: `    if (false) rows.push(`, suite: ST },
  { name: "ST no last-seen time counts as idle", file: "status.js", find: `Number.isNaN(seen) ? "unknown" :`, replace: ``, suite: ST },
  { name: "ST control characters reach the terminal", file: "status.js", find: `.replace(/[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]+/gu, " ")`, replace: ``, suite: ST },
];
