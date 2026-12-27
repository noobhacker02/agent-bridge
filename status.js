// `cli.js status`: who is on the bridge, when each agent last used it, and how much unread mail is waiting.

export const ACTIVE_MS = 5 * 60 * 1000;

export function ago(ms) {
  if (ms < 60_000) return "just now";
  const min = Math.floor(ms / 60_000);
  if (min < 60) return `${min} min ago`;
  const h = Math.floor(min / 60);
  return h < 48 ? `${h} h ago` : `${Math.floor(h / 24)} days ago`;
}

// Descriptions are other agents' text: one line, no control or direction-changing characters, capped.
const clean = (v, n) => {
  const t = String(v ?? "").replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, " ").trim();
  return t.length > n ? t.slice(0, n - 1).toWellFormed() + "…" : t;
};

// The rows, from whatever the backend knows. A local mailbox knows everyone's unread count; the others only tell an
// agent its own, and Slack has no last-seen time. What isn't known stays null: never shown as 0 or as idle.
export async function collectStatus(store, now = Date.now()) {
  const counts = store.unreadCounts ? await store.unreadCounts() : null;
  const me = counts ? null : await store.whoami();
  const agents = await store.listAgents({ touch: false });
  const rows = agents.map((a) => {
    const seen = a.last_seen ? Date.parse(a.last_seen) : NaN;
    return {
      name: a.name,
      state: Number.isNaN(seen) ? "unknown" : now - seen <= ACTIVE_MS ? "active" : "idle",
      last_seen: Number.isNaN(seen) ? null : new Date(seen).toISOString(),
      unread: counts ? (Object.hasOwn(counts, a.name) ? counts[a.name] : 0) : a.name === me.agent ? me.unread : null,
      description: a.description ?? null,
      // These backends count this very look as using the bridge, so the caller always seems active.
      ...(me && a.name === me.agent ? { self: true } : {}),
      // e.g. Slack read only part of the channel, so the count may be too low
      ...(me?.warnings?.length && a.name === me.agent ? { warnings: me.warnings } : {}),
    };
  });
  // mail can wait for an agent that has never started
  for (const [name, n] of Object.entries(counts ?? {})) {
    if (!agents.some((a) => a.name === name)) rows.push({ name, state: "never started", last_seen: null, unread: n, description: null });
  }
  return rows.sort((a, b) => (a.name < b.name ? -1 : 1));
}

export function renderStatus(rows, { backend, now = Date.now() }) {
  if (!rows.length) return `No agents on the bridge yet (${backend}).`;
  const table = [
    ["AGENT", "STATE", "LAST SEEN", "UNREAD", "DESCRIPTION"],
    ...rows.map((r) => [clean(r.name, 60), r.state, r.last_seen ? ago(now - Date.parse(r.last_seen)) : "-", r.unread == null ? "?" : String(r.unread), clean(r.description, 60)]),
  ];
  const widths = table[0].map((_, i) => Math.max(...table.map((r) => r[i].length)));
  const lines = table.map((r) => r.map((c, i) => c.padEnd(widths[i])).join("  ").trimEnd());
  lines.push("", `${backend}`, `active = used the bridge in the last ${ACTIVE_MS / 60_000} minutes. An agent can be working without using it.`);
  if (rows.some((r) => r.unread == null)) lines.push("? = this backend only tells an agent its own unread count.");
  const self = rows.find((r) => r.self && r.last_seen);
  if (self) lines.push(`${clean(self.name, 60)} = you: this look counts as using the bridge, so its state and last seen say nothing about before.`);
  for (const r of rows) for (const w of r.warnings ?? []) lines.push(`WARNING (${clean(r.name, 60)}): ${clean(w, 400)}`);
  return lines.join("\n");
}
