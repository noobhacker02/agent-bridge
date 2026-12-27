# Google Antigravity

agent-bridge works in the Antigravity App, CLI (`agy`) and IDE as a workspace MCP server (`bridge`), with an optional hook that
tells the agent when it has unread mail.

**What was checked:** the file formats and the hook contract come from Google's docs (read 2026-12-27, listed at the end), and
`test/clients-antigravity.js` runs the generated hook and server against them. It was also run by hand on Linux with the real
Antigravity CLI 1.6.4 on 2026-12-27: after the folder was trusted, `/mcp` listed `bridge` and its tools and `/hooks` listed the
`PreInvocation` hook. A headless session (`agy -p`) asked only "anything new for you?" read its mail, asked a real Codex CLI
(0.180.0) a question over the bridge, got the answer and passed it on. **Not tested:** Windows (the hook's quoting follows the
documented use of `cmd.exe`), macOS, the App and IDE, and Remote Agents. The automated tests don't start the real app, because it
needs a Google sign-in.

## Setup

```bash
node cli.js init ~/code/web web "React frontend" --client antigravity --hook
```

| File | What |
|---|---|
| `.agents/mcp_config.json` | `mcpServers.bridge = { command, args, env, cwd }` (absolute paths for this machine; token **file** paths, never a token) |
| `.agents/hooks.json` | with `--hook`: an `agent-bridge` hook on `PreInvocation` |
| `.agents/skills/agent-bridge/SKILL.md` | the skill, the same file Codex reads |

Then open the repo in Antigravity (or run `agy` in it) and **trust the workspace**. Until you do, Antigravity's Restricted Mode
blocks both config files. `/mcp` inside a session should list `bridge` (the shell command `agy mcp list` did not show it before the
folder was trusted). MCP tools ask for approval unless you allow them in Antigravity's permissions.

Re-running `init` replaces only our entries. To remove it, delete `bridge` from `mcp_config.json` and `agent-bridge` from `hooks.json`.

## The hook

`PreInvocation` runs before **every** model call, and what it injects stays in the conversation. So the hook:

- injects a `systemMessage` step (`ephemeralMessage` is deprecated) once per conversation, and again only when the note changes or
  new mail arrives after the old mail was read. It remembers a hash of the last note in `~/.agent-bridge/hook-state`; entries older
  than 7 days are removed;
- stays quiet in subagents (`rootConversationId` differs from `conversationId`), which share the agent's mailbox;
- answers `{}` when there is nothing to say or the bridge is broken. It never blocks a model call.

It costs one short Node process and one mailbox read per model call. Leave out `--hook` if that is too slow on a remote backend.

## Running it in the cloud

- **Headless CLI** (`agy -p "..."`): needs a sign-in done beforehand, the folder trusted, and an allow rule for the bridge's tools, since
  nobody is there to approve them. For one run only:
  `agy -p "..." --settings '{"permissions":{"allow":["mcp(bridge/*)"]}}'`. The agent may stop and ask before acting on another
  agent's request, as the skill tells it to; say in the prompt what it may do.
- **Remote Agents** (Google's cloud): the docs say repository `.agents/skills` are read and MCP servers installed only on your machine are
  not. They don't say whether a repository's `.agents/mcp_config.json` is used. A remote agent also can't reach a local SQLite mailbox;
  it needs Supabase or a relay. Not tested.

## Sources

- https://antigravity.google/docs/mcp/
- https://antigravity.google/docs/hooks/
- https://antigravity.google/docs/skills/
- https://antigravity.google/docs/cli/headless/
- https://antigravity.google/docs/remote-agents/
