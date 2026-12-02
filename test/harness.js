// Tiny test runner + MCP client helpers shared by the suites.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { spawn } from "node:child_process";
import { rmSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const SERVER = fileURLToPath(new URL("../server.js", import.meta.url));
export const CLI = fileURLToPath(new URL("../cli.js", import.meta.url));

import { SQLITE_FLAG, needsSqliteFlag } from "../sqlite-flag.js";

export const IS_WIN = process.platform === "win32";

// Env for a child process that needs a home directory: os.homedir() reads HOME on POSIX but
// USERPROFILE on Windows, so tests that fake a home must set both. SystemRoot (Windows) is needed
// for sockets and crypto in a child that is given an otherwise minimal environment.
export const homeEnv = (home) => ({ HOME: home, USERPROFILE: home });
export const baseEnv = (home) => ({
  PATH: process.env.PATH,
  ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
  ...(home ? homeEnv(home) : {}),
  // Node 22.5-22.12 has node:sqlite only behind a flag; a child started with a minimal env still needs it
  ...(needsSqliteFlag() ? { NODE_OPTIONS: SQLITE_FLAG } : {}),
});

// rmSync that survives Windows still holding a just-closed file (SQLite, a killed child) for a moment.
// If a file is still busy after the retries, leave the temp directory behind and say so: a cleanup
// problem must not turn a passing suite into a failing one (the tests themselves already ran).
export const rmrf = (p) => {
  try {
    rmSync(p, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  } catch (e) {
    if (e.code !== "EBUSY" && e.code !== "EPERM") throw e;
    console.log(`  note: left ${p} behind (${e.code}: a file is still open)`);
  }
};

const results = [];
export function skip(name, reason) {
  console.log(`  skip ${name}\n       (${reason})`);
}
export async function test(name, fn) {
  const t0 = Date.now();
  try {
    await fn();
    results.push({ name, ok: true, ms: Date.now() - t0 });
    console.log(`  ok   ${name} (${Date.now() - t0}ms)`);
  } catch (e) {
    results.push({ name, ok: false, ms: Date.now() - t0, error: e });
    console.log(`  FAIL ${name}\n       ${String(e.stack || e).split("\n").slice(0, 6).join("\n       ")}`);
  }
}
export function summary() {
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} passed`);
  return failed.length;
}

// Starts a real MCP server process for `agent` with the backend's env and connects a client.
export async function connectAgent(backend, agent, extraEnv = {}) {
  const client = new Client({ name: `test-${agent}`, version: "0.0.0" });
  let stderr = "";
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [SERVER],
    env: { ...cleanEnv(), ...backend.envFor(agent), AGENT_BRIDGE_MAX_HOPS: "4", ...extraEnv },
    stderr: "pipe",
  });
  transport.stderr?.on("data", (d) => (stderr += d));
  await client.connect(transport);
  const call = async (tool, args = {}) => {
    const r = await client.callTool({ name: tool, arguments: args });
    return { text: r.content.map((c) => c.text).join("\n"), isError: !!r.isError };
  };
  return { client, call, close: () => client.close(), stderr: () => stderr };
}

// Runs the server expecting it to exit at startup; resolves { code, stderr }.
export function runServerExpectExit(env, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [SERVER], { env: { ...cleanEnv(), ...env }, stdio: ["pipe", "pipe", "pipe"] });
    let stderr = "";
    p.stderr.on("data", (d) => (stderr += d));
    const t = setTimeout(() => {
      p.kill();
      reject(new Error(`server did not exit; stderr: ${stderr}`));
    }, timeoutMs);
    p.on("close", (code) => {
      clearTimeout(t);
      resolve({ code, stderr });
    });
  });
}

export function runCli(args, env, { input } = {}) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [CLI, ...args], { env: { ...cleanEnv(), ...(env?.HOME ? homeEnv(env.HOME) : {}), ...env } });
    let out = "",
      err = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (err += d));
    if (input != null) p.stdin.end(input);
    else p.stdin.end();
    p.on("close", (code) => resolve({ code, out, err }));
  });
}

// Strip bridge-related vars from the parent env so tests can't leak config into each other.
export function cleanEnv() {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (/^(AGENT_|SUPABASE_|RELAY_)/.test(k)) delete env[k];
    // The machine running the tests may sit behind a proxy (with NO_PROXY and a custom CA): tests
    // that care about proxies set these explicitly, everything else must not depend on them.
    if (/^(https?_proxy|all_proxy|no_proxy|NODE_USE_ENV_PROXY|NODE_USE_SYSTEM_CA|NODE_EXTRA_CA_CERTS|SLACK_)/i.test(k)) delete env[k];
  }
  return env;
}

// Thread ids are UUIDs (SQLite, Supabase) or message timestamps (Slack).
export const threadOf = (text) => text.match(/in thread (\S+) \(/)?.[1];
