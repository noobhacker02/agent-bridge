// `npm run test:nopg` must set AGENT_BRIDGE_TEST_NO_PG=1 itself, on every platform.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { summary, test } from "./harness.js";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

await test("test:nopg sets AGENT_BRIDGE_TEST_NO_PG=1 without `VAR=1 cmd` syntax", () => {
  assert.doesNotMatch(pkg.scripts["test:nopg"], /^\s*\w+=/);
  const env = { ...process.env };
  delete env.AGENT_BRIDGE_TEST_NO_PG;
  const r = spawnSync("node", ["test/run-nopg.js", "--check"], { env, encoding: "utf8", shell: false });
  assert.equal(r.stdout.trim(), "1", r.stderr);
  assert.match(pkg.scripts["test:nopg"], /run-nopg\.js/);
});

process.exit(summary() ? 1 : 0);
