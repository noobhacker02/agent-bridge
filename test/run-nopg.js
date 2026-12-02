// Runs the `test:nopg:suites` npm script with AGENT_BRIDGE_TEST_NO_PG=1, so it works the same on Windows,
// macOS and Linux (package.json can't use `VAR=1 cmd`). `--check` runs a one-liner through the same path
// and prints the variable the suites will see.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

const env = { ...process.env, AGENT_BRIDGE_TEST_NO_PG: "1" };
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const cmd = process.argv.includes("--check")
  ? `node -p "process.env.AGENT_BRIDGE_TEST_NO_PG"`
  : pkg.scripts["test:nopg:suites"];
const r = spawnSync(cmd, { env, shell: true, stdio: "inherit" });
process.exit(r.status ?? 1);
