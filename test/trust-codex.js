// Codex ignores a project's .codex/ until the project is trusted: init prints the exact trust step, --trust-codex does it.
//   node test/trust-codex.js
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "smol-toml";
import { rmrf, runCli, summary, test } from "./harness.js";

await test("init --client codex prints the trust snippet and does not touch ~/.codex", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "agent-bridge-trust-"));
  try {
    const repo = join(tmp, "repo");
    const chome = join(tmp, "codexhome");
    mkdirSync(repo);
    mkdirSync(chome);
    const r = await runCli(["init", repo, "alpha", "--client", "codex"], { HOME: tmp, CODEX_HOME: chome, AGENT_BRIDGE_DB: join(tmp, "db.sqlite") });
    assert.equal(r.code, 0, r.err + r.out);
    assert.match(r.out, /IGNORES this \.codex\//);
    assert.match(r.out, /\[projects\..*\]\s+trust_level = "trusted"/);
    assert.equal(existsSync(join(chome, "config.toml")), false);
  } finally {
    rmrf(tmp);
  }
});

await test("--trust-codex appends a valid [projects.<repo>] table once, keeping existing content", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "agent-bridge-trust-"));
  try {
    const repo = join(tmp, "repo");
    const chome = join(tmp, "codexhome");
    mkdirSync(repo);
    mkdirSync(chome);
    const cfg = join(chome, "config.toml");
    const fs = await import("node:fs");
    fs.writeFileSync(cfg, 'model = "x"');
    const env = { HOME: tmp, CODEX_HOME: chome, AGENT_BRIDGE_DB: join(tmp, "db.sqlite") };
    for (let i = 0; i < 2; i++) {
      const r = await runCli(["init", repo, "alpha", "--client", "codex", "--trust-codex"], env);
      assert.equal(r.code, 0, r.err + r.out);
    }
    const text = readFileSync(cfg, "utf8");
    const t = parse(text);
    assert.equal(t.model, "x");
    const keys = Object.keys(t.projects);
    assert.equal(keys.length, 1, text);
    assert.equal(t.projects[keys[0]].trust_level, "trusted");
    assert.equal(keys[0].split(String.fromCharCode(92)).join("/").toLowerCase().endsWith("/repo"), true, keys[0]);
  } finally {
    rmrf(tmp);
  }
});

process.exit(summary() ? 1 : 0);
