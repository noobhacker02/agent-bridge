// Keyed (HMAC) audit log: tamper-evidence, old unkeyed logs, pinned head, relay config, cli verify-audit.
//   node test/audit-keyed.js      (no Postgres needed)
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { homeEnv, rmrf, runCli, summary, test } from "./harness.js";
import { AuditLog, verifyAuditLog } from "../relay-audit.js";
import { describePosture, loadConfig } from "../relay.js";

const tmp = mkdtempSync(join(tmpdir(), "agent-bridge-audit-"));
const HOME = join(tmp, "home");
mkdirSync(HOME);
const env = { ...homeEnv(HOME) };
let n = 0;
const sha = (s) => createHash("sha256").update(s).digest("hex");
const AKEY = randomBytes(32).toString("hex");
const auditFile = (name) => join(tmp, `audit-${name}-${++n}.jsonl`);
const writeLog = (f, key, actions = ["one", "two", "three"]) => {
  const a = new AuditLog(f, false, { key });
  for (const action of actions) a.write({ action, agent: "alice" });
  a.close();
};
// What an attacker without the key can do: edit line `at`, then recompute every plain SHA-256 hash (optionally dropping `alg`).
const forge = (f, at, { keepAlg = false } = {}) => {
  let prev = "0".repeat(64);
  const out = readFileSync(f, "utf8").trim().split("\n").map((l, i) => {
    const e = JSON.parse(l);
    if (i === at) e.action = "nothing.to.see";
    if (!keepAlg) delete e.alg;
    e.prev = prev;
    delete e.hash;
    const text = JSON.stringify({ ...e, hash: sha(JSON.stringify(e)) });
    prev = sha(text);
    return text;
  });
  writeFileSync(f, out.join("\n") + "\n");
};

try {
  console.log("\n=== audit log: keyed (HMAC) chain ===");

  await test("an edited entry whose plain SHA-256 chain is recomputed FAILS verification when the log is keyed", async () => {
    for (const keepAlg of [false, true]) {
      const f = auditFile("forge");
      writeLog(f, AKEY);
      assert.equal(verifyAuditLog(f, { key: AKEY }).ok, true);
      forge(f, 1, { keepAlg });
      assert.equal(verifyAuditLog(f, { key: AKEY }).ok, false, `forged log verified (keepAlg=${keepAlg})`);
    }
    // the same forgery on an unkeyed log goes undetected: that is why unkeyed is labelled "not tamper-evident"
    const u = auditFile("unkeyed-forge");
    writeLog(u, null);
    forge(u, 1);
    const uv = verifyAuditLog(u);
    assert.equal(uv.ok, true);
    assert.match(uv.warnings.join(" "), /NOT tamper-evident/);
  });

  await test("a keyed log needs its key to verify; a wrong key fails; requireKeyed rejects unkeyed lines", async () => {
    const f = auditFile("needkey");
    writeLog(f, AKEY);
    const v = verifyAuditLog(f);
    assert.equal(v.ok, false);
    assert.match(v.reason, /keyed/);
    assert.equal(verifyAuditLog(f, { key: randomBytes(32).toString("hex") }).ok, false);
    const u = auditFile("unkeyed");
    writeLog(u, null);
    assert.equal(verifyAuditLog(u, { requireKeyed: true }).ok, false);
    assert.equal(verifyAuditLog(u).ok, true);
  });

  await test("an old unkeyed log still verifies (with a warning) and can be continued with a key; no way back to unkeyed", async () => {
    const f = auditFile("upgrade");
    writeLog(f, null, ["old1", "old2"]);
    const a = new AuditLog(f, false, { key: AKEY });
    a.write({ action: "new1" });
    a.write({ action: "new2" });
    a.close();
    const v = verifyAuditLog(f, { key: AKEY });
    assert.equal(v.ok, true, JSON.stringify(v));
    assert.equal(v.keyed, 2);
    assert.equal(v.unkeyed, 2);
    assert.match(v.warnings.join(" "), /without a key/);
    // an unkeyed line appended after keyed ones is a downgrade
    const lines = readFileSync(f, "utf8").trim().split("\n");
    const u = { ts: "2026-01-01T00:00:00.000Z", action: "sneaky", prev: sha(lines.at(-1)) };
    appendFileSync(f, JSON.stringify({ ...u, hash: sha(JSON.stringify(u)) }) + "\n");
    const d = verifyAuditLog(f, { key: AKEY });
    assert.equal(d.ok, false);
    assert.match(d.reason, /unkeyed line after a keyed one/);
  });

  await test("reopening a keyed log without its key (or with another) is refused, so a restart cannot downgrade it", async () => {
    const f = auditFile("reopen");
    writeLog(f, AKEY);
    assert.throws(() => new AuditLog(f, false), /keyed audit log/);
    assert.throws(() => new AuditLog(f, false, { key: randomBytes(32).toString("hex") }), /does not match/);
    const a = new AuditLog(f, false, { key: AKEY });
    a.write({ action: "four" });
    a.close();
    assert.equal(verifyAuditLog(f, { key: AKEY }).ok, true);
  });

  await test("a keyed log's torn line is sealed with a repair entry and still verifies", async () => {
    const f = auditFile("torn");
    writeLog(f, AKEY, ["one", "two"]);
    appendFileSync(f, readFileSync(f, "utf8").trim().split("\n").pop().slice(0, 50));
    const a = new AuditLog(f, false, { key: AKEY });
    a.write({ action: "three" });
    a.close();
    const v = verifyAuditLog(f, { key: AKEY });
    assert.equal(v.ok, true, JSON.stringify(v));
    assert.equal(v.repairs, 1);
  });

  await test("a pinned head hash must still be in the log: truncation or replacement is caught", async () => {
    const f = auditFile("pin");
    writeLog(f, AKEY);
    const pin = verifyAuditLog(f, { key: AKEY }).last;
    const a = new AuditLog(f, false, { key: AKEY });
    a.write({ action: "later" });
    a.close();
    const grown = verifyAuditLog(f, { key: AKEY, head: pin });
    assert.equal(grown.ok, true);
    assert.equal(grown.headLine, 3);
    const lines = readFileSync(f, "utf8").trim().split("\n");
    writeFileSync(f, lines.slice(0, 2).join("\n") + "\n"); // the last lines were cut off
    assert.equal(verifyAuditLog(f, { key: AKEY }).ok, true, "truncation alone keeps the chain valid: that is what the pin is for");
    const cut = verifyAuditLog(f, { key: AKEY, head: pin });
    assert.equal(cut.ok, false);
    assert.match(cut.reason, /pinned head/);
  });

  await test("cli verify-audit takes the key from RELAY_AUDIT_KEY(_FILE) and pins a head with --head", async () => {
    const f = auditFile("cli");
    writeLog(f, AKEY);
    const keyFile = join(tmp, "audit.key");
    writeFileSync(keyFile, AKEY);
    const ok = await runCli(["verify-audit", f], { ...env, RELAY_AUDIT_KEY_FILE: keyFile });
    assert.equal(ok.code, 0, ok.out + ok.err);
    assert.match(ok.out, /keyed/);
    const last = ok.out.match(/last hash ([0-9a-f]{64})/)[1];
    assert.equal((await runCli(["verify-audit", f, "--head", last], { ...env, RELAY_AUDIT_KEY: AKEY })).code, 0);
    const bad = await runCli(["verify-audit", f, "--head", "f".repeat(64)], { ...env, RELAY_AUDIT_KEY: AKEY });
    assert.equal(bad.code, 1);
    assert.match(bad.out, /BROKEN.*pinned head/);
    assert.equal((await runCli(["verify-audit", f], env)).code, 1); // keyed log, no key
    // a pin that is asked for but missing or malformed is an error, never "no pin"
    for (const args of [["--head"], ["--head="], ["--head", "--require-keyed"], ["--head", "nothex"], ["--head", last.slice(1)]]) {
      const r = await runCli(["verify-audit", f, ...args], { ...env, RELAY_AUDIT_KEY: AKEY });
      assert.equal(r.code, 1, `${args.join(" ")} was accepted: ${r.out}`);
      assert.match(r.err, /--head needs/);
    }
    forge(f, 1);
    assert.equal((await runCli(["verify-audit", f], { ...env, RELAY_AUDIT_KEY: AKEY })).code, 1);
    // --require-keyed also catches a log that was rewritten entirely without the key
    assert.equal((await runCli(["verify-audit", f, "--require-keyed"], env)).code, 1);
  });

  await test("relay config: RELAY_AUDIT_KEY(_FILE) is validated, an unkeyed audit log is labelled, and it is on the posture line", async () => {
    const base = { RELAY_ADMIN_KEY: "a".repeat(40) };
    const log = join(tmp, "cfg-audit.jsonl");
    const keyed = loadConfig({ ...base, RELAY_AUDIT_LOG: log, RELAY_AUDIT_KEY: AKEY }, []);
    assert.equal(keyed.auditKey, AKEY);
    assert.match(describePosture(keyed), /keyed \(HMAC\)/);
    assert.ok(!keyed.warnings.some((w) => /tamper-evident/.test(w)));
    const unkeyed = loadConfig({ ...base, RELAY_AUDIT_LOG: log }, []);
    assert.match(describePosture(unkeyed), /UNKEYED, integrity only, not tamper-evident/);
    assert.ok(unkeyed.warnings.some((w) => /NOT tamper-evident/.test(w)));
    assert.throws(() => loadConfig({ ...base, RELAY_AUDIT_LOG: log, RELAY_AUDIT_KEY: "short" }, []), /too weak/);
    assert.throws(() => loadConfig({ ...base, RELAY_AUDIT_LOG: log, RELAY_AUDIT_KEY: base.RELAY_ADMIN_KEY }, []), /different/);
    assert.throws(() => loadConfig({ ...base, RELAY_AUDIT_KEY: AKEY }, []), /needs RELAY_AUDIT_LOG/);
    const kf = join(tmp, "cfg-audit.key");
    writeFileSync(kf, AKEY + "\n");
    assert.equal(loadConfig({ ...base, RELAY_AUDIT_LOG: log }, ["--audit-key-file", kf]).auditKey, AKEY);
  });
  await test("an empty audit file does not pass keyed verification (key given, or requireKeyed)", async () => {
    const f = auditFile("empty");
    writeFileSync(f, "");
    assert.equal(verifyAuditLog(f, { key: AKEY }).ok, false);
    assert.equal(verifyAuditLog(f, { requireKeyed: true }).ok, false);
    assert.equal(verifyAuditLog(f, { key: AKEY, requireKeyed: true }).ok, false);
    new AuditLog(f, false, { key: AKEY }).close(); // starting a log on an empty file is fine
  });

  await test("startup verifies the whole existing chain: an edited earlier line, or keyed history under an unkeyed tail, is not appended to", async () => {
    const f = auditFile("startup");
    writeLog(f, AKEY, ["one", "two", "three"]);
    const lines = readFileSync(f, "utf8").trim().split("\n");
    const edited = JSON.parse(lines[0]);
    edited.action = "changed";
    writeFileSync(f, [JSON.stringify(edited), ...lines.slice(1)].join("\n") + "\n");
    assert.throws(() => new AuditLog(f, false, { key: AKEY }), /fails verification at line 1/);
    // keyed lines followed by an unkeyed tail (an unkeyed relay appended to a keyed log)
    const g = auditFile("startup-tail");
    writeLog(g, AKEY);
    const gl = readFileSync(g, "utf8").trim().split("\n");
    const u = { ts: "2026-01-01T00:00:00.000Z", action: "tail", prev: sha(gl.at(-1)) };
    appendFileSync(g, JSON.stringify({ ...u, hash: sha(JSON.stringify(u)) }) + "\n");
    assert.throws(() => new AuditLog(g, false), /fails verification/);
    assert.throws(() => new AuditLog(g, false, { key: AKEY }), /unkeyed line after a keyed one/);
  });

  await test("a repair entry covers every line of the malformed run, not only the last", async () => {
    const f = auditFile("junkrun");
    writeLog(f, AKEY, ["one", "two"]);
    appendFileSync(f, "garbage one\ngarbage two\npartial");
    const a = new AuditLog(f, false, { key: AKEY });
    a.write({ action: "three" });
    a.close();
    assert.equal(verifyAuditLog(f, { key: AKEY }).ok, true);
    const text = readFileSync(f, "utf8");
    writeFileSync(f, text.replace("garbage one", "garbage ONE"));
    assert.equal(verifyAuditLog(f, { key: AKEY }).ok, false, "an earlier junk line was changed unnoticed");
    // the unkeyed form too
    const u = auditFile("junkrun-unkeyed");
    writeLog(u, null, ["one"]);
    appendFileSync(u, "junk a\njunk b");
    new AuditLog(u).close();
    assert.equal(verifyAuditLog(u).ok, true);
    writeFileSync(u, readFileSync(u, "utf8").replace("junk a", "junk X"));
    assert.equal(verifyAuditLog(u).ok, false);
  });
} finally {
  rmrf(tmp);
}

process.exit(summary() ? 1 : 0);
