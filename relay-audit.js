// Audit log for relay.js: JSON Lines where every line carries
//   prev  hash (hex) of the previous line's exact text (64 zeros for the first line)
//   hash  hash (hex) of this line's JSON without the `hash` field (so `prev` is covered)
// KEYED (RELAY_AUDIT_KEY): the hashes are HMAC-SHA256 under a secret key and each line says "alg":"hmac-sha256".
//   Someone who can edit the file but does not have the key cannot recompute the chain, so edits, deletions and
//   reordering are detected: this is the tamper-evident mode.
// UNKEYED (no key; lines have no `alg`): plain SHA-256. That only catches accidental damage: anyone who can edit the
//   file can recompute every hash, so it is "integrity only, not tamper-evident". Old logs are verified this way, with a warning.
// Editing, deleting or reordering a line breaks the chain at the first affected line.
// Cutting lines off the END of the file is only detectable against a hash recorded elsewhere:
// `verify-audit` prints the final hash for that purpose, and `--head <hash>` checks a pinned one.
// A keyed log never goes back to unkeyed: an unkeyed line after a keyed one is a failure (a downgrade).
//
// A torn write (disk full, crash) leaves a partial line. The writer never appends to it: it ends the
// partial line with a newline and records a `chain.repair` entry whose `prev` is the hash of the junk
// and whose `after` is the hash of the last good line before it, so the chain continues and the
// verifier accepts exactly that junk (and nothing else) as long as the repair entry follows it.

import { closeSync, constants, fchmodSync, fstatSync, openSync, readFileSync, writeSync } from "node:fs";
import { createHash, createHmac } from "node:crypto";

export const GENESIS = "0".repeat(64);
export const KEYED_ALG = "hmac-sha256";
export const UNKEYED_WARNING = "unkeyed audit log: integrity only, NOT tamper-evident (anyone who can edit the file can recompute the hashes)";
const sha256hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");
// SHA-256 of s, or HMAC-SHA256 under `key` when there is one.
const digest = (key, s) => (key ? createHmac("sha256", key).update(s, "utf8").digest("hex") : sha256hex(s));

// The text that `hash` covers: the entry with `hash` removed, key order as written.
const hashOf = (entry, key = null) => {
  const { hash: _drop, ...rest } = entry;
  return digest(key, JSON.stringify(rest));
};

// A line that looks like one of our entries (as opposed to junk left by a torn write).
const parseEntry = (line) => {
  try {
    const e = JSON.parse(line);
    return e !== null && typeof e === "object" && !Array.isArray(e) ? e : null;
  } catch {
    return null;
  }
};
const looksLikeEntry = (line) => {
  const e = parseEntry(line);
  return !!e && typeof e.prev === "string" && typeof e.hash === "string";
};

// Thrown by AuditLog.write when the log is required (fail closed) and the line could not be written.
export class AuditError extends Error {}

// fs.writeSync can write less than asked; keep going until everything is out, or throw.
const writeAll = (fd, text) => {
  const buf = Buffer.from(text, "utf8");
  let off = 0;
  while (off < buf.length) {
    const n = writeSync(fd, buf, off, buf.length - off);
    if (!n) throw Object.assign(new Error("short write"), { code: "EIO" });
    off += n;
  }
};

export class AuditLog {
  // options.required: a write that fails throws AuditError instead of only being logged
  // options.key: HMAC key (keyed, tamper-evident chain); without it the chain is plain SHA-256 (see the top of this file)
  constructor(path, withBodies = false, { required = false, key = null } = {}) {
    this.key = key || null;
    this.withBodies = withBodies;
    this.required = required;
    this.path = path || null;
    this.fd = null;
    this.last = GENESIS; // `prev` of the next entry
    this.failed = false; // the last write failed (cleared by the next success)
    this.failures = 0;
    this.torn = null; // { after, texts, unterminated }: junk at the end of the file that needs a repair entry
    this.size = 0; // bytes we know are in the file
    this.writer = writeAll; // replaceable (tests simulate a full disk)
    if (!path) return;
    // continue the chain of an existing file
    let text = "";
    try {
      text = readFileSync(path, "utf8");
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
    }
    // Never append to a log that already fails verification (an edited earlier line, a keyed log without its key or
    // with another key, an unkeyed line after keyed ones): the damage would be buried under valid-looking new lines.
    // A torn tail is fine: it is sealed below.
    const v = verifyAuditText(text, { key, forAppend: true });
    if (!v.ok) throw new Error(`audit log ${path} fails verification at line ${v.line}: ${v.reason}. Not appending to it: investigate, or move it aside to start a new log`);
    this.#scan(text);
    this.fd = openSync(path, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT, 0o600);
    const st = fstatSync(this.fd);
    if (st.isFile() && (st.mode & 0o077) !== 0) fchmodSync(this.fd, 0o600);
    this.size = st.isFile() ? st.size : 0;
    if (this.torn) {
      try {
        this.#seal();
      } catch (e) {
        this.#failed(e, false); // the next write tries again
      }
    }
  }

  // Finds the chain position at the end of the file, and any junk after the last good line.
  #scan(text) {
    if (!text) return;
    const terminated = text.endsWith("\n");
    const lines = text.split("\n");
    if (terminated) lines.pop();
    let i = lines.length - 1;
    while (i >= 0 && !looksLikeEntry(lines[i])) i--;
    const after = i >= 0 ? this.#h(lines[i]) : GENESIS;
    if (i === lines.length - 1) {
      this.last = after;
      return;
    }
    // junk after the last good line (the repair entry covers every line of it)
    this.torn = { after, texts: lines.slice(i + 1), unterminated: !terminated };
    this.last = after;
  }

  #h(s) {
    return digest(this.key, s);
  }

  #line(entry, prev) {
    const body = { ts: new Date().toISOString(), ...entry, ...(this.key ? { alg: KEYED_ALG } : {}), prev };
    return JSON.stringify({ ...body, hash: hashOf(body, this.key) });
  }

  // End the junk line and record the repair entry (two separate writes, so a failure can only ever leave one partial line).
  #seal() {
    const t = this.torn;
    if (t.unterminated) {
      this.writer(this.fd, "\n");
      this.size += 1;
      t.unterminated = false;
    }
    const rep = this.#line(
      { action: "chain.repair", reason: "torn or partial line sealed", after: t.after, junk_all: this.#h(t.texts.join("\n")) },
      this.#h(t.texts[t.texts.length - 1])
    );
    this.writer(this.fd, rep + "\n");
    this.size += Buffer.byteLength(rep) + 1;
    this.last = this.#h(rep);
    this.torn = null;
  }

  // After a failed write the file may hold a partial line: find out and arrange for it to be sealed.
  #resync() {
    if (this.fd == null || !this.path) return;
    const st = fstatSync(this.fd);
    if (!st.isFile() || st.size <= this.size) return;
    const partial = readFileSync(this.path).subarray(this.size).toString("utf8");
    this.size = st.size;
    if (!partial) return;
    const after = this.torn ? this.torn.after : this.last;
    const terminated = partial.endsWith("\n");
    const texts = [...(this.torn?.texts ?? []), ...partial.replace(/\n$/, "").split("\n")];
    this.torn = { after, texts, unterminated: !terminated };
  }

  #failed(e, strict) {
    this.failed = true;
    this.failures++;
    console.error(`relay: audit log write failed: ${e.code || e.message}`);
    if (strict) throw new AuditError(`audit log write failed: ${e.code || e.message}`);
  }

  // Returns true when the line is in the file. A failed write is logged and returns false, or, for a
  // required log (or `strict: true`), throws AuditError.
  write(entry, { strict = this.required } = {}) {
    if (this.fd == null) return true;
    try {
      if (this.failed) this.#resync();
      if (this.torn) this.#seal();
      const line = this.#line(entry, this.last);
      this.writer(this.fd, line + "\n");
      this.size += Buffer.byteLength(line) + 1;
      this.last = this.#h(line);
      this.failed = false;
      return true;
    } catch (e) {
      this.#failed(e, strict);
      return false;
    }
  }

  // After a failure: try to write again (a recorded `audit.recovered` line); throws AuditError if it still fails.
  ensureWritable() {
    if (this.fd == null || !this.failed) return;
    this.write({ action: "audit.recovered" }, { strict: true });
  }

  // A message event: fingerprints of the body, the body itself only when asked for.
  message(action, agent, m) {
    this.write({
      action,
      agent,
      id: m.id,
      thread_id: m.thread_id,
      from: m.from_agent,
      to: m.to_agent,
      type: m.type,
      bytes: Buffer.byteLength(m.body),
      sha256: sha256hex(m.body),
      ...(this.withBodies ? { body: m.body } : {}),
    });
  }

  close() {
    if (this.fd != null) closeSync(this.fd);
    this.fd = null;
  }
}

// Returns { ok: true, lines, last, repairs, keyed, unkeyed, warnings } or { ok: false, line, reason }.
// options.key: the HMAC key (needed for a keyed log). options.head: a hash you recorded earlier (what `last` was then):
// it must still be in the chain, else lines were cut off the end or the log was replaced. options.requireKeyed: fail
// on any unkeyed line (use it once a log is known to be keyed from its first line).
export function verifyAuditLog(path, options = {}) {
  return verifyAuditText(readFileSync(path, "utf8"), options);
}

// options.forAppend: the check the relay makes before it continues a log: a torn tail is accepted (it gets sealed),
// and a log with no keyed line yet may be started on a key.
export function verifyAuditText(text, { key = null, head = null, requireKeyed = false, forAppend = false } = {}) {
  const lines = text.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  const H = (keyed, s) => (keyed ? digest(key, s) : sha256hex(s));
  const prevOf = (keyed, s) => (s == null ? GENESIS : H(keyed, s));
  let prevText = null; // the last good line
  let junk = null; // a run of lines that are not entries: { start, reason, afterText, texts }
  let repairs = 0;
  let keyedLines = 0;
  let unkeyedLines = 0;
  const seen = new Map(); // chain hash of a line -> line number (only when a head is pinned)
  const brokenJunk = (j, atEnd) => ({
    ok: false,
    line: j.start,
    reason: atEnd && !text.endsWith("\n") ? "incomplete last line (a torn write; the relay seals it with a repair entry when it next starts)" : j.reason,
  });
  for (let i = 0; i < lines.length; i++) {
    const n = i + 1;
    let entry;
    try {
      entry = JSON.parse(lines[i]);
    } catch {
      entry = undefined;
    }
    if (entry === undefined || entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      const reason = entry === undefined ? "not valid JSON" : "not a JSON object";
      if (junk) junk.texts.push(lines[i]);
      else junk = { start: n, reason, afterText: prevText, texts: [lines[i]] };
      continue;
    }
    if (entry.alg !== undefined && entry.alg !== KEYED_ALG) return { ok: false, line: n, reason: `unknown audit hash algorithm "${entry.alg}"` };
    const keyed = entry.alg === KEYED_ALG;
    if (keyed && !key) return { ok: false, line: n, reason: "this is a keyed audit log (HMAC): give the audit key (RELAY_AUDIT_KEY or RELAY_AUDIT_KEY_FILE) it was written with" };
    if (!keyed && keyedLines) return { ok: false, line: n, reason: "unkeyed line after a keyed one (the log was rewritten without the key)" };
    if (!keyed && requireKeyed) return { ok: false, line: n, reason: "unkeyed line, but a keyed log is required" };
    if (keyed) keyedLines++;
    else unkeyedLines++;
    const edited = { ok: false, line: n, reason: "line content does not match its hash (edited)" };
    if (junk) {
      // junk is only acceptable when the very next entry is the repair entry that covers it
      // (every junk line must be covered, via junk_all; only an old unkeyed repair entry covers just the last one)
      const covers =
        entry.action === "chain.repair" &&
        entry.prev === prevOf(keyed, junk.texts[junk.texts.length - 1]) &&
        entry.after === prevOf(keyed, junk.afterText) &&
        (entry.junk_all === undefined ? !keyed : entry.junk_all === H(keyed, junk.texts.join("\n")));
      if (!covers) return brokenJunk(junk, false);
      if (entry.hash !== hashOf(entry, keyed ? key : null)) return edited;
      repairs++;
      junk = null;
    } else {
      if (entry.prev !== prevOf(keyed, prevText)) return { ok: false, line: n, reason: "previous-line hash does not match (a line was removed, added or reordered before this one)" };
      if (entry.hash !== hashOf(entry, keyed ? key : null)) return edited;
    }
    prevText = lines[i];
    if (head) seen.set(H(keyed, prevText), n);
  }
  if (junk && !forAppend) return brokenJunk(junk, true);
  if (!lines.length && !forAppend && (key || requireKeyed)) return { ok: false, line: 1, reason: "the log is empty: nothing to verify, and a keyed log is expected" };
  // Told the key, a log with no keyed line at all is not accepted: a log rewritten as plain SHA-256 would pass otherwise.
  // (An old unkeyed prefix is fine once keyed lines follow it: the first keyed line's `prev` covers it.)
  if (key && lines.length && !keyedLines && !forAppend) {
    return { ok: false, line: 1, reason: "a key was given but no line is keyed: the log was never keyed, or was rewritten without the key (verify without the key to accept an old unkeyed log)" };
  }
  const last = prevText == null ? GENESIS : H(keyedLines > 0, prevText);
  if (head && !seen.has(head)) {
    return { ok: false, line: lines.length, reason: "the pinned head hash is not in the log (lines were cut off the end, or the log was replaced)" };
  }
  const warnings = [];
  if (unkeyedLines) warnings.push(keyedLines ? `${unkeyedLines} line(s) at the start were written without a key and are not tamper-evident` : UNKEYED_WARNING);
  return { ok: true, lines: lines.length, last, repairs, keyed: keyedLines, unkeyed: unkeyedLines, headLine: head ? seen.get(head) : undefined, warnings };
}
