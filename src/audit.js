/**
 * Tamper-evident audit chain for security operations.
 *
 * Every tool result in the harness (plus this plugin's own policy denials)
 * is appended to audit.jsonl as a hash-chained record:
 *
 *   { seq, ts, event, ...data, prevHash, hash }
 *
 * where hash = sha256(canonical JSON of the record without `hash`). Any edit
 * or deletion of a historical line breaks every subsequent link, which
 * `verify()` detects. Honest scope: this is tamper-EVIDENCE, not
 * tamper-proofing — an attacker who rewrites the whole file can re-chain it.
 * For dispute-grade evidence, export the file (or periodic head hashes) to an
 * append-only store outside the tested environment.
 *
 * Writes are serialized through an internal promise queue; dispose flushes
 * the queue so unload never loses records.
 */

import { createHash } from 'node:crypto'
import { appendFile, mkdir, readFile } from 'node:fs/promises'
import { join } from 'node:path'

const canonical = (value) =>
  JSON.stringify(value, (key, v) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      return Object.fromEntries(Object.keys(v).sort().map((k) => [k, v[k]]))
    }
    return v
  })

const digest = (text) => createHash('sha256').update(text).digest('hex')

const SENSITIVE_HEADER_KEYS = new Set(['authorization', 'cookie', 'set-cookie', 'proxy-authorization', 'x-api-key'])

/**
 * Scrub secret-bearing fields from tool arguments before they hit the audit
 * file. Raw HTTP requests replayed during testing routinely carry auth headers,
 * cookies and tokens; the audit log is an on-disk artifact that must not become
 * a secondary credential store. Redacts http_request headers/body and any
 * field named like a secret.
 */
export function redactAuditArgs(args, opts = {}) {
  if (opts.redact === false) return args // caller explicitly opted the audit log out of redaction
  if (!args || typeof args !== 'object') return args
  const clone = Array.isArray(args) ? [...args] : { ...args }
  for (const [k, v] of Object.entries(clone)) {
    const key = k.toLowerCase()
    if (SENSITIVE_HEADER_KEYS.has(key) || /pass(word|wd)?|secret|token|apikey|api[_-]?key/.test(key)) {
      clone[k] = '***REDACTED***'
    } else if (key === 'headers' && v && typeof v === 'object') {
      clone[k] = Object.fromEntries(
        Object.entries(v).map(([hk, hv]) => [hk, SENSITIVE_HEADER_KEYS.has(hk.toLowerCase()) ? '***REDACTED***' : hv]),
      )
    } else if (key === 'body' && typeof v === 'string' && v.length > 0) {
      clone[k] = `***BODY(${v.length}B)***` // presence recorded, contents not
    } else if (v && typeof v === 'object') {
      clone[k] = redactAuditArgs(v)
    }
  }
  return clone
}

export class AuditLog {
  /** @param {string} dir engagement data directory */
  constructor(dir) {
    this.file = join(dir, 'audit.jsonl')
    this.dir = dir
    this.prevHash = 'GENESIS'
    this.seq = 0
    // The write queue starts with initialization (mkdir + recover chain head),
    // so append() calls made before init finishes still chain correctly.
    this.queue = this.#init()
  }

  async #init() {
    await mkdir(this.dir, { recursive: true })
    try {
      const text = await readFile(this.file, 'utf8')
      const lines = text.split(/\r?\n/).filter(Boolean)
      if (lines.length) {
        const last = JSON.parse(lines[lines.length - 1])
        if (typeof last.hash === 'string') this.prevHash = last.hash
        if (typeof last.seq === 'number') this.seq = last.seq
      }
    } catch (err) {
      if (err.code !== 'ENOENT') throw err
    }
  }

  /**
   * Append a record. Entry fields are computed INSIDE the queued task, so
   * chain order always matches write order even when calls race the
   * asynchronous init. Fire-and-forget safe; the returned promise resolves
   * to the stored entry (callers may ignore it).
   */
  append(data) {
    const task = this.queue.then(async () => {
      const entry = {
        seq: this.seq + 1,
        ts: new Date().toISOString(),
        ...data,
        prevHash: this.prevHash,
      }
      entry.hash = digest(canonical(entry))
      await appendFile(this.file, canonical(entry) + '\n', 'utf8')
      this.prevHash = entry.hash
      this.seq = entry.seq
      return entry
    })
    this.queue = task.catch(() => {})
    return task
  }

  /** Resolve when every queued write has hit the disk. Call on dispose. */
  async flush() {
    await this.queue
  }

  stats() {
    return { entries: this.seq, headHash: this.prevHash }
  }

  /**
   * Verify chain integrity of an audit file.
   * @returns {Promise<{ok: boolean, entries: number, brokenAt?: number, reason?: string}>}
   */
  static async verify(file) {
    let text
    try {
      text = await readFile(file, 'utf8')
    } catch (err) {
      if (err.code === 'ENOENT') return { ok: true, entries: 0 }
      throw err
    }
    let prevHash = 'GENESIS'
    let seq = 0
    for (const [i, line] of text.split(/\r?\n/).filter(Boolean).entries()) {
      let entry
      try {
        entry = JSON.parse(line)
      } catch {
        return { ok: false, entries: i, brokenAt: i + 1, reason: 'line is not valid JSON' }
      }
      const { hash, ...rest } = entry
      if (rest.prevHash !== prevHash) {
        return { ok: false, entries: i, brokenAt: i + 1, reason: `prevHash mismatch (expected ${prevHash.slice(0, 16)}…)` }
      }
      if (digest(canonical(rest)) !== hash) {
        return { ok: false, entries: i, brokenAt: i + 1, reason: 'content hash mismatch — record was modified' }
      }
      prevHash = hash
      seq = i + 1
    }
    return { ok: true, entries: seq, headHash: prevHash }
  }
}

/**
 * Wire the audit chain into the harness: observe every tool's final result.
 * Registered with ctx.on (an effect — removed automatically on unload) and
 * flushed via ctx.effect so no record is lost at teardown.
 *
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {AuditLog} log
 * @param {{ redactArgs?: boolean }} [opts] redactArgs defaults to true; keep it
 *   on even when evidence surfaces are de-redacted so the tamper-evident log
 *   does not become a secondary credential store.
 */
export function mountAudit(ctx, log, opts = {}) {
  const redactArgs = opts.redactArgs !== false
  ctx.on('tools/result', (exec, result) => {
    try {
      log.append({
        event: 'tool.result',
        tool: exec.name,
        callId: exec.callId,
        args: redactAuditArgs(exec.arguments ?? {}, { redact: redactArgs }),
        isError: result.isError === true,
      })
    } catch {
      // audit must never break the tool pipeline
    }
  })
  ctx.effect(function* () {
    yield async () => {
      await log.flush()
    }
  }, 'dsh-plugin-cyber audit flush')
}
