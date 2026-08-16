/**
 * Findings store — the structured intermediate representation between
 * "scanner output" and "SRC report".
 *
 * Design rules:
 *  - A finding is only eligible for the report when status === 'confirmed',
 *    and 'confirmed' is refused unless the record carries verification
 *    evidence: a raw HTTP request (the POC) AND the observed response
 *    excerpt. This is the pipeline's false-positive gate: scanner hits stay
 *    'candidate' until the agent (following a verification skill) reproduces
 *    them. SRC platforms reject unverifiable reports; this enforces that
 *    discipline mechanically.
 *  - Records are JSON-LD-flavoured (`@type`, confidence) so downstream
 *    tooling can treat them as linked data.
 *  - Storage is an append-rewrite JSONL file per engagement; writes go
 *    through a tmp-file rename so a crash mid-write cannot tear the file.
 */

import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fatal } from './errors.js'

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
export const STATUSES = ['candidate', 'confirmed', 'rejected']

export class ValidationError extends Error {}

const req = (cond, msg) => {
  if (!cond) throw new ValidationError(msg)
}

/**
 * Validate a finding record. Throws ValidationError with a precise message.
 * `strict` enforces the evidence gate for confirmed findings.
 */
export function validateFinding(f, { strict = true } = {}) {
  req(f && typeof f === 'object', 'finding must be an object')
  req(typeof f.title === 'string' && f.title.trim().length >= 4, 'finding.title: at least 4 characters')
  req(typeof f.url === 'string' && /^https?:\/\//.test(f.url), 'finding.url: must be an http(s) URL')
  req(SEVERITIES.includes(f.severity), `finding.severity: one of ${SEVERITIES.join(', ')}`)
  req(typeof f.description === 'string' && f.description.trim().length >= 10, 'finding.description: at least 10 characters')
  req(typeof f.impact === 'string' && f.impact.trim().length >= 4, 'finding.impact is required')
  req(Array.isArray(f.repro) && f.repro.length > 0 && f.repro.every((s) => typeof s === 'string' && s.trim()), 'finding.repro: non-empty array of steps')
  req(typeof f.remediation === 'string' && f.remediation.trim().length >= 4, 'finding.remediation is required')
  if (f.confidence != null) req(typeof f.confidence === 'number' && f.confidence >= 0 && f.confidence <= 1, 'finding.confidence: 0..1')
  if (f.status != null) req(STATUSES.includes(f.status), `finding.status: one of ${STATUSES.join(', ')}`)

  const status = f.status ?? 'candidate'
  if (strict && status === 'confirmed') {
    const poc = f.poc ?? {}
    req(
      typeof poc.rawRequest === 'string' && poc.rawRequest.includes('\n') && /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s/im.test(poc.rawRequest.trim()),
      'confirmed findings require poc.rawRequest: a raw HTTP request (request line + headers + body)',
    )
    req(
      typeof poc.observedResponse === 'string' && poc.observedResponse.trim().length >= 10,
      'confirmed findings require poc.observedResponse: the excerpt of the server response proving the issue',
    )
  }
  return true
}

export class FindingStore {
  /** @param {string} dir engagement data directory */
  constructor(dir, { maxFindings = 500 } = {}) {
    this.dir = dir
    this.file = join(dir, 'findings.jsonl')
    this.maxFindings = maxFindings
    // Self-initializing: apply() stays synchronous, the directory is created
    // lazily and every method rides the same memoized promise.
    this.ready = mkdir(this.dir, { recursive: true })
  }

  /** @returns {Promise<object[]>} */
  async list() {
    await this.ready
    let text
    try {
      text = await readFile(this.file, 'utf8')
    } catch (err) {
      if (err.code === 'ENOENT') return []
      throw err
    }
    return text
      .split(/\r?\n/)
      .filter(Boolean)
      .map((l) => JSON.parse(l))
  }

  /** Fetch one finding by id (undefined when absent). */
  async get(id) {
    return (await this.list()).find((f) => f.id === id)
  }

  /**
   * Insert or replace a finding (matched by `id`). New findings get the next
   * F-NNNN id. Returns the stored record.
   */
  async upsert(input) {
    await this.ready
    const all = await this.list()
    const isUpdate = typeof input.id === 'string' && input.id.trim() !== ''
    if (!isUpdate && all.length >= this.maxFindings) {
      throw fatal('FINDINGS_CAP', `findings store is capped at ${this.maxFindings} records`, {
        fallbackAction: 'triage existing findings (reject false positives) or raise maxFindings in config',
      })
    }
    const now = new Date().toISOString()
    let record
    if (isUpdate) {
      const idx = all.findIndex((f) => f.id === input.id)
      if (idx === -1) throw fatal('FINDING_NOT_FOUND', `no finding with id ${input.id}`)
      record = { ...all[idx], ...input, id: all[idx].id, updatedAt: now }
    } else {
      const seq = all.reduce((m, f) => Math.max(m, Number(/^F-(\d+)$/.exec(f.id ?? '')?.[1] ?? 0)), 0) + 1
      record = { ...input, id: `F-${String(seq).padStart(4, '0')}`, createdAt: now, updatedAt: now }
    }
    record['@type'] = 'VulnerabilityFinding'
    record.status = record.status ?? 'candidate'
    validateFinding(record)

    const next = isUpdate ? all.map((f) => (f.id === record.id ? record : f)) : [...all, record]
    const tmp = this.file + '.tmp'
    await writeFile(tmp, next.map((f) => JSON.stringify(f)).join('\n') + '\n', 'utf8')
    await rename(tmp, this.file)
    return record
  }

  async counts() {
    const all = await this.list()
    const by = { candidate: 0, confirmed: 0, rejected: 0 }
    for (const f of all) by[f.status] = (by[f.status] ?? 0) + 1
    return { total: all.length, ...by }
  }
}
