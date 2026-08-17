/**
 * Asset store — the persistent inventory of everything recon discovers, the
 * peer of FindingStore. Without it, subdomains/ports/endpoints/JS files exist
 * only in the model's context and are lost the moment the harness compacts it,
 * forcing re-scans and losing continuity across a long engagement.
 *
 * Records are deduplicated on `type + value`; a repeat sighting updates
 * `lastSeen` and merges `meta` instead of appending a duplicate.
 *
 * SECURITY: `secret`-type assets store a REDACTED value only. Plaintext
 * credentials never reach this file (redaction happens upstream in jsrecon).
 *
 * Storage mirrors FindingStore: append-rewrite JSONL through a tmp-file rename
 * so a crash mid-write cannot tear the file; self-initializing `ready`.
 */

import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fatal } from './errors.js'

export const ASSET_TYPES = ['subdomain', 'host', 'port', 'endpoint', 'jsfile', 'secret']

export class AssetStore {
  /** @param {string} dir engagement data directory */
  constructor(dir, { maxAssets = 2000 } = {}) {
    this.dir = dir
    this.file = join(dir, 'assets.jsonl')
    this.maxAssets = maxAssets
    this.ready = mkdir(this.dir, { recursive: true })
  }

  /** @returns {Promise<object[]>} */
  async list(filter = {}) {
    await this.ready
    let text
    try {
      text = await readFile(this.file, 'utf8')
    } catch (err) {
      if (err.code === 'ENOENT') return []
      throw err
    }
    let all = text
      .split(/\r?\n/)
      .filter(Boolean)
      .map((l) => JSON.parse(l))
    if (filter.type) all = all.filter((a) => a.type === filter.type)
    return all
  }

  static #key(a) {
    return `${a.type}\0${a.value}`
  }

  /**
   * Insert or merge many assets at once (one file rewrite). Each input:
   * { type, value, source?, meta? }. Returns { added, updated, total }.
   */
  async upsertMany(inputs) {
    await this.ready
    const all = await this.list()
    const index = new Map(all.map((a) => [AssetStore.#key(a), a]))
    const now = new Date().toISOString()
    let added = 0
    let updated = 0

    for (const raw of inputs) {
      if (!raw || typeof raw.type !== 'string' || !ASSET_TYPES.includes(raw.type)) {
        throw fatal('ASSET_INVALID', `asset.type must be one of ${ASSET_TYPES.join(', ')}`)
      }
      if (typeof raw.value !== 'string' || !raw.value.trim()) {
        throw fatal('ASSET_INVALID', 'asset.value is required')
      }
      const key = AssetStore.#key(raw)
      const existing = index.get(key)
      if (existing) {
        existing.lastSeen = now
        if (raw.source) existing.source = raw.source
        if (raw.meta) existing.meta = { ...(existing.meta ?? {}), ...raw.meta }
        updated++
      } else {
        if (index.size >= this.maxAssets) {
          throw fatal('ASSETS_CAP', `asset store is capped at ${this.maxAssets} records`, {
            fallbackAction: 'raise maxAssets in config or narrow the recon target set',
          })
        }
        const record = {
          '@type': 'Asset',
          type: raw.type,
          value: raw.value.trim(),
          source: raw.source ?? 'unknown',
          meta: raw.meta ?? {},
          firstSeen: now,
          lastSeen: now,
        }
        index.set(key, record)
        added++
      }
    }

    const next = [...index.values()]
    const tmp = this.file + '.tmp'
    await writeFile(tmp, next.map((a) => JSON.stringify(a)).join('\n') + '\n', 'utf8')
    await rename(tmp, this.file)
    return { added, updated, total: next.length }
  }

  /** Convenience single-record upsert. */
  async upsert(input) {
    return this.upsertMany([input])
  }

  async counts() {
    const all = await this.list()
    const by = Object.fromEntries(ASSET_TYPES.map((t) => [t, 0]))
    for (const a of all) by[a.type] = (by[a.type] ?? 0) + 1
    return { total: all.length, ...by }
  }
}
