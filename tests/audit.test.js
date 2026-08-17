import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { AuditLog, redactAuditArgs } from '../src/audit.js'
import { Level, fatal, toErrorResult } from '../src/errors.js'

test('redactAuditArgs scrubs headers, body and secret-named fields', () => {
  const out = redactAuditArgs({
    url: 'https://example.com/login',
    headers: { Authorization: 'Bearer xyz', Accept: '*/*' },
    body: '{"password":"hunter2"}',
    apiKey: 'AKIAsecret',
    nested: { token: 't0ken', keep: 'ok' },
  })
  assert.equal(out.url, 'https://example.com/login') // untouched
  assert.equal(out.headers.Authorization, '***REDACTED***')
  assert.equal(out.headers.Accept, '*/*')
  assert.match(out.body, /^\*\*\*BODY\(\d+B\)\*\*\*$/)
  assert.equal(out.apiKey, '***REDACTED***')
  assert.equal(out.nested.token, '***REDACTED***')
  assert.equal(out.nested.keep, 'ok')
})

test('redactAuditArgs passes args through unchanged when redact:false', () => {
  const args = {
    headers: { Authorization: 'Bearer xyz' },
    body: '{"password":"hunter2"}',
    apiKey: 'AKIAsecret',
  }
  const out = redactAuditArgs(args, { redact: false })
  assert.equal(out, args) // identity: no scrubbing applied
  assert.equal(out.headers.Authorization, 'Bearer xyz')
  assert.equal(out.apiKey, 'AKIAsecret')
})

async function withDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-cyber-audit-'))
  try {
    await fn(dir)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

test('audit chain verifies and survives reopen', async () => {
  await withDir(async (dir) => {
    const log = new AuditLog(dir)
    log.append({ event: 'a', n: 1 })
    log.append({ event: 'b', n: 2 })
    await log.flush()
    const result = await AuditLog.verify(log.file)
    assert.equal(result.ok, true)
    assert.equal(result.entries, 2)

    const reopened = new AuditLog(dir)
    await reopened.append({ event: 'c' })
    await reopened.flush()
    const r2 = await AuditLog.verify(log.file)
    assert.equal(r2.ok, true)
    assert.equal(r2.entries, 3)
  })
})

test('tampering with a historical entry breaks verification', async () => {
  await withDir(async (dir) => {
    const log = new AuditLog(dir)
    log.append({ event: 'a' })
    log.append({ event: 'b' })
    await log.flush()

    const text = await readFile(log.file, 'utf8')
    const tampered = text.replace('"event":"a"', '"event":"x"')
    await writeFile(log.file, tampered, 'utf8')

    const result = await AuditLog.verify(log.file)
    assert.equal(result.ok, false)
    assert.equal(result.brokenAt, 1)
    assert.match(result.reason, /hash mismatch/)
  })
})

test('deleting the tail breaks the chain at the next append boundary', async () => {
  await withDir(async (dir) => {
    const log = new AuditLog(dir)
    for (let i = 0; i < 3; i++) log.append({ event: `e${i}` })
    await log.flush()
    const lines = (await readFile(log.file, 'utf8')).split('\n').filter(Boolean)
    await writeFile(log.file, lines.slice(0, 2).join('\n') + '\n' + lines[2].replace('"seq":3', '"seq":99'), 'utf8')
    const result = await AuditLog.verify(log.file)
    assert.equal(result.ok, false)
  })
})

test('error taxonomy shape', () => {
  const r = toErrorResult(fatal('SCOPE_DENIED', 'nope', { fallbackAction: 'pick another target' }))
  assert.equal(r.ok, false)
  assert.equal(r.error.level, Level.FATAL)
  assert.equal(r.error.error_code, 'SCOPE_DENIED')
  assert.equal(r.error.fallback_action, 'pick another target')

  const plain = toErrorResult(new Error('boom'))
  assert.equal(plain.error.level, Level.FATAL)
  assert.equal(plain.error.error_code, 'INTERNAL')
})
