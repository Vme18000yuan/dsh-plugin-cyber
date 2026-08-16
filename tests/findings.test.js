import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { FindingStore, validateFinding, ValidationError } from '../src/findings.js'

const baseFinding = {
  title: 'Reflected XSS in search parameter',
  url: 'https://example.com/search?q=x',
  severity: 'medium',
  description: 'The q parameter is reflected into the HTML response without encoding.',
  impact: 'Session theft via injected script in the victim browser.',
  repro: ['Open /search', 'Submit the payload in q', 'Observe script execution'],
  remediation: 'Context-encode all reflected user input; deploy a CSP.',
}

async function withStore(fn) {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-cyber-findings-'))
  try {
    await fn(new FindingStore(dir))
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

test('validation accepts a well-formed candidate', () => {
  assert.equal(validateFinding(baseFinding), true)
})

test('validation rejects bad severity and short title', () => {
  assert.throws(() => validateFinding({ ...baseFinding, severity: 'epic' }), ValidationError)
  assert.throws(() => validateFinding({ ...baseFinding, title: 'x' }), ValidationError)
  assert.throws(() => validateFinding({ ...baseFinding, url: 'ftp://example.com' }), ValidationError)
})

test('evidence gate: confirmed requires rawRequest and observedResponse', () => {
  assert.throws(() => validateFinding({ ...baseFinding, status: 'confirmed' }), /poc\.rawRequest/)
  assert.throws(
    () => validateFinding({ ...baseFinding, status: 'confirmed', poc: { rawRequest: 'GET / HTTP/1.1\nHost: example.com\n' } }),
    /poc\.observedResponse/,
  )
  assert.equal(
    validateFinding({
      ...baseFinding,
      status: 'confirmed',
      poc: {
        rawRequest: 'GET /search?q=%3Cscript%3E HTTP/1.1\nHost: example.com\n\n',
        observedResponse: 'HTTP/1.1 200 OK\n...<script>alert(1)</script> reflected unencoded...',
      },
    }),
    true,
  )
})

test('store assigns sequential ids and persists across instances', async () => {
  await withStore(async (store) => {
    const a = await store.upsert(baseFinding)
    const b = await store.upsert({ ...baseFinding, title: 'Second finding here' })
    assert.equal(a.id, 'F-0001')
    assert.equal(b.id, 'F-0002')
    assert.equal(a.status, 'candidate')
    const reopened = new FindingStore(store.dir)
    assert.equal((await reopened.list()).length, 2)
  })
})

test('upsert by id updates in place', async () => {
  await withStore(async (store) => {
    const a = await store.upsert(baseFinding)
    const updated = await store.upsert({ id: a.id, status: 'rejected' })
    assert.equal(updated.id, a.id)
    assert.equal(updated.status, 'rejected')
    assert.equal((await store.list()).length, 1)
    assert.equal((await store.counts()).rejected, 1)
  })
})

test('update of unknown id fails with FINDING_NOT_FOUND', async () => {
  await withStore(async (store) => {
    await assert.rejects(() => store.upsert({ ...baseFinding, id: 'F-9999' }), /FINDING_NOT_FOUND|no finding with id/)
  })
})
