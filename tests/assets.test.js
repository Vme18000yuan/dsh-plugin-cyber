import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { AssetStore } from '../src/assets.js'

async function withStore(fn, opts) {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-cyber-assets-'))
  try {
    await fn(new AssetStore(dir, opts))
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

test('upsertMany adds distinct assets and dedups on type+value', async () => {
  await withStore(async (store) => {
    const r1 = await store.upsertMany([
      { type: 'endpoint', value: '/api/users', source: 'js_recon' },
      { type: 'endpoint', value: '/graphql', source: 'js_recon' },
      { type: 'jsfile', value: 'https://x/app.js', source: 'js_recon' },
    ])
    assert.equal(r1.added, 3)
    assert.equal(r1.total, 3)

    // re-seeing /api/users updates, does not add
    const r2 = await store.upsertMany([{ type: 'endpoint', value: '/api/users', source: 'js_recon', meta: { hits: 2 } }])
    assert.equal(r2.added, 0)
    assert.equal(r2.updated, 1)
    assert.equal(r2.total, 3)
  })
})

test('persists across instances and counts by type', async () => {
  await withStore(async (store) => {
    await store.upsertMany([
      { type: 'endpoint', value: '/a' },
      { type: 'endpoint', value: '/b' },
      { type: 'secret', value: 'jwt:eyJ0***' },
    ])
    const reopened = new AssetStore(store.dir)
    const counts = await reopened.counts()
    assert.equal(counts.total, 3)
    assert.equal(counts.endpoint, 2)
    assert.equal(counts.secret, 1)
    const onlySecrets = await reopened.list({ type: 'secret' })
    assert.equal(onlySecrets.length, 1)
  })
})

test('rejects invalid type and empty value', async () => {
  await withStore(async (store) => {
    await assert.rejects(() => store.upsert({ type: 'nope', value: 'x' }), /asset\.type must be one of/)
    await assert.rejects(() => store.upsert({ type: 'endpoint', value: '' }), /asset\.value is required/)
  })
})

test('enforces the maxAssets cap', async () => {
  await withStore(
    async (store) => {
      await store.upsertMany([
        { type: 'endpoint', value: '/1' },
        { type: 'endpoint', value: '/2' },
      ])
      await assert.rejects(() => store.upsert({ type: 'endpoint', value: '/3' }), /capped at 2 records/)
    },
    { maxAssets: 2 },
  )
})
