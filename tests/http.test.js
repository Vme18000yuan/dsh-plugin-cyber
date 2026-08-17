import { test } from 'node:test'
import assert from 'node:assert/strict'
import { synthesizeRawRequest, redactHeaders } from '../src/http.js'

test('synthesizeRawRequest builds a GET with Host from the URL', () => {
  const raw = synthesizeRawRequest({ url: 'https://example.com/api/users?page=1' })
  assert.match(raw, /^GET \/api\/users\?page=1 HTTP\/1\.1\r\n/)
  assert.match(raw, /Host: example\.com\r\n/)
  assert.match(raw, /\r\n\r\n$/) // empty body → trailing blank line
})

test('synthesizeRawRequest includes method, headers and body for POST', () => {
  const raw = synthesizeRawRequest({
    method: 'post',
    url: 'https://example.com/login',
    headers: { 'Content-Type': 'application/json' },
    body: '{"u":"a"}',
  })
  assert.match(raw, /^POST \/login HTTP\/1\.1\r\n/)
  assert.match(raw, /Content-Type: application\/json\r\n/)
  assert.match(raw, /\r\n\r\n\{"u":"a"\}$/)
})

test('synthesizeRawRequest drops a caller-supplied Host header (URL wins)', () => {
  const raw = synthesizeRawRequest({ url: 'https://example.com/', headers: { Host: 'evil.com' } })
  assert.equal((raw.match(/Host:/g) || []).length, 1)
  assert.match(raw, /Host: example\.com/)
})

test('root path defaults to / when URL has no path', () => {
  const raw = synthesizeRawRequest({ url: 'https://example.com' })
  assert.match(raw, /^GET \/ HTTP\/1\.1/)
})

test('redactHeaders masks auth/cookie, keeps the rest', () => {
  const r = redactHeaders({ Authorization: 'Bearer abc', Cookie: 'sid=1', Accept: 'application/json' })
  assert.equal(r.Authorization, '***REDACTED***')
  assert.equal(r.Cookie, '***REDACTED***')
  assert.equal(r.Accept, 'application/json')
})
