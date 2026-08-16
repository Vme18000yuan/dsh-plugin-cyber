import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createScope, normalizeTarget } from '../src/scope.js'

const scoped = () =>
  createScope({ domains: ['example.com', '*.api.test.cn'], cidrs: ['185.199.108.0/22'], allowPrivate: false })

test('normalizeTarget parses urls, hosts, host:port, ipv6 brackets', () => {
  assert.equal(normalizeTarget('https://a.example.com/path?q=1').host, 'a.example.com')
  assert.equal(normalizeTarget('example.com').host, 'example.com')
  assert.equal(normalizeTarget('example.com:8443').host, 'example.com')
  assert.equal(normalizeTarget('[2001:db8::1]:443').host, '2001:db8::1')
  assert.equal(normalizeTarget('example.com/').host, 'example.com')
  assert.equal(normalizeTarget(''), undefined)
})

test('exact domain and subdomains are in scope', () => {
  const s = scoped()
  assert.equal(s.test('example.com').allow, true)
  assert.equal(s.test('deep.api.example.com').allow, true)
  assert.equal(s.test('https://www.example.com/login').allow, true)
})

test('wildcard entry covers subdomains and the bare domain', () => {
  const s = scoped()
  assert.equal(s.test('v1.api.test.cn').allow, true)
  assert.equal(s.test('api.test.cn').allow, true)
  assert.equal(s.test('test.cn').allow, false)
})

test('lookalike domains are NOT in scope', () => {
  const s = scoped()
  assert.equal(s.test('example.com.evil.net').allow, false)
  assert.equal(s.test('notexample.com').allow, false)
})

test('ipv4 cidr membership', () => {
  const s = scoped()
  assert.equal(s.test('185.199.108.10').allow, true)
  assert.equal(s.test('185.199.112.10').allow, false)
})

test('private and loopback denied unless allowPrivate', () => {
  const s = scoped()
  assert.equal(s.test('192.168.1.1').allow, false)
  assert.equal(s.test('127.0.0.1').allow, false)
  assert.equal(s.test('localhost').allow, false)
  const lab = createScope({ domains: [], cidrs: ['192.168.0.0/16'], allowPrivate: true })
  assert.equal(lab.test('192.168.1.1').allow, true)
})

test('empty scope denies everything (fail closed)', () => {
  const s = createScope({ domains: [], cidrs: [] })
  const r = s.test('example.com')
  assert.equal(r.allow, false)
  assert.match(r.reason, /scope is empty/)
})

test('hostname against CIDR-only scope is denied as unverifiable', () => {
  const s = createScope({ domains: [], cidrs: ['203.0.113.0/24'] })
  const r = s.test('example.com')
  assert.equal(r.allow, false)
  assert.match(r.reason, /CIDR-only/)
})

test('unparseable targets are denied', () => {
  const s = scoped()
  assert.equal(s.test('http://[').allow, false)
})
