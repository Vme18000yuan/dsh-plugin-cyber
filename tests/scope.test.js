import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createScope, createScopeManager, normalizeTarget, validateScopeConfig } from '../src/scope.js'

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

test('scope manager starts empty (deny-all) and enforces after set()', () => {
  const m = createScopeManager()
  assert.equal(m.configured, false)
  assert.equal(m.test('example.com').allow, false) // deny-all until set

  m.set({ domains: ['example.com'], cidrs: [], allowPrivate: false })
  assert.equal(m.configured, true)
  assert.equal(m.test('a.example.com').allow, true)
  assert.equal(m.test('other.net').allow, false)

  // a later set() fully replaces the prior scope
  m.set({ domains: ['other.net'], cidrs: [], allowPrivate: false })
  assert.equal(m.test('a.example.com').allow, false)
  assert.equal(m.test('other.net').allow, true)
})

test('validateScopeConfig flags malformed cidrs and domains', () => {
  const { invalidCidrs, invalidDomains } = validateScopeConfig({
    domains: ['example.com', 'not_a_domain', 'nodot'],
    cidrs: ['10.0.0.0/8', '999.1.1.1/24', 'garbage'],
  })
  assert.deepEqual(invalidCidrs, ['999.1.1.1/24', 'garbage'])
  assert.ok(invalidDomains.includes('not_a_domain'))
  assert.ok(invalidDomains.includes('nodot'))
  assert.ok(!invalidDomains.includes('example.com'))
})
