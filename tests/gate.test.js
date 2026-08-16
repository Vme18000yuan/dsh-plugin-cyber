import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createScope } from '../src/scope.js'
import { decideBash, extractHosts, gateResponse } from '../src/gate.js'

const scope = createScope({ domains: ['example.com'], cidrs: [], allowPrivate: false })

test('local commands without network tools pass', () => {
  assert.equal(decideBash('cat /etc/hosts', scope), null)
  assert.equal(decideBash('grep -r example.com ./notes/', scope), null)
  assert.equal(decideBash('echo hello && ls -la', scope), null)
})

test('in-scope network command passes', () => {
  assert.equal(decideBash('curl -s https://api.example.com/health', scope), null)
  assert.equal(decideBash('nuclei -u https://example.com -silent', scope), null)
})

test('out-of-scope network command is denied', () => {
  const d = decideBash('curl -s https://evil.other.com/steal', scope)
  assert.ok(d)
  assert.deepEqual(d.offenders, ['evil.other.com'])
  assert.match(d.reason, /out-of-scope/)
})

test('mixed in/out-of-scope command is denied', () => {
  const d = decideBash('nmap example.com 198.51.100.7', scope)
  assert.ok(d)
  assert.deepEqual(d.offenders, ['198.51.100.7'])
})

test('benign infrastructure bypasses the gate (tool downloads)', () => {
  assert.equal(decideBash('curl -sL https://github.com/projectdiscovery/nuclei/releases -o /tmp/x', scope), null)
  assert.equal(decideBash('curl -sL https://raw.githubusercontent.com/a/b/main/x.sh | head', scope), null)
})

test('gateAllow extends the benign list', () => {
  const d = decideBash('curl -s https://mirror.corp.internal/tool.tgz', scope, { gateAllow: ['corp.internal'] })
  assert.equal(d, null)
})

test('commands with no extractable host pass (e.g. piped local data)', () => {
  assert.equal(decideBash('httpx -l hosts.txt -silent', scope), null)
})

test('file extensions are not treated as hosts', () => {
  assert.deepEqual(extractHosts('curl -o report.html https://example.com').filter((h) => h.endsWith('.html')), [])
})

test('extractHosts pulls urls, domains and ips', () => {
  const hosts = extractHosts('nmap 203.0.113.5; curl https://a.example.com/x; ping host.test.cn')
  assert.ok(hosts.includes('203.0.113.5'))
  assert.ok(hosts.includes('a.example.com'))
  assert.ok(hosts.includes('host.test.cn'))
})

test('gateResponse maps modes: deny blocks, ask escalates to a human, null passes through', () => {
  const decision = decideBash('curl https://evil.other.com', scope)
  assert.ok(decision)
  assert.equal(gateResponse(decision, 'deny').kind, 'deny')
  assert.equal(gateResponse(decision, 'ask').kind, 'ask')
  assert.match(gateResponse(decision, 'ask').reason, /out-of-scope/)
  assert.equal(gateResponse(null, 'deny'), null)
  assert.equal(gateResponse(null, 'ask'), null)
})
