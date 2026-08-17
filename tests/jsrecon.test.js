import { test } from 'node:test'
import assert from 'node:assert/strict'
import { extractJsUrls, extractEndpoints, extractSecrets, redactSecret } from '../src/jsrecon.js'

test('extractJsUrls finds script src and sourcemap, absolutized', () => {
  const html = `
    <script src="/static/app.js"></script>
    <script src="https://cdn.example.com/vendor.js?v=2"></script>
    <script>//# sourceMappingURL=/static/app.js.map</script>
  `
  const urls = extractJsUrls(html, 'https://example.com/index.html')
  assert.ok(urls.includes('https://example.com/static/app.js'))
  assert.ok(urls.includes('https://cdn.example.com/vendor.js?v=2'))
  assert.ok(urls.some((u) => u.endsWith('/static/app.js.map')))
})

test('extractEndpoints pulls api paths and fetch/axios URLs', () => {
  const js = `
    const base = "/api/v1/users";
    fetch("/graphql", {});
    axios.get("https://api.example.com/internal/report");
    const mime = "application/json";
  `
  const eps = extractEndpoints(js)
  assert.ok(eps.includes('/api/v1/users'))
  assert.ok(eps.includes('/graphql'))
  assert.ok(eps.includes('https://api.example.com/internal/report'))
  assert.ok(!eps.includes('application/json')) // mime type filtered
})

test('extractSecrets detects common secret shapes', () => {
  const js = `
    const awsKey = "AKIAIOSFODNN7EXAMPLE";
    const g = "AIzaSyA12345678901234567890123456789012";
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmno";
    const apiKey = "1234567890abcdef1234";
  `
  const found = extractSecrets(js)
  const types = found.map((f) => f.type)
  assert.ok(types.includes('aws-access-key-id'))
  assert.ok(types.includes('google-api-key'))
  assert.ok(types.includes('jwt'))
})

test('extractSecrets masks the plaintext secret by default', () => {
  const secret = 'AKIAIOSFODNN7EXAMPLE'
  const found = extractSecrets(`key="${secret}"`)
  assert.ok(found.length > 0)
  for (const f of found) {
    assert.ok(!f.redacted.includes(secret), 'redacted value must not contain full secret')
    assert.ok(!f.context.includes(secret), 'context must not contain full secret')
    assert.match(f.redacted, /\*/) // is masked
    assert.equal(f.value, undefined, 'no plaintext value field when redacting')
  }
})

test('extractSecrets returns plaintext when redact:false (authorized reproduction)', () => {
  const secret = 'AKIAIOSFODNN7EXAMPLE'
  const found = extractSecrets(`key="${secret}"`, { redact: false })
  assert.ok(found.length > 0)
  const f = found.find((x) => x.type === 'aws-access-key-id')
  assert.ok(f, 'aws key detected')
  assert.equal(f.value, secret, 'plaintext value exposed for reproduction')
  assert.equal(f.redacted, secret, 'redacted field mirrors raw value in plaintext mode')
  assert.ok(f.context.includes(secret), 'context preserves the raw secret in plaintext mode')
})

test('redactSecret keeps a 4-char head and masks the rest', () => {
  assert.equal(redactSecret('abcd'), '****')
  assert.match(redactSecret('AKIAIOSFODNN7EXAMPLE'), /^AKIA\*+…?$/)
})
