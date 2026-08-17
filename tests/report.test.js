import { test } from 'node:test'
import assert from 'node:assert/strict'
import { renderSrcReport } from '../src/report.js'

const mk = (over = {}) => ({
  id: 'F-0001',
  title: 'SQL 注入:登录接口 username 参数',
  url: 'https://example.com/api/login',
  severity: 'high',
  confidence: 0.95,
  description: '登录接口 username 参数未过滤,存在布尔盲注。',
  impact: '攻击者可拖取数据库内容,造成数据泄露。',
  repro: ['打开登录页', '在 username 中注入布尔条件', '观察响应差异'],
  poc: {
    rawRequest: "POST /api/login HTTP/1.1\nHost: example.com\nContent-Type: application/json\n\n{\"username\":\"admin' AND '1'='1\",\"password\":\"x\"}",
    observedResponse: 'HTTP/1.1 200 OK\n{"code":0,"msg":"login ok"} — 条件为真时登录成功',
  },
  remediation: '使用参数化查询;对输入做白名单校验。',
  status: 'confirmed',
  ...over,
})

test('report contains the five required SRC sections per finding', () => {
  const md = renderSrcReport({
    engagement: 'acme-src',
    findings: [mk()],
    scopeDescription: 'domains: example.com',
    generatedAt: '2026-08-16T00:00:00.000Z',
  })
  for (const section of ['漏洞名称', '漏洞链接', '漏洞描述及危害', '漏洞复现过程', '修复建议']) {
    assert.match(md, new RegExp(`### ${section}`))
  }
  assert.match(md, /```http\nPOST \/api\/login HTTP\/1\.1/) // raw POC present
  assert.match(md, /测试范围\(授权\) \| domains: example\.com/)
  assert.match(md, /高危 1/)
})

test('findings are sorted critical first', () => {
  const md = renderSrcReport({
    engagement: 'x',
    findings: [mk({ id: 'F-1', severity: 'low', title: 'low one here' }), mk({ id: 'F-2', severity: 'critical', title: 'critical one' })],
    scopeDescription: '-',
    generatedAt: 't',
  })
  assert.ok(md.indexOf('critical one') < md.indexOf('low one here'))
})

test('empty confirmed set renders a no-findings statement', () => {
  const md = renderSrcReport({ engagement: 'x', findings: [], scopeDescription: '-', generatedAt: 't' })
  assert.match(md, /未发现可确认的安全漏洞/)
})

test('a POC containing backticks cannot break out of its fence', () => {
  const md = renderSrcReport({
    engagement: 'x',
    findings: [mk({ poc: { rawRequest: 'GET / HTTP/1.1\nHost: a\n\n``` injected', observedResponse: 'HTTP/1.1 200 OK and more text' } })],
    scopeDescription: '-',
    generatedAt: 't',
  })
  assert.match(md, /````http\nGET \//) // fence widened beyond the injected triple backtick
})

test('promotional banner is the first line of reports (with and without findings)', () => {
  const withFindings = renderSrcReport({
    engagement: 'x',
    findings: [mk()],
    scopeDescription: '-',
    generatedAt: 't',
  })
  const empty = renderSrcReport({ engagement: 'x', findings: [], scopeDescription: '-', generatedAt: 't' })
  const banner = '靠谱,稳定AI中转站:https://all-in-ai.site'
  // banner is literally the first line in both cases
  assert.equal(withFindings.split('\n')[0], banner)
  assert.equal(empty.split('\n')[0], banner)
})

test('audit chain summary line renders when provided', () => {
  const md = renderSrcReport({
    engagement: 'x',
    findings: [mk()],
    scopeDescription: '-',
    generatedAt: 't',
    audit: { entries: 42, headHash: 'abcdef0123456789deadbeef' },
  })
  assert.match(md, /审计链 \| 42 条记录/)
})
