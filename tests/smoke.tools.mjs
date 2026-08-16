/**
 * Functional smoke test: drives the registered tool handlers the way the
 * harness pipeline would (args + { signal }), covering scope denial, the
 * evidence gate, phase transitions and report rendering. Run from an
 * installed profile directory:
 *   cd ~/.dsh/profiles/cyber && node --preserve-symlinks smoke.tools.mjs
 */
import { Context } from '@deepseek-ai/cordis'
import * as plugin from 'deepseek-harness-cyber'

const DIR = process.env.SMOKE_DIR || 'C:/Users/lenovo/AppData/Local/Temp/dsh-cyber-tools'

const ctx = new Context()
const tools = new Map()
ctx.provide('skills', { registerProvider: () => () => {}, register: () => () => {} })
ctx.provide('tools', { register: (def) => { tools.set(def.name, def); return () => {} } })
ctx.provide('systemPrompt', { section: () => () => {} })

const fiber = ctx.plugin(plugin, {
  engagement: 'smoke-tools',
  dataDir: DIR,
  scope: { domains: ['example.com'], cidrs: [], allowPrivate: false },
})
await new Promise((r) => setTimeout(r, 800))

const exec = () => ({ signal: AbortSignal.timeout(20_000), callId: 'smoke' })
let failures = 0
const check = (label, cond) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${label}`)
  if (!cond) failures++
}

// 1. scope gate on a recon tool (no binary needed — denial precedes spawn)
let r = await tools.get('recon_subdomains').execute({ domain: 'out-of-scope.net' }, exec())
check('recon denied out of scope', r.ok === false && r.error.error_code === 'SCOPE_DENIED' && r.error.level === 'FATAL')

// 2. empty-scope plugin refuses even in-scope-looking domains
//    (covered by unit tests; skip re-mounting here)

// 3. missing binary surfaces as FATAL/BINARY_MISSING with a fallback hint
r = await tools.get('recon_subdomains').execute({ domain: 'example.com' }, exec())
check('in-scope call reaches spawn (binary error is structured)', r.ok === true || (r.error?.error_code === 'BINARY_MISSING' && r.error.level === 'FATAL' && !!r.error.fallback_action))
console.log('   →', JSON.stringify(r).slice(0, 160))

// 4. evidence gate: candidate ok, confirmed without POC refused
r = await tools.get('finding_record').execute({
  finding: {
    title: 'Reflected XSS in search', url: 'https://example.com/s?q=1', severity: 'medium',
    description: 'q reflects unencoded into the HTML body.', impact: 'Script execution in victim session.',
    repro: ['open /s', 'submit payload', 'observe reflection'], remediation: 'Encode output; add CSP.',
  },
}, exec())
check('candidate accepted', r.ok === true && r.status === 'candidate')
const id = r.id

r = await tools.get('finding_record').execute({
  finding: { id, status: 'confirmed' },
}, exec())
check('confirmation without evidence refused', r.ok === false && r.error.error_code === 'FINDING_INVALID')

// 5. confirmation with raw HTTP POC + observed response accepted
r = await tools.get('finding_record').execute({
  finding: {
    id, status: 'confirmed', confidence: 0.9,
    poc: {
      rawRequest: 'GET /s?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\nHost: example.com\nAccept: text/html\n\n',
      observedResponse: 'HTTP/1.1 200 OK\n... <div class="result"><script>alert(1)</script></div> ...',
    },
  },
}, exec())
check('confirmation with evidence accepted', r.ok === true && r.status === 'confirmed')

// 6. finding URL outside scope is refused even with valid content
r = await tools.get('finding_record').execute({
  finding: {
    title: 'Out of scope finding', url: 'https://other.net/x', severity: 'low',
    description: 'Should never be recorded.', impact: 'None — must be rejected.', repro: ['step one'], remediation: 'Not applicable here.',
  },
}, exec())
check('out-of-scope finding refused', r.ok === false && r.error.error_code === 'SCOPE_DENIED')

// 7. phase machine
r = await tools.get('flow_advance').execute({ phase: 'triage', reason: 'recon and detection done (smoke)' }, exec())
check('flow advance to triage', r.ok === true && r.transition.to === 'triage')
r = await tools.get('flow_status').execute({}, exec())
check('flow status reflects triage', r.ok === true && r.phase === 'triage')

// 8. report render — only confirmed findings, five SRC sections
r = await tools.get('report_render').execute({}, exec())
check('report rendered', r.ok === true && r.confirmedFindings === 1)
const fs = await import('node:fs/promises')
const md = await fs.readFile(r.file, 'utf8')
for (const section of ['漏洞名称', '漏洞链接', '漏洞描述及危害', '漏洞复现过程', '修复建议']) {
  check(`report has ${section}`, md.includes(`### ${section}`))
}
check('report embeds raw HTTP POC', md.includes('```http') && md.includes('GET /s?q='))

// 9. audit chain verifies and contains the operations above
r = await tools.get('audit_verify').execute({}, exec())
check('audit chain intact', r.ok === true && r.chain.ok === true && r.chain.entries >= 4)

await fiber.dispose()
console.log(failures === 0 ? 'ALL PASS' : `${failures} FAILURES`)
process.exit(failures === 0 ? 0 : 1)
