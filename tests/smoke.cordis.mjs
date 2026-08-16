/**
 * Cordis-level smoke test: mounts the plugin on a real (stub-serviced) Cordis
 * context, inspects registrations, disposes, and verifies the audit chain.
 * Requires the plugin installed into a dsh profile (peer deps resolve from
 * the profile node_modules). Run from that profile directory:
 *   cd ~/.dsh/profiles/cyber && node --preserve-symlinks smoke.cordis.mjs
 */
import { Context } from '@deepseek-ai/cordis'
import * as plugin from 'deepseek-harness-cyber'

class Stub {
  constructor(key) { this.key = key }
}

const ctx = new Context()
const registered = { tools: new Map(), sections: [], listeners: [] }

ctx.provide('skills', { registerProvider: () => () => {}, register: () => () => {} })
ctx.provide('tools', { register: (def) => { registered.tools.set(def.name, def); return () => {} } })
ctx.provide('systemPrompt', { section: (s) => { registered.sections.push(s); return () => {} } })

const origOn = ctx.on.bind(ctx)
ctx.on = (name, listener, opts) => { registered.listeners.push(name); return origOn(name, listener, opts) }

const fiber = ctx.plugin(plugin, {
  engagement: 'smoke-test',
  dataDir: process.env.SMOKE_DIR || 'C:/Users/lenovo/AppData/Local/Temp/dsh-cyber-smoke',
  scope: { domains: ['example.com'], cidrs: [], allowPrivate: false },
})
await new Promise((r) => setTimeout(r, 1500))

console.log('TOOLS:', [...registered.tools.keys()].join(', '))
console.log('SECTIONS:', registered.sections.map((s) => `${s.name}@${s.order}`).join(', '))
console.log('LISTENERS:', [...new Set(registered.listeners)].join(', '))
const section = registered.sections.find((s) => s.name === 'pentest:flow')
console.log('PROMPT PREVIEW:', String(typeof section.text === 'function' ? section.text({}) : section.text).split('\n').slice(0, 6).join(' | '))

for (const [name, def] of registered.tools) {
  console.log(`  ${name}: timeoutMs=${def.timeoutMs}`)
}

// audit chain: plugin.load was appended at mount; flush happens at dispose
const { AuditLog } = await import('deepseek-harness-cyber/src/audit.js').catch(() => import('file:///E:/SKill/deepseek-harness/deepseek-harness-cyber/src/audit.js'))
const dir = process.env.SMOKE_DIR || 'C:/Users/lenovo/AppData/Local/Temp/dsh-cyber-smoke'

await fiber.dispose() // reversible effects unwind; audit queue flushes here
console.log('DISPOSED OK')

const verify = await AuditLog.verify(dir + '/audit.jsonl')
console.log('AUDIT CHAIN:', JSON.stringify(verify))
process.exit(0)
