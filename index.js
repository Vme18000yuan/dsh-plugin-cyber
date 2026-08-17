import { fileURLToPath } from 'node:url'
import Schema from '@deepseek-ai/schemastery'
import { dshHomePath } from '@deepseek-ai/dsh-home-paths'
import { apply as applySkillFilesystem } from '@deepseek-ai/dsh-skill-filesystem'
import { createScopeManager } from './src/scope.js'
import { FindingStore } from './src/findings.js'
import { AssetStore } from './src/assets.js'
import { AuditLog, mountAudit } from './src/audit.js'
import { FlowState, mountFlowPrompt } from './src/flow.js'
import { mountBashGate } from './src/gate.js'
import { mountReconTools, mountFindingTools } from './src/tools.js'

/** Stable loader name for the bundled cybersecurity skill provider. */
export const name = 'dsh-plugin-cyber'

/** The provider requires the host skill registry; tools/prompt services come from dsh-base. */
export const inject = ['skills', 'tools', 'systemPrompt']

/**
 * Plugin config — validated by the loader BEFORE apply runs (bad config fails
 * the load loudly). `scope` is deliberately default-deny: with no domains and
 * no CIDRs configured, every recon/scan/detect call is refused and the bash
 * gate blocks out-of-scope network commands. The pipeline stays inert until
 * the operator writes down what is authorized.
 */
export const Config = Schema.object({
  engagement: Schema.string().description('Engagement name; namespaces the data directory.').default('default'),
  dataDir: Schema.string().description('Override for the engagement data directory (default: ~/.dsh/dsh-plugin-cyber/<engagement>).').default(''),
  scope: Schema.object({
    domains: Schema.array(Schema.string()).description('Authorized root domains; subdomains included.').default([]),
    cidrs: Schema.array(Schema.string()).description('Authorized IPv4 CIDR ranges (IPv6: exact literals only).').default([]),
    allowPrivate: Schema.boolean().description('Allow private/loopback/reserved targets (lab use).').default(false),
  }).default({ domains: [], cidrs: [], allowPrivate: false }),
  gateBash: Schema.union(['deny', 'ask', 'off'])
    .description(
      "Bash gate mode: 'deny' blocks out-of-scope network commands; 'ask' escalates to the human operator " +
        "via the harness approval seam (headless profiles fail closed to deny); 'off' disables the tripwire. " +
        'The hard scope checks inside the structured recon/scan/finding tools are NOT configurable.',
    )
    .default('deny'),
  gateAllow: Schema.array(Schema.string()).description('Extra benign hosts the bash gate ignores (beyond the built-in registry/download allowlist).').default([]),
  maxScanRate: Schema.number().description('Upper bound for scanner request/packet rates.').default(50),
  maxFindings: Schema.number().description('Cap on stored findings per engagement.').default(500),
  maxAssets: Schema.number().description('Cap on stored recon assets (endpoints/JS/secrets/etc.) per engagement.').default(2000),
  httpMaxBytes: Schema.number().description('Max response bytes read by http_request/js_recon (truncated beyond).').default(524288),
  httpMaxRedirects: Schema.number().description('Max in-scope redirect hops http_request/js_recon will follow.').default(5),
  redactSecrets: Schema.boolean()
    .description(
      'Mask hardcoded secrets found by js_recon in tool output and the asset store (default). ' +
        'Set false ONLY on authorized engagements that need plaintext to prove impact / enable ' +
        'manual reproduction — assets.jsonl and any report then hold live credentials.',
    )
    .default(true),
  redactAuditArgs: Schema.boolean()
    .description(
      'Mask secret-bearing tool arguments (auth headers, cookies, tokens, bodies) in audit.jsonl. ' +
        'Keep true even when redactSecrets is false, so the tamper-evident log is not a credential store.',
    )
    .default(true),
})

// Resolve the copied skills beside this module so the bundle works regardless
// of the profile cwd or the directory from which dsh was launched.
const skillRoot = fileURLToPath(new URL('./skills/', import.meta.url))

const sanitize = (s) => String(s).replace(/[^a-zA-Z0-9_-]+/g, '-').replace(/^-+|-+$/g, '') || 'default'

/**
 * Mount the bundle:
 *  1. the 817 upstream cybersecurity skills as an isolated package-local provider;
 *  2. the engagement pipeline — scope gate, recon/detect tools, findings store
 *     with an evidence gate, SRC report renderer, phase state machine with
 *     prompt guidance, and a hash-chained operation audit log.
 *
 * Everything registers through Cordis effects (ctx.tools.register / ctx.on /
 * ctx.systemPrompt.section) or ctx.effect, so unloading the plugin releases
 * every listener, tool and file resource with no leaks — the framework's
 * reversible-effect model is the teardown mechanism.
 *
 * @param {import('@deepseek-ai/cordis').Context} ctx - dsh plugin context.
 * @param {object} config - plugin config, already validated against the exported Config schema.
 */
export function apply(ctx, config) {
  // 1. Skills provider (bundled assets are immutable → no watcher).
  applySkillFilesystem(ctx, {
    providerName: name,
    includeDefaultRoots: false,
    bundledSkillDir: skillRoot,
    watch: false,
  })

  // 2. Engagement pipeline.
  // Scope is a runtime-mutable holder: it starts from config.scope (which now
  // defaults to empty → deny-all) and the operator sets/updates it during the
  // session via the scope_set tool. Every module below closes over this same
  // object, so a scope_set call is seen everywhere at once. The hard test()
  // check still runs on every target regardless of how scope was entered.
  const scope = createScopeManager(config.scope)
  const dir = config.dataDir || dshHomePath('dsh-plugin-cyber', sanitize(config.engagement))

  const audit = new AuditLog(dir)
  const store = new FindingStore(dir, { maxFindings: config.maxFindings })
  const assets = new AssetStore(dir, { maxAssets: config.maxAssets })
  const flow = new FlowState(dir)

  mountAudit(ctx, audit, { redactArgs: config.redactAuditArgs })
  if (config.gateBash !== 'off') mountBashGate(ctx, { scope, gateAllow: config.gateAllow, audit, mode: config.gateBash })
  mountFlowPrompt(ctx, { flow, scope, scopeDescription: () => scope.describe() })
  mountReconTools(ctx, {
    scope,
    maxScanRate: config.maxScanRate,
    assets,
    httpMaxBytes: config.httpMaxBytes,
    httpMaxRedirects: config.httpMaxRedirects,
    redactSecrets: config.redactSecrets,
  })
  mountFindingTools(ctx, {
    scope,
    store,
    flow,
    audit,
    engagement: config.engagement,
    scopeDescription: () => scope.describe(),
  })

  audit.append({ event: 'plugin.load', engagement: config.engagement, scope: scope.describe(), dataDir: dir })
}
