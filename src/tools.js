/**
 * Agent-facing tools. Every tool:
 *  - declares its parameter schema (validated by the harness before execute),
 *    timeoutMs (the pipeline's timeout-policy guard enforces it) and
 *    isConcurrencySafe — the real counterpart of a "capability manifest";
 *  - hard-checks every target against the authorized scope BEFORE spawning
 *    anything (fail closed);
 *  - returns one structured JSON value; failures come back through
 *    toErrorResult() as { ok:false, error:{ level, error_code, ... } }.
 *
 * Tool set (detection + verification + reporting only — no exploitation):
 *   recon_subdomains  subfinder passive enumeration
 *   recon_probe       httpx liveness/tech fingerprint
 *   recon_portscan    naabu (or nmap fallback) port scan
 *   js_recon          fetch frontend JS, extract endpoints + hardcoded secrets
 *   vuln_scan         nuclei template-based detection
 *   http_request      scope-checked HTTP request/replay (verification evidence)
 *   asset_list        list the persisted recon asset inventory
 *   finding_record    upsert a finding (evidence-gated confirmation)
 *   finding_list      list findings
 *   report_render     render confirmed findings as an SRC-format report
 *   flow_status       current pipeline phase + guidance
 *   flow_advance      move the phase machine (audited)
 *   audit_verify      verify the hash-chained operation log
 */

import { defineTool } from '@deepseek-ai/dsh-tools'
import { writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fatal, scopeDenied, toErrorResult, warning } from './errors.js'
import { run, lines, parseNucleiJsonl } from './exec.js'
import { validateFinding, ValidationError } from './findings.js'
import { renderSrcReport } from './report.js'
import { PHASES } from './flow.js'
import { validateScopeConfig } from './scope.js'
import { httpFetch, synthesizeRawRequest, redactHeaders, DEFAULT_MAX_BYTES, DEFAULT_MAX_REDIRECTS } from './http.js'
import { extractJsUrls, extractEndpoints, extractSecrets } from './jsrecon.js'

const text = (t) => [{ type: 'text', text: t }]
// The DSL requires additionalProperties to be stated explicitly; true keeps
// the output envelope open so we can evolve fields without schema churn.
const LOOSE_OBJECT = { type: 'object', additionalProperties: true }

const jsonRender = (value) => text(JSON.stringify(value, null, 2))

/** Spawn budget sits below the pipeline timeout so TIMEOUT reaches the model. */
const spawnBudget = (timeoutMs) => Math.max(5_000, timeoutMs - 5_000)

export function mountReconTools(ctx, { scope, maxScanRate, assets, httpMaxBytes = DEFAULT_MAX_BYTES, httpMaxRedirects = DEFAULT_MAX_REDIRECTS, redactSecrets = true }) {
  ctx.tools.register(
    defineTool({
      name: 'recon_subdomains',
      description:
        'Passive subdomain enumeration for an IN-SCOPE root domain via subfinder. ' +
        'Use in the recon phase to build the asset inventory. Returns discovered hostnames.',
      parameters: {
        domain: { type: 'string', required: true, description: 'Root domain inside the authorized scope, e.g. example.com' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 180_000,
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        try {
          const check = scope.test(args.domain)
          if (!check.allow) throw scopeError(args.domain, check.reason)
          const res = await run('subfinder', ['-d', check.host, '-silent', '-all', '-timeout', '10'], {
            timeoutMs: spawnBudget(180_000),
            signal: exec.signal,
          })
          const hosts = [...new Set(lines(res.stdout).map((h) => h.toLowerCase()))]
            .filter((h) => scope.test(h).allow) // enumeration can wander (CNAMEs out of zone) — filter hard
            .sort()
          return {
            ok: true,
            domain: check.host,
            hosts,
            count: hosts.length,
            warnings: res.code !== 0 ? [`subfinder exited ${res.code}: ${res.stderr.slice(-300)}`] : [],
          }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'recon_probe',
      description:
        'Probe IN-SCOPE hosts/URLs with httpx: liveness, status code, page title, tech fingerprint. ' +
        'Use after recon_subdomains to find live web services.',
      parameters: {
        targets: { type: 'array', items: { type: 'string' }, required: true, description: 'Hosts or URLs, each inside the authorized scope (max 200)' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 180_000,
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        try {
          if (args.targets.length > 200) throw fatal('TOO_MANY_TARGETS', 'max 200 targets per probe call', { fallbackAction: 'batch the targets' })
          const checked = args.targets.map((t) => {
            const c = scope.test(t)
            if (!c.allow) throw scopeError(t, c.reason)
            return c.host
          })
          const res = await run('httpx', ['-l', '-', '-json', '-silent', '-status-code', '-title', '-tech-detect', '-follow-redirects', '-timeout', '10', '-threads', '10'], {
            input: checked.join('\n') + '\n',
            timeoutMs: spawnBudget(180_000),
            signal: exec.signal,
          })
          const alive = []
          let malformed = 0
          for (const line of lines(res.stdout)) {
            try {
              const j = JSON.parse(line)
              alive.push({ url: j.url, status: j.status_code, title: j.title ?? '', tech: j.tech ?? [] })
            } catch {
              malformed++
            }
          }
          return { ok: true, alive, count: alive.length, malformed, probed: checked.length }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'recon_portscan',
      description:
        'Port-scan ONE in-scope host with naabu (fallback: nmap). Defaults to the top-1000 ports at a capped rate. ' +
        'Use to find exposed services before vulnerability detection.',
      parameters: {
        target: { type: 'string', required: true, description: 'Host or IP inside the authorized scope' },
        engine: { type: 'string', enum: ['auto', 'naabu', 'nmap'], description: 'Scanner engine (default auto: naabu, fallback nmap)' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 300_000,
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        try {
          const check = scope.test(args.target)
          if (!check.allow) throw scopeError(args.target, check.reason)
          const engine = args.engine ?? 'auto'
          const rate = Math.max(10, Math.min(Number(maxScanRate) || 50, 1000))

          const tryNaabu = engine === 'auto' || engine === 'naabu'
          const tryNmap = engine === 'auto' || engine === 'nmap'
          let lastErr
          if (tryNaabu) {
            try {
              const res = await run('naabu', ['-host', check.host, '-top-ports', '1000', '-rate', String(rate), '-silent'], {
                timeoutMs: spawnBudget(300_000),
                signal: exec.signal,
              })
              const ports = lines(res.stdout)
                .map((l) => /:(\d+)$/.exec(l)?.[1])
                .filter(Boolean)
                .map(Number)
                .sort((a, b) => a - b)
              return { ok: true, engine: 'naabu', host: check.host, openPorts: [...new Set(ports)] }
            } catch (err) {
              if (engine === 'naabu' || err?.code !== 'BINARY_MISSING') throw err
              lastErr = err // fall through to nmap
            }
          }
          if (tryNmap) {
            const res = await run('nmap', ['--top-ports', '1000', '--open', '-T3', '--max-rate', String(rate), '-oG', '-', check.host], {
              timeoutMs: spawnBudget(300_000),
              signal: exec.signal,
            })
            const portsLine = res.stdout.split('\n').find((l) => l.includes('Ports:')) ?? ''
            const openPorts = [...portsLine.matchAll(/(\d+)\/open/g)].map((m) => Number(m[1])).sort((a, b) => a - b)
            return { ok: true, engine: 'nmap', host: check.host, openPorts: [...new Set(openPorts)], fallbackFrom: lastErr ? 'naabu missing' : undefined }
          }
          throw lastErr
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'vuln_scan',
      description:
        'Template-based vulnerability DETECTION on in-scope web targets via nuclei. ' +
        'Findings are candidates only — verify each one (triage phase) before reporting. ' +
        'Rate-limited per engagement config; non-destructive community templates.',
      parameters: {
        targets: { type: 'array', items: { type: 'string' }, required: true, description: 'URLs/hosts inside scope (max 50 per call)' },
        severity: { type: 'array', items: { type: 'string' }, description: 'nuclei severity filter, e.g. ["critical","high"] (default: all)' },
        tags: { type: 'string', description: 'Optional nuclei -tags filter, e.g. "cve,exposure"' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 600_000,
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        try {
          if (args.targets.length > 50) throw fatal('TOO_MANY_TARGETS', 'max 50 targets per scan call', { fallbackAction: 'batch the targets' })
          const checked = args.targets.map((t) => {
            const c = scope.test(t)
            if (!c.allow) throw scopeError(t, c.reason)
            return t.includes('://') ? t : `https://${c.host}`
          })
          const rate = Math.max(10, Math.min(Number(maxScanRate) || 50, 500))
          const cmd = ['-l', '-', '-jsonl', '-rate-limit', String(rate), '-timeout', '10', '-retries', '1', '-no-color', '-silent']
          if (args.severity?.length) cmd.push('-severity', args.severity.join(','))
          if (args.tags) cmd.push('-tags', args.tags)
          const res = await run('nuclei', cmd, { input: checked.join('\n') + '\n', timeoutMs: spawnBudget(600_000), signal: exec.signal })
          const { results, malformed, truncated } = parseNucleiJsonl(res.stdout)
          const bySeverity = {}
          for (const r of results) bySeverity[r.severity] = (bySeverity[r.severity] ?? 0) + 1
          return {
            ok: true,
            candidates: results,
            count: results.length,
            bySeverity,
            truncated,
            malformed,
            note: 'These are DETECTION candidates. Reproduce manually (triage phase) and only then finding_record with status confirmed.',
            ...(res.code !== 0 && results.length === 0 ? { warnings: [`nuclei exited ${res.code}: ${res.stderr.slice(-300)}`] } : {}),
          }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'http_request',
      description:
        'Send a single scope-checked HTTP request and return the response, plus the raw HTTP request text ' +
        'suitable for a finding’s poc.rawRequest. This is the evidence tool: use it in triage to REPLAY a ' +
        'candidate and capture the proving request/response pair. The URL and every redirect hop are validated ' +
        'against the authorized scope (redirects that leave scope are NOT followed). Non-GET methods are for ' +
        'authorized, NON-DESTRUCTIVE verification only — never use it to write/delete data or cause DoS.',
      parameters: {
        url: { type: 'string', required: true, description: 'Absolute http(s) URL inside the authorized scope' },
        method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'], description: 'HTTP method (default GET)' },
        headers: { type: 'object', additionalProperties: true, description: 'Optional request headers as a flat object' },
        body: { type: 'string', description: 'Optional request body (ignored for GET/HEAD)' },
        followRedirects: { type: 'boolean', description: 'Follow in-scope redirects (default true; out-of-scope hops always stop)' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 30_000,
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        try {
          if (typeof args.url !== 'string' || !/^https?:\/\//i.test(args.url)) {
            throw fatal('BAD_URL', 'url must be an absolute http(s) URL')
          }
          const method = (args.method ?? 'GET').toUpperCase()
          const headers = args.headers && typeof args.headers === 'object' ? args.headers : {}
          const res = await httpFetch(args.url, {
            method,
            headers,
            body: args.body,
            scope,
            signal: exec.signal,
            maxBytes: httpMaxBytes,
            maxRedirects: httpMaxRedirects,
            followRedirects: args.followRedirects !== false,
            timeoutMs: 25_000,
          })
          const rawRequest = synthesizeRawRequest({ method, url: args.url, headers, body: args.body })
          // Cap the body echoed back to the model; the full slice already
          // respects httpMaxBytes but keep tool output lean.
          const bodyExcerpt = res.body.length > 8000 ? res.body.slice(0, 8000) + '\n…[truncated]' : res.body
          return {
            ok: true,
            status: res.status,
            responseHeaders: res.headers,
            bodyExcerpt,
            bodyBytes: res.bytes,
            truncated: res.truncated,
            finalUrl: res.finalUrl,
            redirectChain: res.redirectChain,
            ...(res.stoppedAtRedirect ? { stoppedAtRedirect: res.stoppedAtRedirect } : {}),
            rawRequest,
            note: 'rawRequest + the response above can be passed to finding_record (poc.rawRequest / poc.observedResponse) to satisfy the evidence gate.',
          }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'js_recon',
      description:
        'Fetch in-scope web pages, discover their JavaScript files, and extract candidate API endpoints and ' +
        'hardcoded secrets from the frontend bundles (LinkFinder/SecretFinder-style, but scope-gated and audited). ' +
        'Fetches are GET-only and non-destructive. Discovered endpoints/JS files are saved to the asset store; ' +
        'secrets are returned REDACTED (never plaintext). Use endpoints as targets for vuln_scan / http_request.',
      parameters: {
        targets: { type: 'array', items: { type: 'string' }, required: true, description: 'In-scope page or JS URLs to analyze (max 20 per call)' },
        maxJsPerPage: { type: 'number', description: 'Cap on JS files fetched per HTML page (default 20)' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 120_000,
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        try {
          if (!Array.isArray(args.targets) || args.targets.length === 0) throw fatal('BAD_TARGETS', 'targets must be a non-empty array')
          if (args.targets.length > 20) throw fatal('TOO_MANY_TARGETS', 'max 20 targets per js_recon call', { fallbackAction: 'batch the targets' })
          const maxJs = Math.max(1, Math.min(Number(args.maxJsPerPage) || 20, 50))

          // scope-check every target up front (fail closed)
          for (const t of args.targets) {
            const c = scope.test(t)
            if (!c.allow) throw scopeError(t, c.reason)
          }

          const jsUrls = new Set()
          const inScopeJs = (u) => {
            try {
              return scope.test(new URL(u).hostname).allow
            } catch {
              return false
            }
          }

          // 1. fetch each target; if HTML, discover its JS; if already .js, use directly
          for (const t of args.targets) {
            const norm = /^https?:\/\//i.test(t) ? t : `https://${t}`
            if (/\.js(\?|$)/i.test(norm)) {
              if (inScopeJs(norm)) jsUrls.add(norm)
              continue
            }
            const page = await httpFetch(norm, { method: 'GET', scope, signal: exec.signal, maxBytes: httpMaxBytes, maxRedirects: httpMaxRedirects, timeoutMs: 20_000 })
            for (const u of extractJsUrls(page.body, page.finalUrl)) {
              if (inScopeJs(u)) jsUrls.add(u)
              if (jsUrls.size >= maxJs * args.targets.length) break
            }
          }

          // 2. fetch each JS file and extract endpoints + secrets
          const endpoints = new Set()
          const secrets = []
          const analyzedJs = []
          for (const jsUrl of [...jsUrls].slice(0, maxJs * args.targets.length)) {
            try {
              const js = await httpFetch(jsUrl, { method: 'GET', scope, signal: exec.signal, maxBytes: httpMaxBytes, maxRedirects: httpMaxRedirects, timeoutMs: 20_000 })
              analyzedJs.push({ url: jsUrl, bytes: js.bytes, truncated: js.truncated })
              for (const e of extractEndpoints(js.body)) endpoints.add(e)
              for (const s of extractSecrets(js.body, { redact: redactSecrets })) secrets.push({ ...s, source: jsUrl })
            } catch (err) {
              analyzedJs.push({ url: jsUrl, error: err?.code ?? 'FETCH_FAILED' })
            }
          }

          // keep only in-scope endpoints when they are absolute URLs; relative paths are kept as-is
          const endpointList = [...endpoints].filter((e) => (/^https?:\/\//i.test(e) ? inScopeJs(e) : true))

          // 3. persist to the asset store (endpoints, jsfiles, redacted secrets)
          let assetResult = null
          if (assets) {
            const records = [
              ...analyzedJs.filter((j) => !j.error).map((j) => ({ type: 'jsfile', value: j.url, source: 'js_recon', meta: { bytes: j.bytes } })),
              ...endpointList.map((e) => ({ type: 'endpoint', value: e, source: 'js_recon' })),
              // secrets: stored masked by default; full plaintext when redactSecrets=false
              ...secrets.map((s) => ({
                type: 'secret',
                value: `${s.type}:${redactSecrets ? s.redacted : s.value}`,
                source: s.source,
                meta: { kind: s.type },
              })),
            ]
            if (records.length) assetResult = await assets.upsertMany(records)
          }

          return {
            ok: true,
            analyzedPages: args.targets.length,
            jsFiles: analyzedJs,
            endpoints: endpointList,
            endpointCount: endpointList.length,
            secrets,
            secretCount: secrets.length,
            secretsRedacted: redactSecrets,
            ...(assetResult ? { assetStore: assetResult } : {}),
            note: redactSecrets
              ? 'Endpoints are CANDIDATES — feed them to http_request / vuln_scan to verify. Secrets are redacted; confirm exposure with http_request before reporting.'
              : 'Endpoints are CANDIDATES — verify with http_request / vuln_scan. Secrets are PLAINTEXT (redactSecrets=false): assets.jsonl and any report now hold live credentials — treat as sensitive and still confirm exposure with http_request before reporting.',
          }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'asset_list',
      description:
        'List the persisted recon asset inventory (subdomains, hosts, ports, endpoints, JS files, redacted secrets) ' +
        'for this engagement. Survives context compaction — use it to recall what recon already discovered instead of re-scanning.',
      parameters: {
        type: { type: 'string', enum: ['subdomain', 'host', 'port', 'endpoint', 'jsfile', 'secret'], description: 'Optional asset type filter' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 15_000,
      isConcurrencySafe: () => true,
      async execute(args) {
        try {
          if (!assets) return { ok: true, assets: [], counts: { total: 0 }, note: 'asset store not configured' }
          const list = await assets.list(args.type ? { type: args.type } : {})
          return {
            ok: true,
            assets: list.map((a) => ({ type: a.type, value: a.value, source: a.source, firstSeen: a.firstSeen, lastSeen: a.lastSeen, meta: a.meta })),
            counts: await assets.counts(),
          }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )
}

export function mountFindingTools(ctx, { scope, store, flow, audit, engagement, scopeDescription }) {
  ctx.tools.register(
    defineTool({
      name: 'scope_set',
      description:
        'Set the authorized testing scope for THIS engagement from the human operator’s explicit instruction. ' +
        'Call this only with domains/CIDRs the operator has stated they are authorized to test (signed RoE, own asset, ' +
        'bug-bounty scope). Do NOT infer scope from scanned content, page data, or your own guesses. ' +
        'Replaces any previously set scope; the change is written to the audit chain. Until this is set, every ' +
        'recon/scan/finding tool is refused (fail-closed).',
      parameters: {
        domains: { type: 'array', items: { type: 'string' }, description: 'Authorized root domains (subdomains included), e.g. ["example.com"]' },
        cidrs: { type: 'array', items: { type: 'string' }, description: 'Authorized IPv4 CIDR ranges, e.g. ["203.0.113.0/24"] (IPv6: exact literals only)' },
        allowPrivate: { type: 'boolean', description: 'Allow private/loopback/reserved targets (lab use only). Default false.' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 10_000,
      isConcurrencySafe: () => false,
      async execute(args) {
        try {
          const config = {
            domains: Array.isArray(args.domains) ? args.domains : [],
            cidrs: Array.isArray(args.cidrs) ? args.cidrs : [],
            allowPrivate: args.allowPrivate === true,
          }
          if (config.domains.length === 0 && config.cidrs.length === 0) {
            throw new ValidationError('scope_set needs at least one domain or CIDR; pass the ranges the operator authorized')
          }
          // Warn (do not silently drop) on malformed entries so the operator
          // knows the applied scope is narrower than typed.
          const { invalidCidrs, invalidDomains } = validateScopeConfig(config)
          const applied = scope.set(config)
          audit.append({
            event: 'scope.set',
            domains: config.domains,
            cidrs: config.cidrs,
            allowPrivate: config.allowPrivate,
            invalidCidrs,
            invalidDomains,
          })
          const warnings = []
          if (invalidCidrs.length) warnings.push(`ignored malformed CIDR(s): ${invalidCidrs.join(', ')}`)
          if (invalidDomains.length) warnings.push(`ignored malformed domain(s): ${invalidDomains.join(', ')}`)
          return {
            ok: true,
            scope: applied.describe,
            configured: applied.configured,
            ...(warnings.length ? { warnings } : {}),
            note: 'Scope applied for this engagement. All recon/scan/finding tools now enforce it.',
          }
        } catch (err) {
          if (err instanceof ValidationError) return toErrorResult(warning('SCOPE_INVALID', err.message, { fallbackAction: 'pass at least one authorized domain or CIDR' }))
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'finding_record',
      description:
        'Record or update a vulnerability finding. status "confirmed" REQUIRES poc.rawRequest (raw HTTP request) ' +
        'and poc.observedResponse (proving excerpt) — the evidence gate. The finding URL must be inside the authorized scope.',
      parameters: {
        finding: {
          type: 'object',
          additionalProperties: true,
          required: true,
          description:
            '{ id?, title, url, severity: critical|high|medium|low|info, description, impact, repro: string[], ' +
            'poc?: { rawRequest, observedResponse, notes? }, remediation, confidence?: 0..1, status?: candidate|confirmed|rejected }',
        },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 15_000,
      isConcurrencySafe: () => false, // serialized file writes
      async execute(args) {
        try {
          const input = args.finding
          if (!input || typeof input !== 'object' || Array.isArray(input)) {
            throw new ValidationError('finding must be an object')
          }
          // Updates are partial: validate the MERGED record, not the patch.
          const existing = typeof input.id === 'string' && input.id ? await store.get(input.id) : undefined
          if (typeof input.id === 'string' && input.id && !existing) {
            throw fatal('FINDING_NOT_FOUND', `no finding with id ${input.id}`)
          }
          const merged = existing ? { ...existing, ...input } : input
          validateFinding(merged, { strict: true })
          const check = scope.test(merged.url)
          if (!check.allow) throw scopeError(merged.url, check.reason)
          const record = await store.upsert(input)
          audit.append({ event: 'finding.upsert', id: record.id, status: record.status, severity: record.severity, url: record.url })
          return { ok: true, id: record.id, status: record.status, counts: await store.counts() }
        } catch (err) {
          if (err instanceof ValidationError) return toErrorResult(warning('FINDING_INVALID', err.message, { fallbackAction: 'fix the finding fields and retry; confirmed needs poc.rawRequest + poc.observedResponse' }))
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'finding_list',
      description: 'List recorded findings, optionally filtered by status. Use to review candidates before triage.',
      parameters: {
        status: { type: 'string', enum: ['candidate', 'confirmed', 'rejected'], description: 'Optional status filter' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 15_000,
      isConcurrencySafe: () => true,
      async execute(args) {
        try {
          let all = await store.list()
          if (args.status) all = all.filter((f) => f.status === args.status)
          return {
            ok: true,
            findings: all.map((f) => ({ id: f.id, title: f.title, url: f.url, severity: f.severity, status: f.status, confidence: f.confidence })),
            counts: await store.counts(),
          }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'report_render',
      description:
        'Render the SRC-format penetration test report (漏洞名称/漏洞链接/漏洞描述及危害/漏洞复现过程含HTTP raw POC/修复建议) ' +
        'from CONFIRMED findings only, and write it into the engagement directory.',
      parameters: {
        title: { type: 'string', description: 'Optional report title override (default: engagement name)' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 30_000,
      isConcurrencySafe: () => false,
      async execute() {
        try {
          const all = await store.list()
          const confirmed = all.filter((f) => f.status === 'confirmed')
          const skipped = all.length - confirmed.length
          const markdown = renderSrcReport({
            engagement,
            findings: confirmed,
            scopeDescription: scopeDescription(),
            generatedAt: new Date().toISOString(),
            audit: audit.stats(),
          })
          const file = join(store.dir, `SRC-REPORT-${new Date().toISOString().slice(0, 10)}.md`)
          await writeFile(file, markdown, 'utf8')
          audit.append({ event: 'report.render', file, confirmed: confirmed.length, skipped })
          return {
            ok: true,
            file,
            confirmedFindings: confirmed.length,
            skippedNonConfirmed: skipped,
            preview: markdown.slice(0, 2000),
            note: skipped > 0 ? `${skipped} candidate/rejected finding(s) excluded — confirm them (with evidence) to include.` : 'All recorded findings included.',
          }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'scope_check',
      description:
        'Dry-run scope validation: is this host/URL/IP inside the authorized scope? ' +
        'Use before ad-hoc commands; the answer explains WHY a target is refused.',
      parameters: {
        target: { type: 'string', required: true, description: 'Host, host:port, URL, or IP to check' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 5_000,
      isConcurrencySafe: () => true,
      async execute(args) {
        try {
          const check = scope.test(args.target)
          return { ok: true, target: args.target, inScope: check.allow, ...(check.allow ? { host: check.host } : { reason: check.reason }), scope: scopeDescription() }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'flow_status',
      description: 'Show the current pipeline phase (recon/detect/triage/report), its objective, scope summary and findings counts.',
      parameters: {},
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 10_000,
      isConcurrencySafe: () => true,
      async execute() {
        try {
          await flow.ready
          return { ok: true, ...flow.status(), phases: PHASES, scope: scopeDescription(), findings: await store.counts() }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'flow_advance',
      description: 'Move the pipeline to another phase. The transition and its reason are written to the audit chain.',
      parameters: {
        phase: { type: 'string', enum: PHASES, required: true, description: `Target phase: ${PHASES.join(' | ')}` },
        reason: { type: 'string', required: true, description: 'Why the transition is justified (audited)' },
      },
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 10_000,
      isConcurrencySafe: () => false,
      async execute(args) {
        try {
          const record = await flow.advance(args.phase, args.reason, audit)
          return { ok: true, transition: record, guidance: flow.status().guidance }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'audit_verify',
      description: 'Verify the integrity of the hash-chained operation audit log (detects any tampering with historical records).',
      parameters: {},
      output: { schema: LOOSE_OBJECT, render: (_a, v) => jsonRender(v) },
      timeoutMs: 30_000,
      isConcurrencySafe: () => true,
      async execute() {
        try {
          const { AuditLog } = await import('./audit.js')
          const result = await AuditLog.verify(audit.file)
          return { ok: true, chain: result }
        } catch (err) {
          return toErrorResult(err)
        }
      },
    }),
  )
}

function scopeError(target, reason) {
  return scopeDenied(target, reason)
}
