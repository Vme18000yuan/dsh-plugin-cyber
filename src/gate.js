/**
 * Bash pre-execute gate — scope enforcement for the built-in shell tool.
 *
 * The plugin's own recon/scan tools take structured `target` arguments and
 * check them against the authorized scope directly. The bash tool accepts
 * free-form text, so enforcement there is necessarily best-effort: we only
 * inspect commands that mention a known network tool, extract host-like
 * tokens (URLs, domains, IP literals), and deny when any extracted host is
 * outside the authorized scope.
 *
 * Honest limitations (documented in ARCHITECTURE.md): this is not a sandbox.
 * Obfuscated commands, shell variables, or hosts read from files evade static
 * extraction. It is a policy tripwire that catches the common case, layered
 * under the hard checks in the structured tools. Operators who need stronger
 * isolation should run the profile inside the harness sandbox or a VM.
 *
 * The pure decision logic (decideBash) is separated from the Cordis wiring
 * (mountBashGate) so it can be unit-tested without a harness context.
 */

/** Tools whose invocation with a host argument constitutes network testing. */
export const NETWORK_TOOL_RE =
  /\b(curl|wget|nmap|naabu|httpx|httprobe|nuclei|subfinder|amass|assetfinder|ffuf|gobuster|dirsearch|dirb|nikto|sqlmap|hydra|medusa|patator|masscan|zmap|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|ftp|tftp|dig|nslookup|host|whois|ping|ping6|tracert|traceroute|mtr|openssl|s_client|smbclient|smbmap|rpcclient|enum4linux(-ng)?|ldapsearch|snmpwalk|snmp-check|onesixtyone|whatweb|wpscan|joomscan|droopescan|dalfox|commix|tplmap|impacket-\w+|evil-winrm|crackmapexec|netexec|nxc|responder|mitm6|bettercap|ettercap|msfconsole|msfvenom|searchsploit|katana|gau|waybackurls|hakrawler|arjun|paramspider|powershell(?:\.exe)?|pwsh(?:\.exe)?)\b/i

/**
 * Well-known benign infrastructure (package registries, source hosts).
 * Downloading a tool from github is not "testing an out-of-scope target" and
 * denying it makes the gate unusable in practice. This is target-scope
 * enforcement, not egress control. Operators can extend via config.gateAllow.
 */
export const DEFAULT_BENIGN_HOSTS = [
  'github.com',
  'raw.githubusercontent.com',
  'objects.githubusercontent.com',
  'gitlab.com',
  'registry.npmjs.org',
  'pypi.org',
  'files.pythonhosted.org',
  'proxy.golang.org',
  'sum.golang.org',
  'crates.io',
  'repo1.maven.org',
  'archive.ubuntu.com',
  'deb.debian.org',
  'dl.k8s.io',
  'storage.googleapis.com',
]

const URL_RE = /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s"'`<>|;)}\]]+/g
const IPV4_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g
const DOMAIN_RE = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b/g

/** Tokens that look like domains but are file paths or common noise. */
const DOMAIN_NOISE = /\.(js|ts|mjs|cjs|jsx|tsx|json|ya?ml|toml|xml|html?|css|scss|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|pdf|zip|tar|gz|bz2|7z|exe|dll|so|dylib|md|txt|log|csv|py|rb|go|rs|java|class|jar|sh|bat|ps1|cfg|conf|ini|env|lock|bin|dat|db|sqlite3?|pem|crt|key|pub|bak|old|tmp|swp)$/i

/**
 * Extract host-like tokens from a shell command string.
 * @returns {string[]} lowercased candidate hosts, deduplicated
 */
export function extractHosts(command) {
  const hosts = new Set()
  for (const m of command.matchAll(URL_RE)) {
    try {
      hosts.add(new URL(m[0]).hostname.toLowerCase())
    } catch {
      /* not a real URL — the domain/IP passes below will catch it if it matters */
    }
  }
  const withoutUrls = command.replace(URL_RE, ' ')
  for (const m of withoutUrls.matchAll(IPV4_RE)) hosts.add(m[0])
  for (const m of withoutUrls.matchAll(DOMAIN_RE)) {
    const token = m[0].toLowerCase()
    if (!DOMAIN_NOISE.test(token)) hosts.add(token)
  }
  return [...hosts]
}

/**
 * Decide whether a bash command may proceed under the given scope.
 *
 * @param {string} command
 * @param {ReturnType<import('./scope.js').createScope>} scope
 * @param {{gateAllow?: string[]}} [opts]
 * @returns {null | {offenders: string[], reason: string}}
 *   null = no objection (delegate downstream); object = deny with reason.
 */
export function decideBash(command, scope, opts = {}) {
  if (typeof command !== 'string' || !NETWORK_TOOL_RE.test(command)) return null
  const benign = [...DEFAULT_BENIGN_HOSTS, ...(opts.gateAllow ?? []).map((h) => String(h).toLowerCase())]
  const isBenign = (h) => benign.some((b) => h === b || h.endsWith('.' + b))
  const offenders = extractHosts(command).filter((h) => !isBenign(h) && !scope.test(h).allow)
  if (offenders.length === 0) return null
  return {
    offenders,
    reason:
      `command references out-of-scope host(s): ${offenders.join(', ')}. ` +
      `Authorized scope — ${scope.describe()}. ` +
      'Remove them, or have the operator extend scope config / gateAllow.',
  }
}

/**
 * Map a gate decision to a pipeline response, by mode:
 *  - 'deny' (default): block the call outright;
 *  - 'ask': escalate to the human operator through the harness approval seam
 *    (ctx.approval). In headless profiles no approval provider exists and the
 *    pipeline fails closed to deny — an agent can never approve itself;
 *  - ('off' is handled at mount time: the gate is never registered.)
 *
 * @param {null | {offenders: string[], reason: string}} decision
 * @param {'deny' | 'ask'} mode
 */
export function gateResponse(decision, mode) {
  if (!decision) return null
  const reason = `[deepseek-harness-cyber scope gate] ${decision.reason}`
  return mode === 'ask' ? { kind: 'ask', reason } : { kind: 'deny', reason }
}

/**
 * Wire the gate into the harness tool pipeline.
 * Every gate event (deny or ask) is recorded into the audit log from here,
 * because a denied call produces no tool body execution and an asked call is
 * a policy decision the operator should be able to reconstruct later.
 *
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {{scope: ReturnType<typeof import('./scope.js').createScope>, gateAllow?: string[],
 *          mode?: 'deny' | 'ask', audit?: {append(entry: object): void}}} deps
 */
export function mountBashGate(ctx, { scope, gateAllow, audit, mode = 'deny' }) {
  ctx.on('tools/pre-execute', async (exec, next) => {
    if (exec.name !== 'bash') return next()
    const command = exec.arguments?.command
    const decision = decideBash(command, scope, { gateAllow })
    if (!decision) return next()
    audit?.append({
      event: mode === 'ask' ? 'scope.ask' : 'scope.deny',
      tool: 'bash',
      callId: exec.callId,
      offenders: decision.offenders,
      command: String(command).slice(0, 500),
    })
    return gateResponse(decision, mode)
  })
}
