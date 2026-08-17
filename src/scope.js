/**
 * Authorized-scope enforcement — the plugin's central safety control.
 *
 * The operator declares the engagement scope in the profile patch config:
 *   scope:
 *     domains: ['example.com', '*.api.example.com']
 *     cidrs:   ['203.0.113.0/24']
 *     allowPrivate: false
 *
 * Semantics:
 *  - A domain entry matches the exact host and any subdomain
 *    ('example.com' covers 'a.b.example.com'). A leading '*.' is accepted
 *    and behaves the same; it documents intent.
 *  - A CIDR entry matches IP-literal targets inside the range. IPv4 CIDRs are
 *    fully supported; IPv6 entries only match exact literals (documented
 *    limitation — SRC web targets are overwhelmingly IPv4/DNS).
 *  - A hostname target when only CIDRs are configured cannot be verified
 *    without a DNS lookup side effect, so it is DENIED (fail closed).
 *  - Private/loopback/reserved addresses are denied unless allowPrivate.
 *  - Empty scope denies everything: the pipeline stays inert until the
 *    operator writes down what is authorized. That is the point.
 *
 * This module is pure and dependency-free so it can be unit-tested and reused
 * by the tool wrappers and the bash pre-execute gate.
 */

const PRIVATE_V4 = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24], // TEST-NET-1 (documentation)
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
]

const PRIVATE_V4_PARSED = PRIVATE_V4.map(([base, bits]) => parseCidrV4(`${base}/${bits}`)).filter(Boolean)

const PRIVATE_V6_EXACT = new Set(['::1', '::'])

export function isIpv4(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host)
}

export function ipv4ToInt(host) {
  if (!isIpv4(host)) return undefined
  const parts = host.split('.').map(Number)
  if (parts.some((p) => p > 255)) return undefined
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0
}

export function isIpv6(host) {
  return host.includes(':')
}

function parseCidrV4(cidr) {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(cidr)
  if (!m) return undefined
  const base = ipv4ToInt(m[1])
  const bits = Number(m[2])
  if (base === undefined || bits > 32) return undefined
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return { base: base & mask, mask }
}

/**
 * Normalize a user/agent supplied target to a bare host:
 * accepts 'host', 'host:port', 'https://host/path?q=1', '[::1]:8080'.
 * Returns { host, isIp } or undefined when unparseable.
 */
export function normalizeTarget(input) {
  if (typeof input !== 'string' || !input.trim()) return undefined
  let s = input.trim()
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) {
    try {
      s = new URL(s).hostname
    } catch {
      return undefined
    }
  } else {
    // strip path/query that survived without a scheme, then a trailing port.
    // A single colon means host:port; multiple colons is a bare IPv6 literal.
    s = s.split(/[/?#]/)[0]
    if (s.startsWith('[')) {
      const end = s.indexOf(']')
      if (end === -1) return undefined
      s = s.slice(1, end)
    } else if (s.split(':').length === 2) {
      s = s.slice(0, s.indexOf(':'))
    }
  }
  const host = s.replace(/\.$/, '').toLowerCase()
  if (!host) return undefined
  return { host, isIp: isIpv4(host) || isIpv6(host) }
}

export function createScope(config = {}) {
  const domains = (config.domains ?? [])
    .map((d) => String(d).trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, ''))
    .filter(Boolean)
  const cidrsV4 = (config.cidrs ?? []).map(parseCidrV4).filter(Boolean)
  const cidrsV6Exact = (config.cidrs ?? [])
    .filter((c) => c.includes(':'))
    .map((c) => c.split('/')[0].toLowerCase())
  const allowPrivate = config.allowPrivate === true

  function domainMatches(host) {
    return domains.some((d) => host === d || host.endsWith('.' + d))
  }

  function cidrMatches(host) {
    if (isIpv4(host)) {
      const ip = ipv4ToInt(host)
      if (ip === undefined) return false
      return cidrsV4.some(({ base, mask }) => (ip & mask) === base)
    }
    if (isIpv6(host)) return cidrsV6Exact.includes(host)
    return false
  }

  function isPrivate(host) {
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true
    if (isIpv4(host)) {
      const ip = ipv4ToInt(host)
      if (ip === undefined) return false
      return PRIVATE_V4_PARSED.some(({ base, mask }) => (ip & mask) === base)
    }
    if (isIpv6(host)) {
      const h = host.toLowerCase()
      return PRIVATE_V6_EXACT.has(h) || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')
    }
    return false
  }

  return {
    configured: domains.length > 0 || cidrsV4.length > 0 || cidrsV6Exact.length > 0,
    domains,
    allowPrivate,

    /**
     * @param {string} target host, host:port, or URL
     * @returns {{allow: true, host: string} | {allow: false, host?: string, reason: string}}
     */
    test(target) {
      const parsed = normalizeTarget(target)
      if (!parsed) return { allow: false, reason: `cannot parse target "${target}"` }
      const { host, isIp } = parsed

      if (!this.configured) {
        return { allow: false, host, reason: 'scope is empty — configure scope.domains/scope.cidrs before testing anything' }
      }
      // private-address policy applies to literals and well-known local names alike
      if (!allowPrivate && isPrivate(host)) {
        return { allow: false, host, reason: 'private/loopback/reserved address (set scope.allowPrivate for lab use)' }
      }
      if (!isIp && domainMatches(host)) return { allow: true, host }
      if (isIp && cidrMatches(host)) return { allow: true, host }
      if (!isIp && domains.length === 0) {
        return { allow: false, host, reason: 'hostname cannot be verified against a CIDR-only scope without DNS resolution' }
      }
      return { allow: false, host, reason: 'not listed in scope.domains and not within scope.cidrs' }
    },

    /** One-line human-readable summary for prompts and reports. */
    describe() {
      if (!this.configured) return '(scope not configured — all testing is blocked)'
      const parts = []
      if (domains.length) parts.push(`domains: ${domains.join(', ')}`)
      if (config.cidrs?.length) parts.push(`cidrs: ${config.cidrs.join(', ')}`)
      if (allowPrivate) parts.push('private addresses allowed')
      return parts.join('; ')
    },
  }
}

/**
 * Validate a scope config WITHOUT applying it. Surfaces entries that
 * createScope would silently drop (malformed CIDRs) so the operator learns
 * their intended authorization was narrower than typed, instead of finding out
 * when an in-scope target is mysteriously denied.
 *
 * @param {{domains?: string[], cidrs?: string[]}} config
 * @returns {{invalidCidrs: string[], invalidDomains: string[]}}
 */
export function validateScopeConfig(config = {}) {
  const invalidCidrs = (config.cidrs ?? []).filter((c) => {
    const s = String(c)
    if (s.includes(':')) return false // IPv6 exact literal — accepted as-is
    return !parseCidrV4(s)
  })
  const invalidDomains = (config.domains ?? []).filter((d) => {
    const s = String(d).trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '')
    // a usable domain has at least one dot and only host-legal characters
    return !s || !/^[a-z0-9.-]+$/.test(s) || !s.includes('.')
  })
  return { invalidCidrs, invalidDomains }
}

/**
 * A scope holder whose underlying matcher can be REPLACED at runtime by the
 * operator via the scope_set tool, without re-mounting anything. It delegates
 * test()/describe()/configured to the current inner scope, so every module
 * that closed over this object (tools, bash gate, flow prompt) immediately sees
 * an updated authorization the moment set() is called.
 *
 * The safety invariant is unchanged: authorization is still an explicit,
 * audited act (here a tool call the human drove, instead of a config edit), the
 * hard test() check still runs on every target, and an empty scope still denies
 * everything. What changes is only WHERE the authorized ranges are entered.
 *
 * @param {object} [initial] initial scope config (default: empty → deny-all)
 */
export function createScopeManager(initial = {}) {
  let inner = createScope(initial)
  return {
    get configured() {
      return inner.configured
    },
    get domains() {
      return inner.domains
    },
    get allowPrivate() {
      return inner.allowPrivate
    },
    test(target) {
      return inner.test(target)
    },
    describe() {
      return inner.describe()
    },
    /** Replace the authorized scope. Returns the applied config summary. */
    set(config) {
      inner = createScope(config)
      return { configured: inner.configured, describe: inner.describe() }
    },
  }
}
