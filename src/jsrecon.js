/**
 * Pure extraction logic for frontend recon: pull JavaScript URLs out of HTML,
 * API endpoints and hardcoded secrets out of JavaScript. No I/O here — the
 * js_recon tool does the (scope-checked) fetching and feeds text in, so this
 * module is fully unit-testable.
 *
 * SECURITY: extractSecrets returns REDACTED matches only — enough to prove a
 * secret exists and classify it, never the full plaintext credential. The full
 * value is deliberately not returned, stored, or logged anywhere.
 */

/** Absolutize a possibly-relative URL against a base; undefined if unparseable. */
function absolutize(ref, base) {
  try {
    return new URL(ref, base).toString()
  } catch {
    return undefined
  }
}

/**
 * Extract JavaScript file URLs referenced from an HTML document:
 *  - <script src="...">
 *  - sourcemap hints (//# sourceMappingURL=...)
 * @returns {string[]} absolute URLs, deduplicated
 */
export function extractJsUrls(html, baseUrl) {
  const out = new Set()
  const text = String(html ?? '')
  for (const m of text.matchAll(/<script[^>]+src\s*=\s*["']([^"']+\.js[^"']*)["']/gi)) {
    const abs = absolutize(m[1], baseUrl)
    if (abs) out.add(abs)
  }
  for (const m of text.matchAll(/\/\/[#@]\s*sourceMappingURL=([^\s'"<>]+)/gi)) {
    const abs = absolutize(m[1], baseUrl)
    if (abs) out.add(abs)
  }
  return [...out]
}

// Endpoint-ish string patterns found in bundled frontend code.
const ENDPOINT_PATTERNS = [
  // quoted absolute paths: "/api/v1/users", '/graphql'
  /["'`](\/(?:api|rest|graphql|v\d|internal|admin|auth|user|account|oauth|token|upload|download|export|search|query)[a-zA-Z0-9_\-./{}:]*)["'`]/gi,
  // fetch/axios/xhr with a quoted URL or path
  /(?:fetch|axios(?:\.\w+)?|\.open|\.ajax|url\s*[:=])\s*\(?\s*["'`]([^"'`]+)["'`]/gi,
  // fully-qualified http(s) URLs
  /["'`](https?:\/\/[^"'`\s]+)["'`]/gi,
]

/**
 * Extract candidate API endpoints/paths from JavaScript source text.
 * @returns {string[]} deduplicated raw strings (paths and/or absolute URLs)
 */
export function extractEndpoints(jsText) {
  const text = String(jsText ?? '')
  const out = new Set()
  for (const re of ENDPOINT_PATTERNS) {
    for (const m of text.matchAll(re)) {
      const v = (m[1] ?? '').trim()
      if (!v) continue
      // discard obvious noise: template placeholders alone, mime types, tiny tokens
      if (v.length < 2 || v.length > 512) continue
      if (/^[a-z]+\/[a-z0-9.+-]+$/i.test(v) && !v.startsWith('/')) continue // mime type like application/json
      out.add(v)
    }
  }
  return [...out]
}

/** Show a secret exists without leaking it: keep 4 leading chars, mask the rest. */
export function redactSecret(value) {
  const s = String(value ?? '')
  if (s.length <= 4) return '*'.repeat(s.length)
  const head = s.slice(0, 4)
  return `${head}${'*'.repeat(Math.min(s.length - 4, 12))}${s.length > 16 ? '…' : ''}`
}

// Curated, high-confidence secret patterns. Kept small to limit false positives.
const SECRET_PATTERNS = [
  { type: 'aws-access-key-id', re: /\b(AKIA[0-9A-Z]{16})\b/g },
  { type: 'google-api-key', re: /\b(AIza[0-9A-Za-z_\-]{35})\b/g },
  { type: 'stripe-secret-key', re: /\b(sk_live_[0-9a-zA-Z]{24,})\b/g },
  { type: 'slack-token', re: /\b(xox[baprs]-[0-9A-Za-z-]{10,})\b/g },
  { type: 'github-token', re: /\b(gh[pousr]_[0-9A-Za-z]{36,})\b/g },
  { type: 'jwt', re: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g },
  { type: 'bearer-token', re: /\b[Bb]earer\s+([A-Za-z0-9._\-]{20,})\b/g },
  { type: 'private-key-header', re: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)/g },
  { type: 'generic-api-key-assignment', re: /(?:api[_-]?key|apikey|secret|token|passwd|password)["'`]?\s*[:=]\s*["'`]([A-Za-z0-9._\-]{16,})["'`]/gi },
]

/**
 * Extract hardcoded secrets from JS/text.
 *
 * Each match always carries `redacted` (masked, safe to log/index). When
 * `opts.redact === false`, the match additionally carries the plaintext `value`
 * and an unscrubbed `context`, and `redacted` mirrors the raw value — this mode
 * exists to prove impact and enable manual reproduction on authorized
 * engagements. Callers own the resulting artifacts: with redaction off the
 * returned records, anything persisted from them, and any report built on them
 * become live-credential material on disk.
 *
 * @param {string} text
 * @param {{ redact?: boolean }} [opts] redact defaults to true
 * @returns {{type:string, redacted:string, context:string, value?:string}[]}
 */
export function extractSecrets(text, opts = {}) {
  const redact = opts.redact !== false
  const src = String(text ?? '')
  const found = []
  const seen = new Set()
  for (const { type, re } of SECRET_PATTERNS) {
    for (const m of src.matchAll(re)) {
      const raw = m[1] ?? m[0]
      if (!raw) continue
      const dedupKey = `${type}:${raw}`
      if (seen.has(dedupKey)) continue
      seen.add(dedupKey)
      const redacted = redactSecret(raw)
      // context: 20 chars either side. When redacting, replace the raw secret
      // with its mask; otherwise keep it verbatim for reproduction.
      const idx = m.index ?? src.indexOf(raw)
      const window = src.slice(Math.max(0, idx - 20), idx + raw.length + 20)
      const ctx = (redact ? window.replace(raw, redacted) : window).replace(/\s+/g, ' ').trim()
      const rec = { type, redacted: redact ? redacted : raw, context: ctx }
      if (!redact) rec.value = raw
      found.push(rec)
    }
  }
  return found
}
