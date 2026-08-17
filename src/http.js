/**
 * Scope-aware HTTP layer — the foundation both http_request (evidence
 * verification) and js_recon (frontend endpoint/secret collection) build on.
 *
 * Two safety properties are enforced here, once, so no caller can forget them:
 *
 *  1. Every request URL — AND every redirect hop's Location — is checked
 *     against the authorized scope before a socket is opened. A target that
 *     302s to an out-of-scope host stops the chain instead of following it out
 *     of authorization (the classic scope-escape / SSRF-pivot mistake). This is
 *     the single most important control in this module.
 *  2. Response bodies are read with a hard byte cap so a large asset cannot
 *     blow up the agent context.
 *
 * Uses the Node global fetch (>=18; project targets >=22) with
 * redirect:'manual' so the redirect policy is ours, not the runtime's. The
 * request rides the tool pipeline's AbortSignal for harness interruption.
 */

import { scopeDenied, retryable, warning } from './errors.js'

export const DEFAULT_MAX_BYTES = 512 * 1024
export const DEFAULT_MAX_REDIRECTS = 5

/** Headers whose values must never be persisted or echoed verbatim. */
const SENSITIVE_HEADERS = new Set(['authorization', 'cookie', 'set-cookie', 'proxy-authorization', 'x-api-key'])

/**
 * Render a raw HTTP request string (request line + headers + body) suitable
 * for a finding's poc.rawRequest. Pure; no I/O. Header order follows insertion.
 */
export function synthesizeRawRequest({ method = 'GET', url, headers = {}, body }) {
  let u
  try {
    u = new URL(url)
  } catch {
    return `${method.toUpperCase()} ${url} HTTP/1.1\r\n\r\n`
  }
  const pathAndQuery = u.pathname + u.search
  const lines = [`${method.toUpperCase()} ${pathAndQuery || '/'} HTTP/1.1`, `Host: ${u.host}`]
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === 'host') continue // already emitted from the URL
    lines.push(`${k}: ${v}`)
  }
  const head = lines.join('\r\n')
  return body != null && body !== '' ? `${head}\r\n\r\n${body}` : `${head}\r\n\r\n`
}

/** Collapse a Headers object to a plain object (lowercased keys). */
function headersToObject(h) {
  const out = {}
  for (const [k, v] of h.entries()) out[k.toLowerCase()] = v
  return out
}

/**
 * Perform a scope-checked HTTP request, resolving redirects manually so every
 * hop is re-authorized.
 *
 * @param {string} url
 * @param {{
 *   method?: string, headers?: Record<string,string>, body?: string,
 *   scope: { test(t: string): {allow: boolean, reason?: string} },
 *   signal?: AbortSignal, maxBytes?: number, maxRedirects?: number,
 *   followRedirects?: boolean, timeoutMs?: number
 * }} opts
 * @returns {Promise<{status:number, headers:object, body:string, truncated:boolean,
 *   bytes:number, finalUrl:string, redirectChain:{from:string,to:string,status:number}[]}>}
 * @throws {ToolError} SCOPE_DENIED / TIMEOUT / HTTP_ERROR
 */
export async function httpFetch(url, opts) {
  const {
    method = 'GET',
    headers = {},
    body,
    scope,
    signal,
    maxBytes = DEFAULT_MAX_BYTES,
    maxRedirects = DEFAULT_MAX_REDIRECTS,
    followRedirects = true,
    timeoutMs = 20_000,
  } = opts

  const redirectChain = []
  let current = url
  let hops = 0

  while (true) {
    const check = scope.test(current)
    if (!check.allow) {
      throw scopeDenied(current, check.reason ?? 'out of scope')
    }

    const ac = new AbortController()
    const onAbort = () => ac.abort()
    if (signal) {
      if (signal.aborted) ac.abort()
      else signal.addEventListener('abort', onAbort, { once: true })
    }
    const timer = setTimeout(() => ac.abort(), timeoutMs)

    let res
    try {
      res = await fetch(current, {
        method,
        headers,
        body: body != null && method.toUpperCase() !== 'GET' && method.toUpperCase() !== 'HEAD' ? body : undefined,
        redirect: 'manual',
        signal: ac.signal,
      })
    } catch (err) {
      clearTimeout(timer)
      if (signal) signal.removeEventListener('abort', onAbort)
      if (signal?.aborted) throw warning('CANCELLED', `request to ${current} was cancelled by the operator`)
      if (ac.signal.aborted) {
        throw retryable('TIMEOUT', `request to ${current} exceeded ${timeoutMs}ms`, {
          retryAfterMs: 0,
          fallbackAction: 'raise timeoutMs or check target reachability, then retry',
        })
      }
      throw retryable('HTTP_ERROR', `request to ${current} failed: ${String(err?.message ?? err)}`, {
        fallbackAction: 'verify the URL/scheme and that the host is reachable',
      })
    }
    clearTimeout(timer)
    if (signal) signal.removeEventListener('abort', onAbort)

    // Redirect handling: re-authorize the next hop before following it.
    const isRedirect = res.status >= 300 && res.status < 400 && res.headers.has('location')
    if (isRedirect && followRedirects) {
      const location = res.headers.get('location')
      let next
      try {
        next = new URL(location, current).toString()
      } catch {
        // Malformed Location — stop and return the redirect response itself.
        return await finalize(res, current, redirectChain, maxBytes)
      }
      const nextCheck = scope.test(next)
      redirectChain.push({ from: current, to: next, status: res.status })
      if (!nextCheck.allow) {
        // Do NOT follow out of scope. Return what we have, flagged.
        const out = await finalize(res, current, redirectChain, maxBytes)
        out.stoppedAtRedirect = { to: next, reason: nextCheck.reason ?? 'out of scope' }
        return out
      }
      if (++hops > maxRedirects) {
        const out = await finalize(res, current, redirectChain, maxBytes)
        out.stoppedAtRedirect = { to: next, reason: `exceeded maxRedirects (${maxRedirects})` }
        return out
      }
      current = next
      continue
    }

    return await finalize(res, current, redirectChain, maxBytes)
  }
}

/** Read a bounded slice of the body and package the response. */
async function finalize(res, finalUrl, redirectChain, maxBytes) {
  const reader = res.body?.getReader?.()
  let received = 0
  let truncated = false
  const chunks = []
  if (reader) {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      received += value.length
      if (received > maxBytes) {
        chunks.push(value.subarray(0, value.length - (received - maxBytes)))
        truncated = true
        try {
          await reader.cancel()
        } catch {
          /* already closing */
        }
        break
      }
      chunks.push(value)
    }
  }
  const buf = chunks.length ? Buffer.concat(chunks.map((c) => Buffer.from(c))) : Buffer.alloc(0)
  return {
    status: res.status,
    headers: headersToObject(res.headers),
    body: buf.toString('utf8'),
    bytes: buf.length,
    truncated,
    finalUrl,
    redirectChain,
  }
}

/** Redact sensitive header values for safe logging/echo. */
export function redactHeaders(headers = {}) {
  const out = {}
  for (const [k, v] of Object.entries(headers)) {
    out[k] = SENSITIVE_HEADERS.has(k.toLowerCase()) ? '***REDACTED***' : v
  }
  return out
}
