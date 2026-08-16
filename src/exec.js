/**
 * Subprocess runner for external recon/scanning binaries.
 *
 * Deliberately uses execFile with an argument ARRAY (never shell
 * interpolation) so model-influenced arguments cannot break out into shell
 * metacharacters. Cancellation rides the tool pipeline's AbortSignal, so the
 * harness interrupt mechanism kills the child process. Timeouts are enforced
 * one level below the tool's declared timeoutMs so the structured TIMEOUT
 * error reaches the model instead of a hard pipeline kill.
 */

import { execFile } from 'node:child_process'
import { binaryMissing, retryable, warning } from './errors.js'

export class RunResult {
  constructor({ code, stdout, stderr }) {
    this.code = code
    this.stdout = stdout
    this.stderr = stderr
  }
}

/**
 * @param {string} binary executable name resolved via PATH
 * @param {string[]} args argument array (no shell)
 * @param {{input?: string, timeoutMs: number, signal?: AbortSignal, maxBuffer?: number}} opts
 * @returns {Promise<RunResult>}
 * @throws {import('./errors.js').ToolError} BINARY_MISSING / TIMEOUT / CANCELLED
 */
export function run(binary, args, opts) {
  const { input, timeoutMs, signal, maxBuffer = 8 * 1024 * 1024 } = opts
  return new Promise((resolve, reject) => {
    let child
    try {
      child = execFile(
        binary,
        args,
        { timeout: timeoutMs, signal, maxBuffer, windowsHide: true },
        (error, stdout, stderr) => {
          if (!error) return resolve(new RunResult({ code: 0, stdout, stderr }))
          if (error.code === 'ENOENT') {
            return reject(binaryMissing(binary, installHint(binary)))
          }
          if (error.killed || error.signal === 'SIGTERM') {
            // node maps both timeout- and abort-kills to SIGTERM; disambiguate
            return reject(
              signal?.aborted
                ? warning('CANCELLED', `${binary} was cancelled by the operator`)
                : retryable('TIMEOUT', `${binary} exceeded its ${timeoutMs}ms budget and was killed`, {
                    retryAfterMs: 0,
                    fallbackAction: 'narrow the target set or raise the tool timeoutMs, then retry',
                  }),
            )
          }
          // Non-zero exit: many scanners do this for "no results" — resolve and
          // let the caller decide from code/stdout/stderr.
          return resolve(new RunResult({ code: error.code ?? 1, stdout, stderr }))
        },
      )
    } catch (err) {
      // synchronous spawn failure (e.g. bad args)
      return reject(err)
    }
    if (input != null) {
      child.stdin.on('error', () => {}) // EPIPE when the child exits early; the close callback reports the real error
      child.stdin.write(input)
      child.stdin.end()
    }
  })
}

function installHint(binary) {
  const hints = {
    subfinder: 'go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest',
    httpx: 'go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest',
    naabu: 'go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest',
    nuclei: 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest',
    nmap: 'install from https://nmap.org/download.html (Windows build needs Npcap)',
  }
  const hint = hints[binary]
  return hint ? `install it: ${hint}` : undefined
}

/** Parse line-oriented scanner output defensively. */
export function lines(text) {
  return String(text ?? '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
}

/** Parse nuclei -jsonl output, skipping malformed lines. */
export function parseNucleiJsonl(stdout, cap = 200) {
  const out = []
  let malformed = 0
  for (const line of lines(stdout)) {
    if (out.length >= cap) break
    try {
      const j = JSON.parse(line)
      if (!j || typeof j !== 'object' || !j.templateID) {
        malformed++
        continue
      }
      out.push({
        template: j.templateID,
        name: j.info?.name ?? j.templateID,
        severity: String(j.info?.severity ?? 'unknown').toLowerCase(),
        matched: j['matched-at'] ?? j.host ?? '',
        type: j.type ?? '',
      })
    } catch {
      malformed++
    }
  }
  return { results: out, malformed, truncated: lines(stdout).length > out.length }
}
