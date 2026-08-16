/**
 * Error taxonomy shared by every tool this plugin registers.
 *
 * Levels:
 *  - FATAL:     the call cannot succeed as given (bad target, missing binary,
 *               scope denial). Retrying unchanged is pointless.
 *  - RETRYABLE: transient failure (timeout, cancellation upstream, rate
 *               limiting). The agent may retry, possibly after `retryAfterMs`.
 *  - WARNING:   the call partially succeeded or degraded (non-zero exit with
 *               usable output, truncated results). The agent should inspect
 *               the payload before deciding.
 *
 * Every failure surfaced to the model is a structured object:
 *   { ok: false, error: { level, error_code, message, retry_after_ms?, fallback_action?, meta? } }
 * so the agent loop can react programmatically instead of parsing prose.
 */

export const Level = Object.freeze({
  FATAL: 'FATAL',
  RETRYABLE: 'RETRYABLE',
  WARNING: 'WARNING',
})

export class ToolError extends Error {
  constructor(level, code, message, extra = {}) {
    super(message)
    this.name = 'ToolError'
    this.level = level
    this.code = code
    if (extra.retryAfterMs != null) this.retryAfterMs = extra.retryAfterMs
    if (extra.fallbackAction) this.fallbackAction = extra.fallbackAction
    if (extra.meta) this.meta = extra.meta
  }
}

export const fatal = (code, message, extra) => new ToolError(Level.FATAL, code, message, extra)
export const retryable = (code, message, extra) => new ToolError(Level.RETRYABLE, code, message, extra)
export const warning = (code, message, extra) => new ToolError(Level.WARNING, code, message, extra)

/** Binary missing from PATH — the classic "tool not installed" failure. */
export function binaryMissing(binary, installHint) {
  return fatal('BINARY_MISSING', `required binary "${binary}" was not found on PATH`, {
    fallbackAction: installHint ?? `install ${binary} and ensure it is on PATH, then retry`,
    meta: { binary },
  })
}

export function scopeDenied(target, reason) {
  return fatal('SCOPE_DENIED', `target "${target}" is outside the authorized scope: ${reason}`, {
    fallbackAction:
      'pick a target inside the configured scope, or have the operator extend ' +
      'scope.domains/scope.cidrs in the profile cordis.patch.yml',
    meta: { target, reason },
  })
}

/** Serialize any thrown value into the structured failure object. */
export function toErrorResult(err) {
  if (err instanceof ToolError) {
    return {
      ok: false,
      error: {
        level: err.level,
        error_code: err.code,
        message: err.message,
        ...(err.retryAfterMs != null ? { retry_after_ms: err.retryAfterMs } : {}),
        ...(err.fallbackAction ? { fallback_action: err.fallbackAction } : {}),
        ...(err.meta ? { meta: err.meta } : {}),
      },
    }
  }
  return {
    ok: false,
    error: {
      level: Level.FATAL,
      error_code: 'INTERNAL',
      message: String(err?.message ?? err),
    },
  }
}
