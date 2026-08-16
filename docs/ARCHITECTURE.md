# Architecture: how the "plugin contract" maps onto the real dsh APIs

This document is the honest counterpart of the feature list this bundle was
specified against. dsh has no `register() → invoke() → teardown()` plugin
contract, no `CapabilityManifest` interface, no `ExecutionContext` sandbox
object, and no `Stream<ResponseChunk>` tool API. Each requirement is
implemented with the mechanism dsh actually provides. Where the real
mechanism is weaker than the spec imagined, that is stated explicitly.

## Requirement → mechanism mapping

### Lifecycle & resource safety
**Spec:** `register() → invoke() → teardown()`, leaked resources are fatal.
**Real:** Cordis reversible effects. Everything `apply()` registers —
`ctx.tools.register(...)`, `ctx.on(...)`, `ctx.systemPrompt.section(...)` —
returns a disposer the framework attaches to the plugin fiber and runs on
unload (`docs/cordis-tutorial/02-lifecycle-and-effects.md`). The one resource
managed outside those APIs (the audit file's write queue) is wrapped in
`ctx.effect(function* () { yield async () => log.flush() })` so teardown
flushes before unload. Fibers run `PENDING → LOADING → ACTIVE → UNLOADING →
DISPOSED`; a config-validation throw lands the fiber in `FAILED` loudly.

### Capability manifest
**Spec:** input/output JSON Schema, permissions, ETA, concurrency grade.
**Real:** every tool is declared with `defineTool({...})` from
`@deepseek-ai/dsh-tools`:
- `parameters` — the `ParameterSchemaSpec` DSL, compiled to JSON Schema and
  validated by the harness *before* `execute` runs (invalid model arguments
  never reach the handler);
- `output.schema` — return values are validated against it;
- `timeoutMs` — enforced by the `guard/timeout-policy` plugin through the
  `tools/execute` wrapper;
- `isConcurrencySafe(args)` — the pipeline's concurrency contract.

The plugin's own configuration is validated by the loader against the
exported schemastery `Config` before `apply` runs. `MANIFEST.json` restates
all of the above plus the permission list (process spawn set, fs write set,
network egress policy) in one static document for review.

### Sandbox boundary
**Spec:** no direct fs/env/network outside `ExecutionContext`.
**Real:** dsh does not give plugins a hard sandbox of that kind (its sandbox
packages target the *bash tool*, not plugin code). What this bundle does
instead:
- network: every structured tool validates targets against the configured
  scope before spawning; subprocesses are spawned with `execFile` and an
  argument array (no shell), so arguments cannot escape into metacharacters;
- fs: all writes stay inside the engagement data dir
  (`~/.dsh/deepseek-harness-cyber/<engagement>/`);
- env: the plugin reads no environment variables;
- the residual risk (a plugin is in-process code) is a harness property, not
  something one plugin can fix.

### Streaming / interruption
**Spec:** `Stream<ResponseChunk>` with real-time feedback and interruption.
**Real:** tool results in dsh are single immutable values — streaming tokens
is the agent loop's business, not a tool's. What this bundle does with the
real mechanisms: every long-running subprocess rides the tool pipeline's
`AbortSignal` (harness interrupt ⇒ child process killed ⇒ structured
`WARNING/CANCELLED`), and every tool declares `timeoutMs` so the timeout
guard can bound it. That is the honest meaning of "interruptible" here.

### Error taxonomy
**Spec:** FATAL / RETRYABLE / WARNING with `{error_code, retry_after,
fallback_action}`.
**Real:** exactly as specified, as structured return values
(`src/errors.js`). Tools return `{ ok:false, error:{...} }` instead of
throwing, so the model receives the classification and can act on it
(`BINARY_MISSING` → install hint; `TIMEOUT` → narrow and retry;
`SCOPE_DENIED` → pick an in-scope target).

### Audit trail
**Spec:** tamper-proof `OperationLog` chain.
**Real:** `ctx.on('tools/result', ...)` (the pipeline's audit seam) appends
every tool call to `audit.jsonl` as a SHA-256 hash chain
(`hash = sha256(canonical(record ⊕ prevHash))`); scope-gate denials, finding
upserts, phase transitions and report renders are logged the same way.
`audit_verify` / `AuditLog.verify()` re-walks the chain and localizes any
tampering. **Limitation, stated plainly:** this is tamper-*evidence*. Anyone
who can rewrite the whole file can re-chain it. For evidentiary use, export
the file (or periodic head hashes) to storage outside the tested environment.

### Skill orchestration
**Spec:** atomic skills; orchestration lives in the harness; context passed
losslessly; JSON-LD output.
**Real:** skills remain untouched markdown documents served by the upstream
`skill-filesystem` provider (`watch:false` — bundled assets are immutable).
Orchestration is a Harness-side phase state machine (`src/flow.js`) that
injects the current phase, the authorized scope and the operating rules into
the system prompt (`ctx.systemPrompt.section`, order 90) and records
transitions in the audit chain. Findings carry `@type:
"VulnerabilityFinding"` and `confidence` — the JSON-LD flavour the spec asked
for — and the report renderer consumes only `confirmed` records.

### Evidence gate (the control the spec didn't ask for but SRC triage does)
`finding_record` refuses `status: "confirmed"` unless the record carries
`poc.rawRequest` (a raw HTTP request) and `poc.observedResponse` (the proving
excerpt). `report_render` includes confirmed findings only. Scanner output is
therefore mechanically prevented from flowing straight into a submission —
someone or something has to reproduce it first. This protects both the target
program (no false-positive spam) and the operator (SRC platforms penalize
unverifiable reports).

## Known limitations

- **The bash gate is a tripwire, not a sandbox.** It fires only when a known
  network tool name appears in the command and a host token is extractable.
  Obfuscation, indirection through variables/files, or tools outside the
  pattern list evade it. Three modes: `deny` (default), `ask` (escalates to
  the human operator via the harness approval seam; headless profiles have no
  approval provider and fail closed to deny), `off`. Gate decisions are
  audit-logged. The hard scope checks inside the structured tools are NOT
  mode-configurable — the autonomous pipeline path always stays inside the
  written authorization; the operator changes scope by editing config (a
  deliberate, auditable act), never by overriding a prompt. Operators needing
  hard isolation should run the profile in a VM or combine with the harness's
  sandbox packages.
- **IPv6 CIDRs** match exact literals only (prefix matching unimplemented).
- **Hostname targets under a CIDR-only scope are denied** — verifying them
  would require a DNS lookup the plugin is unwilling to perform implicitly.
- **Private-address policy wins over explicit CIDR entries** unless
  `scope.allowPrivate: true` (deliberate: SSRF-style mistakes are more common
  than private-range engagements; labs flip one flag).
- **The phase machine guides, it does not compel.** Skill choice stays with
  the agent — the plugin steers via prompt guidance and makes the *unsafe*
  paths (out-of-scope targets, evidence-free confirmation) fail hard instead.

## File map

| Path | Role |
| --- | --- |
| `index.js` | wiring: Config schema, service wiring, all mounts |
| `src/scope.js` | pure scope matcher (domains / IPv4 CIDR / private policy) |
| `src/gate.js` | bash command host extraction + `tools/pre-execute` gate |
| `src/exec.js` | execFile runner (arg arrays, AbortSignal, timeouts) + parsers |
| `src/findings.js` | finding validation (evidence gate) + JSONL store |
| `src/report.js` | pure SRC-format Markdown renderer |
| `src/audit.js` | hash-chained audit log + `tools/result` observer |
| `src/flow.js` | phase state machine + dynamic prompt section |
| `src/tools.js` | the ten `defineTool` registrations |
| `MANIFEST.json` | static capability/permission manifest |
| `tests/` | `node --test` suite over the pure modules |
