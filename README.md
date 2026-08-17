# dsh-plugin-cyber
**本项目由CodeWork赞助**
CodeWork 稳定靠谱AI中转站，deepseek,glm,qwen,kimi,minimax等国产模型，官方官方半价
**https://coding101.site**

![img](https://cdn.nlark.com/yuque/0/2026/png/25421437/1786971386722-2af43add-4e25-494d-9ec9-d0bea5f9a979.png)

![](https://cdn.nlark.com/yuque/0/2026/png/25421437/1786896528772-9784a056-094c-40ed-a919-7aa8e0378699.png)
![img](https://cdn.nlark.com/yuque/0/2026/png/25421437/1786896679003-9197b0e2-e856-4f53-8b9a-14b49215c015.png)

English | [简体中文](README.zh.md)

A DeepSeek Harness (dsh) bundle for **authorized SRC / bug-bounty style security testing**. It mounts two things into a profile:

1. **817 cybersecurity skills** as an isolated package-local skill provider.
2. **An engagement pipeline** (`recon → detect → triage → report`): scope-gated recon/scanning tools, an evidence-gated findings store, an SRC-format report renderer, a phase state machine with prompt guidance, and a hash-chained operation audit log.

> **Authorization is a technical control here, not a disclaimer.** Every network-touching tool refuses to run until the operator configures the engagement scope (`scope.domains` / `scope.cidrs`) in the profile patch. Empty scope = everything denied. Use this bundle only against assets you are authorized to test, within the rules of the program you are working with.

## Install

```sh
cd deepseek-harness-master
pnpm dsh plugin --profile cyber add ../deepseek-harness-cyber
```

To install the local checkout into the built-in `web` profile, run the
following from the `deepseek-harness-master` directory and pass the plugin
directory as the final argument:

```sh
cd deepseek-harness-master
pnpm dsh plugin --profile web add ../dsh-plugin-cyber-main
pnpm dsh --profile web --dump-config    # verify that dsh-plugin-cyber is mounted
```

The `web` profile is initialized automatically when needed. If the checkout
has a different directory name, replace `../dsh-plugin-cyber-main` with its
actual relative or absolute path. When using `web`, replace `cyber` with `web`
in the profile-specific configuration paths below.

## Configure the engagement scope (required)

Edit `~/.dsh/profiles/cyber/cordis.patch.yml` — a patch targets a row by id and replaces its whole config:

```yaml
- id: dsh-plugin-cyber
  config:
    engagement: acme-src-2026q3
    scope:
      domains: ['example.com']        # exact + subdomains
      cidrs: ['203.0.113.0/24']       # IPv4 CIDRs (IPv6: exact literals)
      allowPrivate: false             # true only for lab/CTF networks
    gateBash: deny                    # deny | ask (human approval dialog; headless denies) | off
    maxScanRate: 50                   # global rate cap for scanners
    redactSecrets: true               # mask js_recon secrets in output + asset store; false = plaintext for reproduction
    redactAuditArgs: true             # mask secret-bearing args in audit.jsonl; keep true even when redactSecrets is false
```

`gateBash: ask` turns out-of-scope bash commands into an **approval request to the human operator** through the harness approval seam — in interactive profiles you get a dialog naming the offending hosts; in headless profiles (no approval provider) it fails closed to deny. The hard scope checks inside the structured `recon_*` / `vuln_scan` / `finding_record` tools are deliberately **not** configurable: the autonomous pipeline path must stay within the written authorization. To change what is authorized, edit the scope config — a deliberate, auditable act — rather than clicking through a prompt.

`redactSecrets` controls only how hardcoded secrets found by `js_recon` are **presented**, not what the tool can reach — scope enforcement is unchanged either way. It defaults to `true` (masked: `AKIA********…`). Set it `false` on an authorized engagement that needs plaintext to prove impact and let a human reproduce the finding; the secret then appears in full in the tool return, in `assets.jsonl`, and in any report you render — so those files become live-credential material. `redactAuditArgs` is a **separate** switch that keeps auth headers, cookies, tokens and request bodies masked in the tamper-evident `audit.jsonl` even when `redactSecrets` is off; leave it `true` unless you have a specific reason not to, so the integrity log doesn't double as a credential store.

Verify the composed tree with `pnpm dsh --profile cyber --dump-config`.

## Run

```sh
pnpm dsh --profile cyber "对授权范围执行一次完整的信息收集,然后进入漏洞探测"
```

The agent sees the current phase, the authorized scope, and the operating rules in its system prompt, and drives the pipeline with the tools below. External binaries must be installed separately (`go install ...@latest`); a missing binary returns a structured `FATAL / BINARY_MISSING` error with the install hint.

| Tool | Phase | Wraps | Purpose |
| --- | --- | --- | --- |
| `recon_subdomains` | recon | subfinder | passive subdomain enumeration |
| `recon_probe` | recon | httpx | liveness / status / title / tech fingerprint |
| `recon_portscan` | recon | naabu (nmap fallback) | top-1000 port scan, rate-capped |
| `js_recon` | recon | built-in fetch | fetch frontend JS → extract API endpoints + hardcoded secrets (masked by default; plaintext when `redactSecrets: false`); saved to the asset store |
| `vuln_scan` | detect | nuclei | template-based detection → **candidates** |
| `http_request` | triage | built-in fetch | scope-checked HTTP request/replay; returns raw request + response to satisfy the evidence gate |
| `finding_record` | triage | — | upsert a finding; `confirmed` needs raw-HTTP POC + observed response |
| `finding_list` | any | — | review findings by status |
| `asset_list` | any | — | list the persisted recon inventory (endpoints/JS/secrets/…); survives context compaction |
| `scope_check` | any | — | dry-run "is this target in scope?", with the refusal reason |
| `report_render` | report | — | write the SRC-format Markdown report |
| `flow_status` / `flow_advance` | any | — | query / move the phase machine (transitions audited) |
| `audit_verify` | any | — | verify the hash-chained operation log |

## Report format

`report_render` includes **confirmed findings only** and writes `SRC-REPORT-<date>.md` into the engagement directory (`~/.dsh/dsh-plugin-cyber/<engagement>/`), one section sequence per finding:

```
### 漏洞名称
### 漏洞链接
### 漏洞描述及危害
### 漏洞复现过程        (步骤 + HTTP raw POC + 服务器响应证据)
### 修复建议
```

A finding cannot become `confirmed` without `poc.rawRequest` (raw HTTP request) and `poc.observedResponse` (the proving excerpt) — scanner hits stay `candidate` until actually reproduced. Review the generated report before submitting it anywhere.

## Safety boundaries (by design)

- **Scope enforcement**: structured tools hard-check every target (not configurable — the autonomous path must stay inside the written authorization); the bash gate (`tools/pre-execute`) catches shell commands referencing out-of-scope hosts and either denies them (default) or escalates to the human operator (`ask`; headless fails closed). Fail-closed on empty scope, unverifiable hostnames in CIDR-only scope, and private/loopback addresses (unless `allowPrivate`).
- **Detection, not exploitation**: the tool set stops at detection + non-destructive verification. There is no exploitation module; the rules injected into the prompt forbid data extraction, writes, and DoS during verification.
- **Tamper-evident audit**: every tool call, scope denial, phase transition and report render is appended to `audit.jsonl` as a SHA-256 hash chain. `audit_verify` detects any modification of historical records.
- **Typed errors**: all failures are `{ level: FATAL|RETRYABLE|WARNING, error_code, retry_after_ms?, fallback_action? }` so the agent reacts programmatically.

Design details and the mapping from a generic "harness plugin contract" onto real dsh mechanisms are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Development

```sh
npm test        # node --test over the pure modules (scope, gate, findings, report, audit, errors)
```

Two integration smoke tests exercise the plugin on a real Cordis context and
drive the tool handlers end to end. They need the plugin installed into a
profile (peer dependencies resolve from the profile's node_modules):

```sh
cp tests/smoke.cordis.mjs tests/smoke.tools.mjs ~/.dsh/profiles/cyber/
cd ~/.dsh/profiles/cyber
node --preserve-symlinks smoke.cordis.mjs   # mount → inspect → dispose → verify audit chain
node --preserve-symlinks smoke.tools.mjs    # scope denial, evidence gate, phases, report render
```

## Provenance and license

- `skills/` is copied from `Anthropic-Cybersecurity-Skills-main/skills`; `index.json` is the upstream catalog. Both are Apache-2.0 and retain their per-skill license files.
- The upstream library is an independent community project and is **not affiliated with Anthropic**. Its offensive and dual-use material is for authorized penetration testing, security research, defense, and education only. Follow the upstream rules of engagement and applicable law.
