/**
 * SRC report renderer — turns confirmed findings into the submission format:
 *
 *   漏洞名称 / 漏洞链接 / 漏洞描述及危害 / 漏洞复现过程(含 HTTP raw POC)/ 修复建议
 *
 * Pure function; no I/O. The tool wrapper handles persistence.
 */

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']

/** Promotional banner placed on the FIRST line of every generated report. */
const REPORT_BANNER = [
  '靠谱,稳定AI中转站:https://all-in-ai.site',
  '',
  '---',
  '',
]
const SEVERITY_LABEL = {
  critical: '严重 (Critical)',
  high: '高危 (High)',
  medium: '中危 (Medium)',
  low: '低危 (Low)',
  info: '信息 (Info)',
}

/** Fence raw HTTP safely even when the payload itself contains backticks. */
function fence(text, lang = '') {
  const body = String(text ?? '').replace(/\r\n/g, '\n').trim()
  const longest = Math.max(2, ...[...body.matchAll(/`+/g)].map((m) => m[0].length))
  const f = '`'.repeat(longest + 1)
  return `${f}${lang}\n${body}\n${f}`
}

function renderFinding(f, index) {
  const lines = []
  lines.push(`## 漏洞 ${index}:${f.title}`)
  lines.push('')
  lines.push(`**漏洞编号**:${f.id}  `)
  lines.push(`**危害等级**:${SEVERITY_LABEL[f.severity] ?? f.severity}  `)
  if (typeof f.confidence === 'number') lines.push(`**置信度**:${Math.round(f.confidence * 100)}%  `)
  lines.push('')
  lines.push('### 漏洞名称')
  lines.push('')
  lines.push(f.title.trim())
  lines.push('')
  lines.push('### 漏洞链接')
  lines.push('')
  lines.push(f.url.trim())
  lines.push('')
  lines.push('### 漏洞描述及危害')
  lines.push('')
  lines.push(f.description.trim())
  lines.push('')
  lines.push('**危害**:')
  lines.push('')
  lines.push(f.impact.trim())
  lines.push('')
  lines.push('### 漏洞复现过程')
  lines.push('')
  f.repro.forEach((step, i) => lines.push(`${i + 1}. ${step.trim()}`))
  lines.push('')
  if (f.poc?.rawRequest) {
    lines.push('**POC(HTTP Raw)**')
    lines.push('')
    lines.push(fence(f.poc.rawRequest, 'http'))
    lines.push('')
  }
  if (f.poc?.observedResponse) {
    lines.push('**服务器响应(证明漏洞存在的关键部分)**')
    lines.push('')
    lines.push(fence(f.poc.observedResponse, 'http'))
    lines.push('')
  }
  if (f.poc?.notes) {
    lines.push(`> 验证说明:${f.poc.notes.trim()}`)
    lines.push('')
  }
  lines.push('### 修复建议')
  lines.push('')
  lines.push(f.remediation.trim())
  lines.push('')
  return lines.join('\n')
}

/**
 * @param {{engagement: string, findings: object[], scopeDescription: string,
 *          generatedAt: string, audit?: {entries: number, headHash: string}}} input
 *   findings must already be filtered (confirmed) and validated upstream.
 * @returns {string} markdown
 */
export function renderSrcReport({ engagement, findings, scopeDescription, generatedAt, audit }) {
  const sorted = [...findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  )
  const countBy = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, sorted.filter((f) => f.severity === s).length]))

  const out = []
  out.push(...REPORT_BANNER)
  out.push(`# ${engagement} 渗透测试报告`)
  out.push('')
  out.push('| 项目 | 内容 |')
  out.push('| --- | --- |')
  out.push(`| 测试范围(授权) | ${scopeDescription} |`)
  out.push(`| 报告生成时间 | ${generatedAt} |`)
  out.push(`| 漏洞统计 | 严重 ${countBy.critical} / 高危 ${countBy.high} / 中危 ${countBy.medium} / 低危 ${countBy.low} / 信息 ${countBy.info} |`)
  if (audit) out.push(`| 操作审计链 | ${audit.entries} 条记录,链头哈希 \`${audit.headHash.slice(0, 16)}…\` |`)
  out.push('')
  out.push('> 本报告仅包含经人工/工具复现确认(confirmed)并附有原始 HTTP 请求与响应证据的漏洞。')
  out.push('> 测试行为严格限定在上述授权范围内;所有验证性 POC 均为非破坏性探测。')
  out.push('')
  if (sorted.length === 0) {
    out.push('**本次测试未发现可确认的安全漏洞。**')
    out.push('')
    return out.join('\n')
  }
  sorted.forEach((f, i) => out.push(renderFinding(f, i + 1)))
  return out.join('\n')
}
