import { RULE_MAP } from './rules/catalog.js';
import type { ScanReport, SecurityFinding, Severity } from './types.js';
import { PACKAGE_VERSION } from './version.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  brightRed: '\x1b[91m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
  gray: '\x1b[90m',
};

function colorize(text: string, code: string, useColor: boolean): string {
  return useColor ? `${code}${text}${ANSI.reset}` : text;
}

function severityColor(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return ANSI.brightRed;
    case 'high':
      return ANSI.red;
    case 'medium':
      return ANSI.yellow;
    case 'low':
      return ANSI.cyan;
  }
}

function formatFindingPretty(
  finding: SecurityFinding,
  index: number,
  useColor: boolean
): string {
  const badge = colorize(
    `[${finding.severity.toUpperCase()}]`,
    severityColor(finding.severity),
    useColor
  );
  const id = colorize(finding.ruleId, ANSI.bold, useColor);
  const loc = colorize(
    `${finding.filePath}:${finding.line}:${finding.column}`,
    ANSI.cyan,
    useColor
  );
  const fixTag = finding.autoFix
    ? colorize(' (auto-fixable)', ANSI.green, useColor)
    : '';

  const lines = [
    `  ${index + 1}. ${badge} ${id} ${finding.title}${fixTag}`,
    `     ${colorize('Location:', ANSI.dim, useColor)} ${loc}`,
    `     ${colorize('Code:    ', ANSI.dim, useColor)} ${finding.snippet}`,
    `     ${colorize('Issue:   ', ANSI.dim, useColor)} ${finding.message}`,
    `     ${colorize('Fix:     ', ANSI.dim, useColor)} ${finding.recommendation}`,
  ];

  if (finding.fixExample) {
    const formattedExample = finding.fixExample
      .split('\n')
      .map((line) => `       ${colorize(line, ANSI.green, useColor)}`)
      .join('\n');
    lines.push(`     ${colorize('Example:', ANSI.dim, useColor)}\n${formattedExample}`);
  }

  return lines.join('\n');
}

/** Formats a scan report as colored human-readable terminal output. */
export function formatPrettyReport(
  report: ScanReport,
  useColor: boolean = true
): string {
  const { profile, findings, summary } = report;
  const header = colorize('node-security-check', ANSI.bold, useColor);
  const stack = profile.frameworks.join(', ');

  const out: string[] = [
    '',
    `${header}  ${colorize(`(${stack})`, ANSI.gray, useColor)}`,
    colorize('─'.repeat(62), ANSI.gray, useColor),
    `Scanned ${summary.filesScanned} files in ${summary.durationMs}ms`,
    `Security Score: ${colorize(`${summary.score}/100 (Grade ${summary.grade})`, summary.score >= 80 ? ANSI.green : ANSI.yellow, useColor)}`,
    `Findings: ${summary.total} total (${summary.critical} critical, ${summary.high} high, ${summary.medium} medium, ${summary.low} low)`,
  ];

  if (typeof summary.baselinedCount === 'number' && summary.baselinedCount > 0) {
    out.push(
      colorize(
        `Baseline: ${summary.baselinedCount} known finding(s) suppressed by baseline`,
        ANSI.dim,
        useColor
      )
    );
  }

  if (findings.length === 0) {
    out.push(
      '',
      colorize('  ✓ No backend security issues detected.', ANSI.green, useColor),
      ''
    );
    return out.join('\n');
  }

  out.push('');
  findings.forEach((finding, index) => {
    out.push(formatFindingPretty(finding, index, useColor), '');
  });

  if (summary.fixable > 0) {
    out.push(
      colorize(
        `Tip: ${summary.fixable} issue(s) can be auto-fixed. Run with --fix to apply safe remediations.`,
        ANSI.cyan,
        useColor
      ),
      ''
    );
  }

  return out.join('\n');
}

/** Formats a scan report as clean JSON. */
export function formatJsonReport(report: ScanReport): string {
  const serializable = {
    profile: report.profile,
    summary: report.summary,
    findings: report.findings.map(({ autoFix, ...rest }) => ({
      ...rest,
      fixable: Boolean(autoFix),
    })),
  };
  return JSON.stringify(serializable, null, 2);
}

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') {
    return 'error';
  }
  if (severity === 'medium') {
    return 'warning';
  }
  return 'note';
}

/** Formats a scan report as SARIF v2.1.0 for GitHub Code Scanning. */
export function formatSarifReport(report: ScanReport): string {
  const seenRuleIds = new Set<string>();
  const rules = report.findings
    .filter((f) => {
      if (seenRuleIds.has(f.ruleId)) return false;
      seenRuleIds.add(f.ruleId);
      return true;
    })
    .map((f) => {
      const def = RULE_MAP.get(f.ruleId);
      return {
        id: f.ruleId,
        name: f.title,
        shortDescription: { text: f.title },
        fullDescription: { text: def?.description ?? f.message },
        defaultConfiguration: { level: toSarifLevel(f.severity) },
      };
    });

  const sarif = {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'node-security-check',
            version: PACKAGE_VERSION,
            rules,
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: { text: `${f.message} Fix: ${f.recommendation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.filePath },
                region: {
                  startLine: f.line,
                  startColumn: f.column,
                },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

function escapeMarkdownCell(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/** Formats a scan report as GitHub-flavored Markdown suitable for PR comments and CI job summaries. */
export function formatMarkdownReport(report: ScanReport): string {
  const { profile, findings, summary } = report;
  const projectName = profile.packageName ?? 'Node.js Backend';
  const stack = profile.frameworks.join(', ');
  const lines: string[] = [
    `## node-security-check Report — \`${escapeMarkdownCell(projectName)}\``,
    '',
    `- **Detected Stack**: \`${stack}\``,
    `- **Security Score**: **${summary.score}/100** (Grade **${summary.grade}**)`,
    `- **Files Scanned**: ${summary.filesScanned} (${summary.durationMs}ms)`,
  ];

  if (typeof summary.baselinedCount === 'number' && summary.baselinedCount > 0) {
    lines.push(`- **Baselined Suppressions**: ${summary.baselinedCount}`);
  }

  lines.push(
    '',
    '| Critical | High | Medium | Low | Fixable | Total |',
    '| :---: | :---: | :---: | :---: | :---: | :---: |',
    `| ${summary.critical} | ${summary.high} | ${summary.medium} | ${summary.low} | ${summary.fixable} | ${summary.total} |`,
    ''
  );

  if (findings.length === 0) {
    lines.push('> No backend security issues detected.');
    return `${lines.join('\n')}\n`;
  }

  lines.push(
    '### Findings',
    '',
    '| Severity | Rule | Location | Issue | Auto-Fix |',
    '| :--- | :--- | :--- | :--- | :---: |'
  );

  for (const finding of findings) {
    const loc = `\`${finding.filePath}:${finding.line}:${finding.column}\``;
    const autoFixBadge = finding.autoFix ? 'Yes' : '—';
    lines.push(
      `| **${finding.severity.toUpperCase()}** | \`${escapeMarkdownCell(finding.ruleId)}\` | ${loc} | ${escapeMarkdownCell(finding.message)} | ${autoFixBadge} |`
    );
  }

  lines.push('', '<details>', '<summary>Remediation Details</summary>', '');
  findings.forEach((finding, index) => {
    lines.push(
      `#### ${index + 1}. [${finding.severity.toUpperCase()}] ${finding.ruleId} — ${finding.title}`,
      `- **Location**: \`${finding.filePath}:${finding.line}:${finding.column}\``,
      `- **Recommendation**: ${finding.recommendation}`
    );
    if (finding.fixExample) {
      lines.push('', '```ts', finding.fixExample, '```');
    }
    lines.push('');
  });
  lines.push('</details>');

  return `${lines.join('\n')}\n`;
}
