import { extname } from 'node:path';
import type { CustomRuleConfig, ScannedFile, SecurityFinding } from '../types.js';

const COMMENT_ONLY_LINE_PATTERN = /^\s*(?:\/\/|\/\*|\*\/|\*|#)/;

function compileCustomPattern(pattern: string, flags?: string): RegExp | null {
  const sanitizedFlags = (flags ?? '')
    .replace(/[gy]/g, '')
    .split('')
    .filter((ch, idx, arr) => 'imsux'.includes(ch) && arr.indexOf(ch) === idx)
    .join('');

  try {
    return new RegExp(pattern, sanitizedFlags);
  } catch {
    return null;
  }
}

function matchesFileExtension(
  filePath: string,
  allowedExtensions?: readonly string[]
): boolean {
  if (!allowedExtensions || allowedExtensions.length === 0) {
    return true;
  }
  const fileExt = extname(filePath).toLowerCase();
  return allowedExtensions.some((ext) => {
    const normalized = ext.startsWith('.') ? ext.toLowerCase() : `.${ext.toLowerCase()}`;
    return normalized === fileExt;
  });
}

/** Evaluates user-defined regex rules against a scanned source file. */
export function runCustomRules(
  file: ScannedFile,
  content: string,
  customRules: readonly CustomRuleConfig[]
): SecurityFinding[] {
  if (customRules.length === 0) {
    return [];
  }

  const findings: SecurityFinding[] = [];
  const lines = content.split(/\r?\n/);

  for (const rule of customRules) {
    if (!rule.id || !rule.pattern) {
      continue;
    }
    if (!matchesFileExtension(file.relativePath, rule.fileExtensions)) {
      continue;
    }

    const regex = compileCustomPattern(rule.pattern, rule.flags);
    if (!regex) {
      continue;
    }

    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i] ?? '';
      if (COMMENT_ONLY_LINE_PATTERN.test(lineText)) {
        continue;
      }

      const match = regex.exec(lineText);
      if (!match) {
        continue;
      }

      findings.push({
        ruleId: rule.id,
        title: rule.title || rule.id,
        severity: rule.severity,
        category: rule.category ?? 'http-security',
        filePath: file.relativePath,
        line: i + 1,
        column: match.index + 1,
        snippet: lineText.trim(),
        message: rule.message,
        recommendation:
          rule.recommendation ??
          'Review and remediate according to your organization security policy.',
        fixExample: rule.fixExample ?? '',
      });
    }
  }

  return findings;
}
