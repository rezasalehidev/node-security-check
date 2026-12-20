import * as ts from 'typescript';
import { getNodeLocation, walkAst } from '../astUtils.js';
import type { SecurityFinding, SourceRuleContext } from '../types.js';

const HTTP_URL_WITH_HOST_PATTERN = /^http:\/\/[a-z0-9.-]+/i;
const ALLOWED_HTTP_HOST_PATTERN =
  /^http:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|schemas\.android\.com|www\.w3\.org|example\.com|[a-z0-9-]+\.svc\.cluster\.local)(:|\/|$)/i;

export const SECRET_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'Private Key',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
  },
  { label: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Stripe Live Key', regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/ },
  { label: 'GitHub Token', regex: /\b(?:ghp|gho|ghu|ghs)_[0-9a-zA-Z]{30,}\b/ },
  { label: 'OpenAI API Key', regex: /\bsk-(?:proj-)?[0-9a-zA-Z_-]{24,}\b/ },
  { label: 'Slack Token', regex: /\bxox[baprs]-[0-9a-zA-Z-]{12,}\b/ },
  {
    label: 'Database URI with Embedded Password',
    regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]{4,}@(?!localhost|127\.0\.0\.1)/i,
  },
];

function maskSecretSnippet(snippet: string): string {
  return snippet.replace(
    /(['"`])([^'"`]{8,})\1/g,
    (_m, quote: string, val: string) =>
      `${quote}${val.slice(0, 6)}***${val.slice(-2)}${quote}`
  );
}

/** Runs AST checks for hardcoded secrets, DB credentials, and cleartext HTTP URLs. */
export function runSecretsAndNetworkRules(
  ctx: SourceRuleContext
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = ctx.content.split(/\r?\n/);

  walkAst(ctx.sourceFile, (node) => {
    if (
      !ts.isStringLiteral(node) &&
      !ts.isNoSubstitutionTemplateLiteral(node)
    ) {
      return;
    }

    const text = node.text;
    if (
      HTTP_URL_WITH_HOST_PATTERN.test(text) &&
      !ALLOWED_HTTP_HOST_PATTERN.test(text)
    ) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      findings.push({
        ruleId: 'NET001',
        title: 'Cleartext HTTP Outgoing Endpoint',
        severity: 'medium',
        category: 'http-security',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message: `Cleartext HTTP URL "${text}" sends backend traffic without TLS encryption.`,
        recommendation:
          'Use https:// for external service endpoints (keep http:// only for localhost or cluster-local services).',
        fixExample: `const SERVICE_URL = '${text.replace(/^http:\/\//i, 'https://')}';`,
      });
    }

    for (const pattern of SECRET_PATTERNS) {
      if (pattern.regex.test(text)) {
        const loc = getNodeLocation(ctx.sourceFile, node, lines);
        findings.push({
          ruleId: 'SEC001',
          title: 'Hardcoded Secret, Private Key, or Database Password',
          severity: 'critical',
          category: 'secrets',
          filePath: ctx.file.relativePath,
          line: loc.line,
          column: loc.column,
          snippet: maskSecretSnippet(loc.snippet),
          message: `Hardcoded ${pattern.label} detected in backend source code.`,
          recommendation:
            'Rotate this credential immediately and load it from a validated environment variable or secret manager.',
          fixExample: `const credential = process.env.API_SECRET;`,
        });
        break;
      }
    }
  });

  return findings;
}
