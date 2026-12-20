import type { AutoFix, ScannedFile, SecurityFinding } from '../types.js';
import { SECRET_PATTERNS } from './astSecretsAndNet.js';

const ENV_IGNORE_PATTERN = /^\s*\.env(\*|\.\*)?(\s|$)/m;
const NODE_BASE_IMAGE_PATTERN = /^FROM\s+(?:--platform=\S+\s+)?node(?::|\s|$)/im;
const DOCKER_USER_PATTERN = /^USER\s+/im;
const SENSITIVE_ENV_KEY_PATTERN =
  /(?:JWT_SECRET|SESSION_SECRET|COOKIE_SECRET|AUTH_SECRET|SECRET_KEY|API_SECRET|PRIVATE_KEY|DB_PASSWORD|DATABASE_PASSWORD|ADMIN_PASSWORD)/i;
const WEAK_SECRET_VALUE_PATTERN =
  /^(?:secret|changeme|change-me|password|123456|12345678|admin|root|test|dev-secret|default|qwerty)$/i;

function stripSurroundingQuotes(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function maskEnvValue(key: string, value: string): string {
  if (value.length <= 6) {
    return `${key}=***`;
  }
  return `${key}=${value.slice(0, 4)}***${value.slice(-2)}`;
}

function buildDockerfileUserAutoFix(content: string): AutoFix | undefined {
  if (!NODE_BASE_IMAGE_PATTERN.test(content)) {
    return undefined;
  }

  return {
    description: 'Add non-root USER node instruction before CMD/ENTRYPOINT',
    apply: (text) => {
      if (DOCKER_USER_PATTERN.test(text)) {
        return text;
      }
      const lines = text.split(/\r?\n/);
      let insertIdx = -1;
      for (let i = lines.length - 1; i >= 0; i--) {
        if (/^\s*(?:CMD|ENTRYPOINT)\b/i.test(lines[i] ?? '')) {
          insertIdx = i;
          break;
        }
      }
      if (insertIdx === -1) {
        const suffix = text.endsWith('\n') || text.length === 0 ? '' : '\n';
        return `${text}${suffix}USER node\n`;
      }
      lines.splice(insertIdx, 0, 'USER node');
      return lines.join('\n');
    },
  };
}

/** Checks `.gitignore` to ensure `.env` files are excluded from git commits. */
export function scanGitignore(
  file: ScannedFile,
  content: string
): SecurityFinding[] {
  if (ENV_IGNORE_PATTERN.test(content)) {
    return [];
  }

  return [
    {
      ruleId: 'GIT001',
      title: '.gitignore Does Not Exclude .env Files',
      severity: 'high',
      category: 'git',
      filePath: file.relativePath,
      line: 1,
      column: 1,
      snippet: '.gitignore (missing .env rule)',
      message: '.gitignore does not exclude .env files from version control.',
      recommendation: 'Add .env and .env*.local entries to .gitignore.',
      fixExample: `.env\n.env*.local`,
      autoFix: {
        description: 'Append .env and .env*.local rules to .gitignore',
        apply: (text) => {
          if (ENV_IGNORE_PATTERN.test(text)) {
            return text;
          }
          const suffix = text.endsWith('\n') || text.length === 0 ? '' : '\n';
          return `${text}${suffix}\n# Environment secrets\n.env\n.env*.local\n`;
        },
      },
    },
  ];
}

/** Checks Dockerfiles to ensure production Node.js containers do not run as root. */
export function scanDockerfile(
  file: ScannedFile,
  content: string
): SecurityFinding[] {
  const userLines = content
    .split(/\r?\n/)
    .map((line, idx) => ({ line: line.trim(), num: idx + 1 }))
    .filter((entry) => /^USER\s+/i.test(entry.line));

  const lastUser = userLines[userLines.length - 1];
  if (!lastUser) {
    return [
      {
        ruleId: 'DOCKER001',
        title: 'Dockerfile Runs Container as Root User',
        severity: 'medium',
        category: 'container',
        filePath: file.relativePath,
        line: 1,
        column: 1,
        snippet: 'Dockerfile (missing USER instruction)',
        message:
          'Dockerfile does not switch to a non-root USER (defaults to UID 0 root).',
        recommendation:
          'Add `USER node` (available on official node Docker images) before CMD/ENTRYPOINT.',
        fixExample: `USER node\nCMD ["node", "dist/index.js"]`,
        autoFix: buildDockerfileUserAutoFix(content),
      },
    ];
  }

  if (/^USER\s+(?:root|0)(?:\s|$)/i.test(lastUser.line)) {
    return [
      {
        ruleId: 'DOCKER001',
        title: 'Dockerfile Runs Container as Root User',
        severity: 'medium',
        category: 'container',
        filePath: file.relativePath,
        line: lastUser.num,
        column: 1,
        snippet: lastUser.line,
        message: 'Final USER instruction in Dockerfile sets root.',
        recommendation: 'Switch the final USER to a non-root user such as `USER node`.',
        fixExample: `USER node`,
      },
    ];
  }

  return [];
}

/** Audits `.env*` files for live secrets, weak default credentials, and TLS bypasses. */
export function scanEnvFile(
  file: ScannedFile,
  content: string
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }

    const normalized = trimmed.startsWith('export ')
      ? trimmed.slice('export '.length).trim()
      : trimmed;
    const eqIdx = normalized.indexOf('=');
    if (eqIdx <= 0) {
      continue;
    }

    const key = normalized.slice(0, eqIdx).trim();
    const rawVal = normalized.slice(eqIdx + 1);
    const val = stripSurroundingQuotes(rawVal);
    const lineNum = i + 1;

    if (key === 'NODE_TLS_REJECT_UNAUTHORIZED' && val === '0') {
      findings.push({
        ruleId: 'ENV001',
        title: 'Insecure .env Secret or TLS Bypass Configuration',
        severity: 'high',
        category: 'secrets',
        filePath: file.relativePath,
        line: lineNum,
        column: 1,
        snippet: trimmed,
        message:
          'NODE_TLS_REJECT_UNAUTHORIZED=0 in .env disables HTTPS certificate validation globally.',
        recommendation:
          'Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and configure NODE_EXTRA_CA_CERTS instead.',
        fixExample: `NODE_EXTRA_CA_CERTS=/etc/ssl/certs/internal-ca.pem`,
      });
      continue;
    }

    const matchedSecret = SECRET_PATTERNS.find((pattern) =>
      pattern.regex.test(val)
    );
    if (matchedSecret) {
      findings.push({
        ruleId: 'ENV001',
        title: 'Insecure .env Secret or TLS Bypass Configuration',
        severity: 'high',
        category: 'secrets',
        filePath: file.relativePath,
        line: lineNum,
        column: 1,
        snippet: maskEnvValue(key, val),
        message: `Live ${matchedSecret.label} detected in ${file.relativePath} (${key}).`,
        recommendation:
          'Ensure this .env file is never committed, rotate production credentials, and prefer a secret manager.',
        fixExample: `# Keep production credentials in Vault / AWS Secrets Manager\n${key}=`,
      });
      continue;
    }

    if (SENSITIVE_ENV_KEY_PATTERN.test(key) && WEAK_SECRET_VALUE_PATTERN.test(val)) {
      findings.push({
        ruleId: 'ENV001',
        title: 'Insecure .env Secret or TLS Bypass Configuration',
        severity: 'high',
        category: 'secrets',
        filePath: file.relativePath,
        line: lineNum,
        column: 1,
        snippet: `${key}=***`,
        message: `Sensitive variable ${key} uses a weak placeholder secret.`,
        recommendation:
          'Generate a high-entropy cryptographic secret (>= 32 bytes) via `openssl rand -hex 32`.',
        fixExample: `${key}=$(openssl rand -hex 32)`,
      });
    }
  }

  return findings;
}
