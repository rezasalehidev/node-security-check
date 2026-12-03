import type { ScannedFile, SecurityFinding } from '../types.js';

const ENV_IGNORE_PATTERN = /^\s*\.env(\*|\.\*)?(\s|$)/m;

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
