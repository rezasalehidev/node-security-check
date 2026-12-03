import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { applyFixes } from '../src/fixer.js';
import { formatJsonReport, formatSarifReport } from '../src/formatters.js';
import { exceedsFailThreshold, scanNodeProject } from '../src/scanner.js';

const tempDirs: string[] = [];

function createTempBackend(): string {
  const dir = mkdtempSync(join(tmpdir(), 'nodesec-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('scanNodeProject, applyFixes & formatters', () => {
  it('scans a Node.js backend, outputs JSON/SARIF, and applies safe fixes', () => {
    const root = createTempBackend();
    mkdirSync(join(root, 'src'), { recursive: true });

    writeFileSync(
      join(root, 'package.json'),
      JSON.stringify({
        name: 'backend-api',
        dependencies: { express: '^4.21.0', helmet: '^8.0.0' },
      })
    );
    writeFileSync(join(root, '.gitignore'), 'node_modules\n');
    writeFileSync(
      join(root, 'src/app.ts'),
      `const app = express();\napp.use(helmet());\n`
    );

    const initial = scanNodeProject({ rootDir: root });
    expect(initial.profile.frameworks).toContain('express');
    expect(initial.summary.total).toBe(1);
    expect(initial.findings[0]?.ruleId).toBe('GIT001');
    expect(exceedsFailThreshold(initial.findings, 'high')).toBe(true);

    const sarif = JSON.parse(formatSarifReport(initial)) as {
      version: string;
      runs: Array<{ results: unknown[] }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.results).toHaveLength(1);

    const json = JSON.parse(formatJsonReport(initial)) as {
      summary: { total: number };
    };
    expect(json.summary.total).toBe(1);

    const fixResult = applyFixes({ rootDir: root, findings: initial.findings });
    expect(fixResult.appliedCount).toBe(1);
    expect(readFileSync(join(root, '.gitignore'), 'utf8')).toContain('.env');

    const afterFix = scanNodeProject({ rootDir: root });
    expect(afterFix.summary.total).toBe(0);
    expect(afterFix.summary.score).toBe(100);
    expect(afterFix.summary.grade).toBe('A');
  });
});
