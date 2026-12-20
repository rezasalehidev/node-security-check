import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  computeFindingFingerprint,
  createBaseline,
  filterFindingsByBaseline,
  loadBaseline,
  saveBaseline,
} from '../src/baseline.js';
import { evaluateScanPolicy, scanNodeProject } from '../src/scanner.js';

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'nodesec-baseline-'));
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

describe('Security baseline and policy evaluation', () => {
  it('generates line-shift resilient fingerprints and filters baselined findings', () => {
    const fp1 = computeFindingFingerprint({
      ruleId: 'NODE001',
      filePath: 'src/users.ts',
      snippet: '  await db.query(`SELECT * FROM users WHERE id = ${id}`);  ',
    });
    const fp2 = computeFindingFingerprint({
      ruleId: 'NODE001',
      filePath: 'src/users.ts',
      snippet: 'await   db.query(`SELECT * FROM users WHERE id = ${id}`);',
    });
    const fpSecondOccurrence = computeFindingFingerprint(
      {
        ruleId: 'NODE001',
        filePath: 'src/users.ts',
        snippet: 'await db.query(`SELECT * FROM users WHERE id = ${id}`);',
      },
      1
    );

    expect(fp1).toBe(fp2);
    expect(fpSecondOccurrence).not.toBe(fp1);
  });

  it('saves, loads, and applies baselines across shifted lines while catching new findings', () => {
    const root = createTempDir();
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(
      join(root, 'package.json'),
      JSON.stringify({ name: 'api', dependencies: { express: '^4.21.0', helmet: '^8.0.0' } })
    );
    writeFileSync(join(root, '.gitignore'), '.env\n');
    writeFileSync(
      join(root, 'src/db.ts'),
      `export async function getUser(id: string) {\n  return db.query(\`SELECT * FROM users WHERE id = \${id}\`);\n}\n`
    );

    const initialReport = scanNodeProject({ rootDir: root });
    expect(initialReport.findings).toHaveLength(1);

    const baselinePath = join(root, '.nodesec-baseline.json');
    const saved = saveBaseline(baselinePath, initialReport);
    expect(saved.entries).toHaveLength(1);

    const loaded = loadBaseline(baselinePath);
    expect(loaded.version).toBe(1);

    // Shift lines down and add a second unrelated finding
    writeFileSync(
      join(root, 'src/db.ts'),
      `// Added header comment\n// Another line\nexport async function getUser(id: string) {\n  return db.query(\`SELECT * FROM users WHERE id = \${id}\`);\n}\nexport const runExpr = (s: string) => eval(s);\n`
    );

    const afterShift = scanNodeProject({
      rootDir: root,
      baselinePath: '.nodesec-baseline.json',
    });
    expect(afterShift.summary.baselinedCount).toBe(1);
    expect(afterShift.findings).toHaveLength(1);
    expect(afterShift.findings[0]?.ruleId).toBe('NODE003');

    const emptyFilter = filterFindingsByBaseline(
      initialReport.findings,
      createBaseline(initialReport)
    );
    expect(emptyFilter.findings).toHaveLength(0);
    expect(emptyFilter.baselinedCount).toBe(1);
  });

  it('throws clear errors for missing or malformed baseline files', () => {
    const root = createTempDir();
    expect(() => loadBaseline(join(root, 'missing.json'))).toThrow(/not found/i);

    const badPath = join(root, 'bad.json');
    writeFileSync(badPath, JSON.stringify({ version: 99 }));
    expect(() => loadBaseline(badPath)).toThrow(/invalid baseline/i);
  });

  it('evaluates both failOn threshold and minScore policy gates', () => {
    const root = createTempDir();
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'api' }));
    writeFileSync(join(root, '.gitignore'), '.env\n');
    writeFileSync(
      join(root, 'src/net.ts'),
      `export const url = 'http://insecure.internal.example.org/api';\n`
    );

    const report = scanNodeProject({ rootDir: root });
    expect(report.summary.score).toBe(96);

    const passPolicy = evaluateScanPolicy(report, {
      failOn: 'high',
      minScore: 96,
    });
    expect(passPolicy.passed).toBe(true);

    const failScore = evaluateScanPolicy(report, {
      failOn: 'none',
      minScore: 98,
    });
    expect(failScore.passed).toBe(false);
    expect(failScore.failedMinScore).toBe(true);
    expect(failScore.failedThreshold).toBe(false);
  });
});
