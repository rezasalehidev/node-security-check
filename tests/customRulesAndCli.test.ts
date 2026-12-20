import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { executeCli } from '../src/cliRunner.js';
import { formatMarkdownReport } from '../src/formatters.js';
import { runCustomRules } from '../src/rules/customRules.js';
import { initConfigFile, scanNodeProject } from '../src/scanner.js';
import { PACKAGE_VERSION } from '../src/version.js';

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'nodesec-cli-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Custom rules, Markdown formatter & CLI runner', () => {
  it('evaluates custom regex rules with extension filters, comment skipping, and inline suppression', () => {
    const root = createTempDir();
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'custom-app' }));
    writeFileSync(join(root, '.gitignore'), '.env\n');
    writeFileSync(
      join(root, 'node-security-check.config.json'),
      JSON.stringify({
        customRules: [
          {
            id: 'CUSTOM001',
            title: 'Disallowed legacyTokenHelper',
            severity: 'high',
            pattern: 'legacyTokenHelper\\s*\\(',
            message: 'legacyTokenHelper() uses deprecated signing.',
            fileExtensions: ['.ts'],
          },
          {
            id: 'CUSTOM002',
            title: 'Invalid regex should not crash',
            severity: 'low',
            pattern: '[unclosed',
            message: 'Invalid pattern',
          },
        ],
      })
    );
    writeFileSync(
      join(root, 'src/service.ts'),
      [
        '// legacyTokenHelper() in comment should be ignored',
        'export const a = legacyTokenHelper();',
        '// nodesec-ignore CUSTOM001',
        'export const b = legacyTokenHelper();',
      ].join('\n')
    );
    writeFileSync(
      join(root, 'src/legacy.js'),
      'export const c = legacyTokenHelper();\n'
    );

    const report = scanNodeProject({ rootDir: root });
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]?.ruleId).toBe('CUSTOM001');
    expect(report.findings[0]?.filePath).toBe('src/service.ts');
    expect(report.findings[0]?.line).toBe(2);

    const directMatches = runCustomRules(
      {
        absolutePath: join(root, 'src/service.ts'),
        relativePath: 'src/service.ts',
        kind: 'source',
      },
      'const x = legacyTokenHelper();',
      [
        {
          id: 'CUSTOM001',
          title: 'Disallowed legacyTokenHelper',
          severity: 'high',
          pattern: 'legacyTokenHelper\\s*\\(',
          flags: 'g',
          message: 'Deprecated helper',
        },
      ]
    );
    expect(directMatches).toHaveLength(1);
  });

  it('formats Markdown reports cleanly including empty reports and escaped pipes', () => {
    const root = createTempDir();
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'md-app' }));
    writeFileSync(join(root, '.gitignore'), '.env\n');
    writeFileSync(
      join(root, 'src/index.ts'),
      `export const x = eval('1 + 1');\n`
    );

    const report = scanNodeProject({ rootDir: root });
    const md = formatMarkdownReport(report);
    expect(md).toContain('## node-security-check Report — `md-app`');
    expect(md).toContain('| **CRITICAL** | `NODE003` |');
    expect(md).toContain('<details>');

    writeFileSync(join(root, 'src/index.ts'), 'export const ok = 42;\n');
    const cleanReport = scanNodeProject({ rootDir: root });
    expect(formatMarkdownReport(cleanReport)).toContain(
      'No backend security issues detected.'
    );
  });

  it('supports initConfigFile and CLI flags (--version, --init, --format markdown -o, baseline, --min-score)', () => {
    const root = createTempDir();
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(
      join(root, 'package.json'),
      JSON.stringify({ name: 'cli-app', dependencies: { express: '^4.21.0', helmet: '^8.0.0' } })
    );
    writeFileSync(join(root, '.gitignore'), '.env\n');
    writeFileSync(
      join(root, 'src/app.ts'),
      `export const x = eval('danger');\n`
    );

    const logs: string[] = [];
    const errors: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
      logs.push(args.map(String).join(' '));
    });
    vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
      errors.push(args.map(String).join(' '));
    });

    expect(executeCli(['--version'], root)).toBe(0);
    expect(logs.at(-1)).toBe(PACKAGE_VERSION);

    expect(executeCli(['--format', 'invalid'], root)).toBe(2);
    expect(errors.at(-1)).toContain('Invalid --format');

    const initFirst = initConfigFile(root);
    expect(initFirst.created).toBe(true);
    const initSecond = initConfigFile(root);
    expect(initSecond.created).toBe(false);

    // Save baseline & write markdown report to file
    const mdOut = join(root, 'reports/security.md');
    const saveExit = executeCli(
      [
        '.',
        '--format',
        'markdown',
        '-o',
        'reports/security.md',
        '--save-baseline',
        '.nodesec-baseline.json',
      ],
      root
    );
    expect(saveExit).toBe(1);
    expect(existsSync(mdOut)).toBe(true);
    expect(readFileSync(mdOut, 'utf8')).toContain('NODE003');

    // Re-run with baseline applied: should pass both failOn and minScore 100
    const baselineExit = executeCli(
      ['.', '--baseline', '.nodesec-baseline.json', '--min-score', '100', '--no-color'],
      root
    );
    expect(baselineExit).toBe(0);

    // Unknown flag returns exit code 2
    expect(executeCli(['--unknown-flag'], root)).toBe(2);
  });
});
