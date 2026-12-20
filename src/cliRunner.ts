import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { saveBaseline } from './baseline.js';
import { applyFixes } from './fixer.js';
import {
  formatJsonReport,
  formatMarkdownReport,
  formatPrettyReport,
  formatSarifReport,
} from './formatters.js';
import { RULE_DEFINITIONS } from './rules/catalog.js';
import {
  evaluateScanPolicy,
  initConfigFile,
  loadNodeSecurityConfig,
  scanNodeProject,
} from './scanner.js';
import type { FailThreshold, OutputFormat, ScanReport } from './types.js';
import { PACKAGE_VERSION } from './version.js';

const DEFAULT_BASELINE_FILE = '.nodesec-baseline.json';
const VALID_FORMATS = new Set<OutputFormat>(['pretty', 'json', 'sarif', 'markdown']);
const VALID_THRESHOLDS = new Set<FailThreshold>([
  'critical',
  'high',
  'medium',
  'low',
  'none',
]);

export interface ParsedCliArgs {
  targetDir: string;
  format: OutputFormat;
  failOn?: FailThreshold;
  minScore?: number;
  fix: boolean;
  dryRun: boolean;
  ignoreRules: string[];
  onlyRules: string[];
  configPath?: string;
  baselinePath?: string;
  saveBaselinePath?: string;
  outputPath?: string;
  initConfig: boolean;
  listRules: boolean;
  version: boolean;
  help: boolean;
  noColor: boolean;
  error?: string;
}

const HELP_TEXT = `
node-security-check v${PACKAGE_VERSION} — Backend security auditor for Node.js, Express, Fastify, Hono & NestJS

Usage:
  node-security-check [dir] [options]
  nodesec [dir] [options]

Options:
  --format <pretty|json|sarif|markdown>
                                 Output format (default: pretty)
  -o, --output <path>            Write formatted report to a file
  --fail-on <critical|high|medium|low|none>
                                 Exit with code 1 when findings >= threshold (default: high)
  --min-score <0-100>            Exit with code 1 when Security Score < threshold
  --fix                          Apply safe automatic fixes
  --dry-run                      Preview auto-fixes without writing files
  --baseline <path>              Suppress findings already recorded in a baseline file
  --save-baseline [path]         Save current findings as a baseline (default: .nodesec-baseline.json)
  --ignore <rule1,rule2>         Comma-separated rule IDs to skip
  --only <rule1,rule2>           Comma-separated rule IDs to run exclusively
  --config <path>                Custom config JSON path
  --init                         Create a starter node-security-check.config.json
  --rules                        List all built-in security rules
  --no-color                     Disable ANSI colors in terminal output
  -v, --version                  Print package version
  -h, --help                     Show this help message
`.trim();

function splitList(raw?: string): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

/** Parses CLI arguments into structured options. */
export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const result: ParsedCliArgs = {
    targetDir: '.',
    format: 'pretty',
    fix: false,
    dryRun: false,
    ignoreRules: [],
    onlyRules: [],
    initConfig: false,
    listRules: false,
    version: false,
    help: false,
    noColor: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) continue;

    if (arg === '-h' || arg === '--help') {
      result.help = true;
    } else if (arg === '-v' || arg === '--version') {
      result.version = true;
    } else if (arg === '--init') {
      result.initConfig = true;
    } else if (arg === '--rules') {
      result.listRules = true;
    } else if (arg === '--fix') {
      result.fix = true;
    } else if (arg === '--dry-run') {
      result.dryRun = true;
    } else if (arg === '--no-color') {
      result.noColor = true;
    } else if (arg === '--format') {
      const next = argv[++i];
      if (!next || !VALID_FORMATS.has(next as OutputFormat)) {
        result.error = `Invalid --format value "${next ?? ''}". Expected pretty, json, sarif, or markdown.`;
        return result;
      }
      result.format = next as OutputFormat;
    } else if (arg === '--fail-on') {
      const next = argv[++i];
      if (!next || !VALID_THRESHOLDS.has(next as FailThreshold)) {
        result.error = `Invalid --fail-on value "${next ?? ''}". Expected critical, high, medium, low, or none.`;
        return result;
      }
      result.failOn = next as FailThreshold;
    } else if (arg === '--min-score') {
      const rawScore = argv[++i];
      const parsedScore = Number(rawScore);
      if (
        !rawScore ||
        !Number.isFinite(parsedScore) ||
        parsedScore < 0 ||
        parsedScore > 100
      ) {
        result.error = `Invalid --min-score value "${rawScore ?? ''}". Expected a number between 0 and 100.`;
        return result;
      }
      result.minScore = parsedScore;
    } else if (arg === '--ignore') {
      result.ignoreRules.push(...splitList(argv[++i]));
    } else if (arg === '--only') {
      result.onlyRules.push(...splitList(argv[++i]));
    } else if (arg === '--config') {
      result.configPath = argv[++i];
    } else if (arg === '--baseline') {
      result.baselinePath = argv[++i];
    } else if (arg === '--save-baseline') {
      const peek = argv[i + 1];
      if (peek && !peek.startsWith('-')) {
        result.saveBaselinePath = argv[++i];
      } else {
        result.saveBaselinePath = DEFAULT_BASELINE_FILE;
      }
    } else if (arg === '-o' || arg === '--output') {
      const next = argv[++i];
      if (!next) {
        result.error = 'Missing file path after --output.';
        return result;
      }
      result.outputPath = next;
    } else if (!arg.startsWith('-')) {
      result.targetDir = arg;
    } else {
      result.error = `Unknown option: ${arg}. Run with --help to see supported options.`;
      return result;
    }
  }

  return result;
}

function printRulesCatalog(): void {
  console.log('\nBuilt-in Node.js Security Rules:\n');
  for (const rule of RULE_DEFINITIONS) {
    console.log(
      `  ${rule.id.padEnd(10)} [${rule.severity.toUpperCase().padEnd(8)}] ${rule.title}`
    );
    console.log(`             ${rule.description}`);
  }
  console.log('');
}

function renderReport(
  report: ScanReport,
  format: OutputFormat,
  useColor: boolean
): string {
  switch (format) {
    case 'json':
      return formatJsonReport(report);
    case 'sarif':
      return formatSarifReport(report);
    case 'markdown':
      return formatMarkdownReport(report);
    case 'pretty':
      return formatPrettyReport(report, useColor);
  }
}

/** Runs the CLI pipeline and returns the exit code. */
export function executeCli(
  argv: readonly string[],
  cwd: string = process.cwd()
): number {
  const args = parseCliArgs(argv);

  if (args.error) {
    console.error(`Error: ${args.error}`);
    return 2;
  }

  if (args.version) {
    console.log(PACKAGE_VERSION);
    return 0;
  }

  if (args.help) {
    console.log(HELP_TEXT);
    return 0;
  }

  if (args.listRules) {
    printRulesCatalog();
    return 0;
  }

  const rootDir = resolve(cwd, args.targetDir);

  if (args.initConfig) {
    const initResult = initConfigFile(rootDir);
    if (initResult.created) {
      console.log(`Created ${initResult.filePath}`);
    } else {
      console.log(`Config already exists at ${initResult.filePath}`);
    }
    return 0;
  }

  const config = loadNodeSecurityConfig(rootDir, args.configPath);
  const failOn: FailThreshold = args.failOn ?? config.failOn ?? 'high';
  const minScore = args.minScore ?? config.minScore;

  let report: ScanReport;
  try {
    report = scanNodeProject({
      rootDir,
      ignoreRules: args.ignoreRules,
      onlyRules: args.onlyRules,
      configPath: args.configPath,
      baselinePath: args.baselinePath,
    });
  } catch (err) {
    console.error(
      `Error: ${err instanceof Error ? err.message : String(err)}`
    );
    return 2;
  }

  if (args.fix || args.dryRun) {
    const fixResult = applyFixes({
      rootDir,
      findings: report.findings,
      dryRun: args.dryRun,
    });

    if (args.format === 'pretty' && !args.outputPath) {
      const prefix = args.dryRun ? '[Dry Run] Would apply' : 'Applied';
      console.log(
        `\n${prefix} ${fixResult.appliedCount} fix(es) across ${fixResult.fixedFiles.length} file(s).`
      );
    }

    if (args.fix && fixResult.appliedCount > 0) {
      report = scanNodeProject({
        rootDir,
        ignoreRules: args.ignoreRules,
        onlyRules: args.onlyRules,
        configPath: args.configPath,
        baselinePath: args.baselinePath,
      });
    }
  }

  if (args.saveBaselinePath) {
    const targetBaselinePath = resolve(rootDir, args.saveBaselinePath);
    const saved = saveBaseline(targetBaselinePath, report);
    if (args.format === 'pretty' && !args.outputPath) {
      console.log(
        `Saved baseline with ${saved.entries.length} finding(s) to ${targetBaselinePath}`
      );
    }
  }

  const writeToFile = Boolean(args.outputPath);
  const useColor = !writeToFile && !args.noColor && Boolean(process.stdout.isTTY);
  const rendered = renderReport(report, args.format, useColor);

  if (args.outputPath) {
    const resolvedOut = resolve(cwd, args.outputPath);
    mkdirSync(dirname(resolvedOut), { recursive: true });
    writeFileSync(resolvedOut, `${rendered}\n`, 'utf8');
  } else {
    console.log(rendered);
  }

  const policy = evaluateScanPolicy(report, { failOn, minScore });
  if (!policy.passed) {
    if (args.format === 'pretty' && policy.failedMinScore && !args.outputPath) {
      for (const reason of policy.reasons) {
        console.error(`Policy failed: ${reason}`);
      }
    }
    return 1;
  }

  return 0;
}
