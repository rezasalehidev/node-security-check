import { resolve } from 'node:path';
import { applyFixes } from './fixer.js';
import {
  formatJsonReport,
  formatPrettyReport,
  formatSarifReport,
} from './formatters.js';
import { RULE_DEFINITIONS } from './rules/catalog.js';
import {
  exceedsFailThreshold,
  loadNodeSecurityConfig,
  scanNodeProject,
} from './scanner.js';
import type { FailThreshold, OutputFormat } from './types.js';

interface ParsedCliArgs {
  targetDir: string;
  format: OutputFormat;
  failOn?: FailThreshold;
  fix: boolean;
  dryRun: boolean;
  ignoreRules: string[];
  onlyRules: string[];
  configPath?: string;
  listRules: boolean;
  help: boolean;
  noColor: boolean;
}

const HELP_TEXT = `
node-security-check — Backend security auditor for Node.js, Express, Fastify, Hono & NestJS

Usage:
  node-security-check [dir] [options]
  nodesec [dir] [options]

Options:
  --format <pretty|json|sarif>   Output format (default: pretty)
  --fail-on <critical|high|medium|low|none>
                                 Exit with code 1 when findings >= threshold (default: high)
  --fix                          Apply safe automatic fixes
  --dry-run                      Preview auto-fixes without writing files
  --ignore <rule1,rule2>         Comma-separated rule IDs to skip
  --only <rule1,rule2>           Comma-separated rule IDs to run exclusively
  --config <path>                Custom config JSON path
  --rules                        List all built-in security rules
  --no-color                     Disable ANSI colors in terminal output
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

function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const result: ParsedCliArgs = {
    targetDir: '.',
    format: 'pretty',
    fix: false,
    dryRun: false,
    ignoreRules: [],
    onlyRules: [],
    listRules: false,
    help: false,
    noColor: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) continue;

    if (arg === '-h' || arg === '--help') {
      result.help = true;
    } else if (arg === '--rules') {
      result.listRules = true;
    } else if (arg === '--fix') {
      result.fix = true;
    } else if (arg === '--dry-run') {
      result.dryRun = true;
    } else if (arg === '--no-color') {
      result.noColor = true;
    } else if (arg === '--format') {
      const next = argv[++i] as OutputFormat | undefined;
      if (next === 'pretty' || next === 'json' || next === 'sarif') {
        result.format = next;
      }
    } else if (arg === '--fail-on') {
      const next = argv[++i] as FailThreshold | undefined;
      if (next) {
        result.failOn = next;
      }
    } else if (arg === '--ignore') {
      result.ignoreRules.push(...splitList(argv[++i]));
    } else if (arg === '--only') {
      result.onlyRules.push(...splitList(argv[++i]));
    } else if (arg === '--config') {
      result.configPath = argv[++i];
    } else if (!arg.startsWith('-')) {
      result.targetDir = arg;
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

function runCli(): void {
  const args = parseCliArgs(process.argv.slice(2));

  if (args.help) {
    console.log(HELP_TEXT);
    return;
  }

  if (args.listRules) {
    printRulesCatalog();
    return;
  }

  const rootDir = resolve(process.cwd(), args.targetDir);
  const config = loadNodeSecurityConfig(rootDir, args.configPath);
  const failThreshold: FailThreshold = args.failOn ?? config.failOn ?? 'high';

  let report = scanNodeProject({
    rootDir,
    ignoreRules: args.ignoreRules,
    onlyRules: args.onlyRules,
    configPath: args.configPath,
  });

  if (args.fix || args.dryRun) {
    const fixResult = applyFixes({
      rootDir,
      findings: report.findings,
      dryRun: args.dryRun,
    });

    if (args.format === 'pretty') {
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
      });
    }
  }

  const useColor = !args.noColor && Boolean(process.stdout.isTTY);

  if (args.format === 'json') {
    console.log(formatJsonReport(report));
  } else if (args.format === 'sarif') {
    console.log(formatSarifReport(report));
  } else {
    console.log(formatPrettyReport(report, useColor));
  }

  if (exceedsFailThreshold(report.findings, failThreshold)) {
    process.exitCode = 1;
  }
}

runCli();
