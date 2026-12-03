import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseSourceAst } from './astUtils.js';
import { detectNodeProject } from './detector.js';
import { runAuthAndHttpRules } from './rules/astAuthAndHttp.js';
import { runInjectionAndFsRules } from './rules/astInjectionAndFs.js';
import { runSecretsAndNetworkRules } from './rules/astSecretsAndNet.js';
import { scanDockerfile, scanGitignore } from './rules/configAndDocker.js';
import { isFindingSuppressed } from './suppressions.js';
import type {
  FailThreshold,
  NodeProjectProfile,
  NodeSecurityConfig,
  ScanOptions,
  ScannedFile,
  ScanReport,
  ScanSummary,
  SecurityFinding,
  Severity,
} from './types.js';
import { discoverProjectFiles } from './walker.js';

const DEFAULT_CONFIG_FILENAMES = [
  'node-security-check.config.json',
  '.nodesecrc.json',
] as const;

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const SEVERITY_PENALTY: Record<Severity, number> = {
  critical: 20,
  high: 10,
  medium: 4,
  low: 1,
};

/** Loads optional JSON config from disk if present. */
export function loadNodeSecurityConfig(
  rootDir: string,
  explicitPath?: string
): NodeSecurityConfig {
  const candidates = explicitPath
    ? [resolve(rootDir, explicitPath)]
    : DEFAULT_CONFIG_FILENAMES.map((name) => join(rootDir, name));

  for (const candidate of candidates) {
    if (!existsSync(candidate)) {
      continue;
    }
    try {
      return JSON.parse(readFileSync(candidate, 'utf8')) as NodeSecurityConfig;
    } catch {
      return {};
    }
  }

  return {};
}

function scanSingleFile(
  file: ScannedFile,
  profile: NodeProjectProfile
): SecurityFinding[] {
  let content: string;
  try {
    content = readFileSync(file.absolutePath, 'utf8');
  } catch {
    return [];
  }

  let rawFindings: SecurityFinding[] = [];
  if (file.kind === 'source') {
    const sourceFile = parseSourceAst(file.absolutePath, content);
    const ctx = { file, content, sourceFile, profile };
    rawFindings = [
      ...runInjectionAndFsRules(ctx),
      ...runAuthAndHttpRules(ctx),
      ...runSecretsAndNetworkRules(ctx),
    ];
  } else if (file.kind === 'gitignore') {
    rawFindings = scanGitignore(file, content);
  } else if (file.kind === 'dockerfile') {
    rawFindings = scanDockerfile(file, content);
  }

  const lines = content.split(/\r?\n/);
  return rawFindings.filter(
    (finding) => !isFindingSuppressed(lines, finding.line, finding.ruleId)
  );
}

function computeGrade(score: number): ScanSummary['grade'] {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

function buildSummary(
  findings: readonly SecurityFinding[],
  filesScanned: number,
  durationMs: number
): ScanSummary {
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let fixable = 0;
  let penalty = 0;

  for (const finding of findings) {
    if (finding.severity === 'critical') critical++;
    if (finding.severity === 'high') high++;
    if (finding.severity === 'medium') medium++;
    if (finding.severity === 'low') low++;
    if (finding.autoFix) fixable++;
    penalty += SEVERITY_PENALTY[finding.severity];
  }

  const score = Math.max(0, 100 - penalty);
  return {
    total: findings.length,
    critical,
    high,
    medium,
    low,
    fixable,
    score,
    grade: computeGrade(score),
    filesScanned,
    durationMs,
  };
}

/** Returns true when any finding meets or exceeds `threshold`. */
export function exceedsFailThreshold(
  findings: readonly SecurityFinding[],
  threshold: FailThreshold
): boolean {
  if (threshold === 'none') {
    return false;
  }
  const minWeight = SEVERITY_ORDER[threshold];
  return findings.some((f) => SEVERITY_ORDER[f.severity] >= minWeight);
}

/** Scans a Node.js backend repository for vulnerabilities and returns a scored report. */
export function scanNodeProject(options: ScanOptions): ScanReport {
  const startedAt = Date.now();
  const rootDir = resolve(options.rootDir);
  const fileConfig = loadNodeSecurityConfig(rootDir, options.configPath);

  const ignoreRules = new Set(
    [...(fileConfig.ignoreRules ?? []), ...(options.ignoreRules ?? [])].map(
      (id) => id.toUpperCase()
    )
  );
  const onlyRules = options.onlyRules?.length
    ? new Set(options.onlyRules.map((id) => id.toUpperCase()))
    : null;

  const ignorePaths = [
    ...(fileConfig.ignorePaths ?? []),
    ...(options.ignorePaths ?? []),
  ];

  const profile = detectNodeProject(rootDir);
  const files = discoverProjectFiles(rootDir, ignorePaths);

  const allFindings: SecurityFinding[] = [];
  for (const file of files) {
    const fileFindings = scanSingleFile(file, profile);
    for (const finding of fileFindings) {
      const normalizedId = finding.ruleId.toUpperCase();
      if (ignoreRules.has(normalizedId)) {
        continue;
      }
      if (onlyRules && !onlyRules.has(normalizedId)) {
        continue;
      }
      allFindings.push(finding);
    }
  }

  allFindings.sort((a, b) => {
    const severityDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (severityDiff !== 0) {
      return severityDiff;
    }
    const pathDiff = a.filePath.localeCompare(b.filePath);
    if (pathDiff !== 0) {
      return pathDiff;
    }
    return a.line - b.line;
  });

  const durationMs = Date.now() - startedAt;
  return {
    profile,
    findings: allFindings,
    summary: buildSummary(allFindings, files.length, durationMs),
  };
}
