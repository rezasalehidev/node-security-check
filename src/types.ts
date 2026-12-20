import type * as ts from 'typescript';

/** Severity levels ordered from highest to lowest impact. */
export type Severity = 'critical' | 'high' | 'medium' | 'low';

/** Security rule categories for Node.js backends. */
export type RuleCategory =
  | 'injection'
  | 'ssrf'
  | 'filesystem'
  | 'auth-crypto'
  | 'http-security'
  | 'secrets'
  | 'container'
  | 'git';

/** Detected Node.js backend frameworks. */
export type NodeFramework =
  | 'express'
  | 'fastify'
  | 'hono'
  | 'nestjs'
  | 'koa'
  | 'node';

/** Supported CLI output formats. */
export type OutputFormat = 'pretty' | 'json' | 'sarif' | 'markdown';

/** Fail threshold for CI exit codes. */
export type FailThreshold = Severity | 'none';

/** Deterministic auto-fix callback. */
export interface AutoFix {
  description: string;
  apply: (content: string) => string;
}

/** A single backend security finding. */
export interface SecurityFinding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: RuleCategory;
  filePath: string;
  line: number;
  column: number;
  snippet: string;
  message: string;
  recommendation: string;
  fixExample: string;
  autoFix?: AutoFix;
}

/** Metadata describing a registered rule. */
export interface RuleDefinition {
  id: string;
  title: string;
  severity: Severity;
  category: RuleCategory;
  description: string;
}

/** Detected Node.js project metadata. */
export interface NodeProjectProfile {
  rootDir: string;
  packageName: string | null;
  frameworks: NodeFramework[];
  hasHelmet: boolean;
  hasRateLimit: boolean;
}

/** Discovered project file categorized for scanning. */
export interface ScannedFile {
  absolutePath: string;
  relativePath: string;
  kind: 'source' | 'gitignore' | 'dockerfile' | 'env';
}

/** Shared context passed to TypeScript AST rules. */
export interface SourceRuleContext {
  file: ScannedFile;
  content: string;
  sourceFile: ts.SourceFile;
  profile: NodeProjectProfile;
}

/** User-defined pattern rule declared in config or programmatic options. */
export interface CustomRuleConfig {
  id: string;
  title: string;
  severity: Severity;
  category?: RuleCategory;
  pattern: string;
  flags?: string;
  message: string;
  recommendation?: string;
  fixExample?: string;
  fileExtensions?: string[];
}

/** Optional config file (`node-security-check.config.json` / `.nodesecrc.json`). */
export interface NodeSecurityConfig {
  ignoreRules?: string[];
  ignorePaths?: string[];
  failOn?: FailThreshold;
  minScore?: number;
  baseline?: string;
  customRules?: CustomRuleConfig[];
}

/** Options accepted by `scanNodeProject`. */
export interface ScanOptions {
  rootDir: string;
  ignoreRules?: string[];
  ignorePaths?: string[];
  onlyRules?: string[];
  configPath?: string;
  baselinePath?: string;
  baseline?: SecurityBaseline;
  customRules?: CustomRuleConfig[];
}

/** A single baselined finding entry identified by a deterministic fingerprint. */
export interface BaselineEntry {
  fingerprint: string;
  ruleId: string;
  filePath: string;
  severity: Severity;
  snippet: string;
}

/** Persisted security baseline file format. */
export interface SecurityBaseline {
  version: 1;
  generatedAt: string;
  entries: BaselineEntry[];
}

/** Policy gate evaluation parameters. */
export interface ScanPolicyOptions {
  failOn?: FailThreshold;
  minScore?: number;
}

/** Result of evaluating a scan report against CI policy gates. */
export interface PolicyEvaluationResult {
  passed: boolean;
  failedThreshold: boolean;
  failedMinScore: boolean;
  reasons: string[];
}

/** Result returned by `initConfigFile`. */
export interface InitConfigResult {
  created: boolean;
  filePath: string;
}

/** Summary metrics and score for a scan run. */
export interface ScanSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  fixable: number;
  baselinedCount?: number;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  filesScanned: number;
  durationMs: number;
}

/** Complete report returned by `scanNodeProject`. */
export interface ScanReport {
  profile: NodeProjectProfile;
  findings: SecurityFinding[];
  summary: ScanSummary;
}

/** Result returned by `applyFixes`. */
export interface FixResult {
  fixedFiles: string[];
  appliedCount: number;
}
