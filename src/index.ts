export { detectNodeProject } from './detector.js';
export { applyFixes } from './fixer.js';
export type { ApplyFixesOptions } from './fixer.js';
export {
  formatJsonReport,
  formatPrettyReport,
  formatSarifReport,
} from './formatters.js';
export { RULE_DEFINITIONS, RULE_MAP } from './rules/catalog.js';
export {
  exceedsFailThreshold,
  loadNodeSecurityConfig,
  scanNodeProject,
} from './scanner.js';
export { isFindingSuppressed } from './suppressions.js';
export type {
  AutoFix,
  FailThreshold,
  FixResult,
  NodeFramework,
  NodeProjectProfile,
  NodeSecurityConfig,
  OutputFormat,
  RuleCategory,
  RuleDefinition,
  ScannedFile,
  ScanOptions,
  ScanReport,
  ScanSummary,
  SecurityFinding,
  Severity,
} from './types.js';
export { discoverProjectFiles } from './walker.js';
