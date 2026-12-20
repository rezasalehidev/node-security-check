export {
  computeFindingFingerprint,
  createBaseline,
  filterFindingsByBaseline,
  loadBaseline,
  saveBaseline,
} from './baseline.js';
export { detectNodeProject } from './detector.js';
export { applyFixes } from './fixer.js';
export type { ApplyFixesOptions } from './fixer.js';
export {
  formatJsonReport,
  formatMarkdownReport,
  formatPrettyReport,
  formatSarifReport,
} from './formatters.js';
export { RULE_DEFINITIONS, RULE_MAP } from './rules/catalog.js';
export { runCustomRules } from './rules/customRules.js';
export {
  evaluateScanPolicy,
  exceedsFailThreshold,
  initConfigFile,
  loadNodeSecurityConfig,
  scanNodeProject,
} from './scanner.js';
export { isFindingSuppressed } from './suppressions.js';
export type {
  AutoFix,
  BaselineEntry,
  CustomRuleConfig,
  FailThreshold,
  FixResult,
  InitConfigResult,
  NodeFramework,
  NodeProjectProfile,
  NodeSecurityConfig,
  OutputFormat,
  PolicyEvaluationResult,
  RuleCategory,
  RuleDefinition,
  ScannedFile,
  ScanOptions,
  ScanPolicyOptions,
  ScanReport,
  ScanSummary,
  SecurityBaseline,
  SecurityFinding,
  Severity,
} from './types.js';
export { PACKAGE_VERSION } from './version.js';
export { discoverProjectFiles } from './walker.js';
