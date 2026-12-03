import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { FixResult, SecurityFinding } from './types.js';

export interface ApplyFixesOptions {
  rootDir: string;
  findings: readonly SecurityFinding[];
  dryRun?: boolean;
}

/** Applies deterministic auto-fixes from scan findings grouped by file. */
export function applyFixes(options: ApplyFixesOptions): FixResult {
  const { rootDir, findings, dryRun = false } = options;
  const grouped = new Map<string, SecurityFinding[]>();

  for (const finding of findings) {
    if (!finding.autoFix) {
      continue;
    }
    const list = grouped.get(finding.filePath) ?? [];
    list.push(finding);
    grouped.set(finding.filePath, list);
  }

  const fixedFiles: string[] = [];
  let appliedCount = 0;

  for (const [relativePath, fileFindings] of grouped) {
    const fullPath = resolve(rootDir, relativePath);
    let original: string;
    try {
      original = readFileSync(fullPath, 'utf8');
    } catch {
      continue;
    }

    let nextContent = original;
    let fileApplied = 0;

    for (const finding of fileFindings) {
      if (!finding.autoFix) {
        continue;
      }
      const updated = finding.autoFix.apply(nextContent);
      if (updated !== nextContent) {
        nextContent = updated;
        fileApplied++;
      }
    }

    if (fileApplied > 0 && nextContent !== original) {
      if (!dryRun) {
        writeFileSync(fullPath, nextContent, 'utf8');
      }
      fixedFiles.push(relativePath);
      appliedCount += fileApplied;
    }
  }

  return { fixedFiles, appliedCount };
}
