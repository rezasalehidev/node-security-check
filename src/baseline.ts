import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type {
  BaselineEntry,
  ScanReport,
  SecurityBaseline,
  SecurityFinding,
} from './types.js';

/** Computes a deterministic, line-shift-resilient fingerprint for a finding. */
export function computeFindingFingerprint(
  finding: Pick<SecurityFinding, 'ruleId' | 'filePath' | 'snippet'>,
  occurrenceIndex: number = 0
): string {
  const normalizedPath = finding.filePath.replace(/\\/g, '/');
  const normalizedSnippet = finding.snippet.trim().replace(/\s+/g, ' ');
  const payload = `${finding.ruleId}\0${normalizedPath}\0${normalizedSnippet}\0${occurrenceIndex}`;
  return createHash('sha256').update(payload).digest('hex').slice(0, 24);
}

function assignFingerprints(
  findings: readonly SecurityFinding[]
): Array<{ finding: SecurityFinding; fingerprint: string }> {
  const seenCounts = new Map<string, number>();
  return findings.map((finding) => {
    const key = `${finding.ruleId}\0${finding.filePath}\0${finding.snippet.trim().replace(/\s+/g, ' ')}`;
    const occurrence = seenCounts.get(key) ?? 0;
    seenCounts.set(key, occurrence + 1);
    return {
      finding,
      fingerprint: computeFindingFingerprint(finding, occurrence),
    };
  });
}

/** Builds a `SecurityBaseline` snapshot from a scan report. */
export function createBaseline(report: ScanReport): SecurityBaseline {
  const fingerprinted = assignFingerprints(report.findings);
  const entries: BaselineEntry[] = fingerprinted.map(({ finding, fingerprint }) => ({
    fingerprint,
    ruleId: finding.ruleId,
    filePath: finding.filePath,
    severity: finding.severity,
    snippet: finding.snippet,
  }));

  return {
    version: 1,
    generatedAt: new Date().toISOString(),
    entries,
  };
}

/** Writes a `SecurityBaseline` JSON file to disk and returns the saved object. */
export function saveBaseline(
  filePath: string,
  report: ScanReport
): SecurityBaseline {
  const baseline = createBaseline(report);
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, `${JSON.stringify(baseline, null, 2)}\n`, 'utf8');
  return baseline;
}

/** Loads and validates a `SecurityBaseline` file from disk. */
export function loadBaseline(filePath: string): SecurityBaseline {
  if (!existsSync(filePath)) {
    throw new Error(`Baseline file not found: ${filePath}`);
  }

  const parsed = JSON.parse(readFileSync(filePath, 'utf8')) as Partial<SecurityBaseline>;
  if (parsed.version !== 1 || !Array.isArray(parsed.entries)) {
    throw new Error(`Invalid baseline format in: ${filePath}`);
  }

  return {
    version: 1,
    generatedAt: typeof parsed.generatedAt === 'string' ? parsed.generatedAt : '',
    entries: parsed.entries,
  };
}

/** Filters out findings already recorded in `baseline`, returning only new findings. */
export function filterFindingsByBaseline(
  findings: readonly SecurityFinding[],
  baseline: SecurityBaseline
): { findings: SecurityFinding[]; baselinedCount: number } {
  const knownFingerprints = new Set(
    baseline.entries.map((entry) => entry.fingerprint)
  );
  const fingerprinted = assignFingerprints(findings);

  const newFindings: SecurityFinding[] = [];
  let baselinedCount = 0;

  for (const item of fingerprinted) {
    if (knownFingerprints.has(item.fingerprint)) {
      baselinedCount++;
    } else {
      newFindings.push(item.finding);
    }
  }

  return { findings: newFindings, baselinedCount };
}
