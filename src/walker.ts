import { readdirSync, statSync } from 'node:fs';
import { basename, extname, join, relative } from 'node:path';
import type { ScannedFile } from './types.js';

const IGNORED_DIRECTORIES = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  '.turbo',
  '.cache',
]);

const SOURCE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
]);

const TEST_FILE_PATTERN = /\.(test|spec)\.[jt]sx?$/i;

const IGNORED_ENV_TEMPLATES = new Set([
  '.env.example',
  '.env.sample',
  '.env.template',
]);

function classifyFile(
  absolutePath: string,
  relativePath: string
): ScannedFile['kind'] | null {
  const name = basename(absolutePath);

  if (name === '.gitignore') {
    return 'gitignore';
  }
  if (name === 'Dockerfile' || /^Dockerfile\./.test(name)) {
    return 'dockerfile';
  }
  if (/^\.env(\..+)?$/.test(name) && !IGNORED_ENV_TEMPLATES.has(name)) {
    return 'env';
  }

  const ext = extname(name).toLowerCase();
  if (
    SOURCE_EXTENSIONS.has(ext) &&
    !name.endsWith('.d.ts') &&
    !TEST_FILE_PATTERN.test(relativePath)
  ) {
    return 'source';
  }

  return null;
}

function matchesIgnorePattern(
  relativePath: string,
  patterns: readonly string[]
): boolean {
  const normalized = relativePath.replace(/\\/g, '/');
  return patterns.some((pattern) => {
    const clean = pattern.replace(/^\.?\//, '').replace(/\/$/, '');
    return (
      normalized === clean ||
      normalized.startsWith(`${clean}/`) ||
      normalized.includes(clean)
    );
  });
}

/** Recursively discovers Node.js source, Dockerfile, .env, and .gitignore files. */
export function discoverProjectFiles(
  rootDir: string,
  ignorePaths: readonly string[] = []
): ScannedFile[] {
  const results: ScannedFile[] = [];

  const visit = (currentDir: string): void => {
    let entries: string[];
    try {
      entries = readdirSync(currentDir);
    } catch {
      return;
    }

    for (const entry of entries) {
      if (IGNORED_DIRECTORIES.has(entry)) {
        continue;
      }

      const fullPath = join(currentDir, entry);
      const relPath = relative(rootDir, fullPath).replace(/\\/g, '/');
      if (matchesIgnorePattern(relPath, ignorePaths)) {
        continue;
      }

      let isDir = false;
      try {
        isDir = statSync(fullPath).isDirectory();
      } catch {
        continue;
      }

      if (isDir) {
        visit(fullPath);
        continue;
      }

      const kind = classifyFile(fullPath, relPath);
      if (kind) {
        results.push({
          absolutePath: fullPath,
          relativePath: relPath,
          kind,
        });
      }
    }
  };

  visit(rootDir);
  return results;
}
