import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { NodeFramework, NodeProjectProfile } from './types.js';

interface RawPackageJson {
  name?: unknown;
  dependencies?: Record<string, unknown>;
  devDependencies?: Record<string, unknown>;
}

/** Inspects `package.json` to detect Node.js web frameworks and security middleware. */
export function detectNodeProject(rootDir: string): NodeProjectProfile {
  const pkgPath = join(rootDir, 'package.json');
  let pkg: RawPackageJson = {};

  if (existsSync(pkgPath)) {
    try {
      pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as RawPackageJson;
    } catch {
      pkg = {};
    }
  }

  const deps = new Set([
    ...Object.keys(pkg.dependencies ?? {}),
    ...Object.keys(pkg.devDependencies ?? {}),
  ]);

  const frameworks: NodeFramework[] = [];
  if (deps.has('express')) frameworks.push('express');
  if (deps.has('fastify')) frameworks.push('fastify');
  if (deps.has('hono')) frameworks.push('hono');
  if (deps.has('@nestjs/core')) frameworks.push('nestjs');
  if (deps.has('koa')) frameworks.push('koa');
  if (frameworks.length === 0) frameworks.push('node');

  return {
    rootDir,
    packageName: typeof pkg.name === 'string' ? pkg.name : null,
    frameworks,
    hasHelmet: deps.has('helmet') || deps.has('@fastify/helmet'),
    hasRateLimit:
      deps.has('express-rate-limit') ||
      deps.has('@fastify/rate-limit') ||
      deps.has('@nestjs/throttler'),
  };
}
