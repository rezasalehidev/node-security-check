# node-security-check

[![npm version](https://img.shields.io/npm/v/node-security-check.svg)](https://www.npmjs.com/package/node-security-check)
[![license](https://img.shields.io/npm/l/node-security-check.svg)](./LICENSE)
[![node](https://img.shields.io/node/v/node-security-check.svg)](https://nodejs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178c6.svg)](https://www.typescriptlang.org/)
[![Frameworks](https://img.shields.io/badge/Frameworks-Express%20%7C%20Fastify%20%7C%20Hono%20%7C%20NestJS-0ea5e9.svg)](#how-it-works)

**AST-powered backend security auditor for Node.js, Express, Fastify, Hono, Koa, and NestJS.**  
`npm audit` only checks third-party dependencies — `node-security-check` inspects your actual TypeScript/JavaScript source code, `Dockerfile`, and `.gitignore` to catch SQL injection, command injection, SSRF, path traversal, weak JWT/crypto, permissive CORS + credentials, missing Helmet headers, and hardcoded secrets — complete with a **0–100 Security Score**, concrete before/after fixes, `--fix` remediation, and **SARIF v2.1.0** for GitHub Code Scanning.

> Zero configuration required. Auto-detects Express, Fastify, Hono, NestJS, and Koa from `package.json`.

---

## Table of Contents

- [Why node-security-check?](#why-node-security-check)
- [How It Works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Sample Terminal Output](#sample-terminal-output)
- [Built-in Security Rules](#built-in-security-rules)
- [Fix Examples (Before → After)](#fix-examples-before--after)
- [CLI Options](#cli-options)
- [Inline Suppressions, Baselines & Custom Rules](#inline-suppressions-baselines--custom-rules)
- [CI/CD & Pre-commit Setup](#cicd--pre-commit-setup)
- [Programmatic API](#programmatic-api)
- [Troubleshooting](#troubleshooting)
- [Development & Publishing](#development--publishing)
- [License](#license)

---

## Why node-security-check?

- **Backend-Specific AST Analysis**: Parses TypeScript & JavaScript with the official TypeScript AST (ignores comments, ignores `RegExp.exec()`, and recognizes parameterized SQL queries like `db.query('... $1', [id])`).
- **Catches What `npm audit` Misses**: Real OWASP Top 10 & Node.js production bugs inside your controllers, services, middleware, and `Dockerfile`.
- **Zero Heavy Runtime**: No Java, Python, or Semgrep container needed — runs cleanly in any Node.js `>= 18.18.0` environment.
- **Actionable Output**: Every finding includes file/line location, why it's dangerous, an exact fixed code snippet, and optional `--fix`.

---

## How It Works

```text
                       pnpm exec node-security-check .
                                     │
          ┌──────────────────────────┼──────────────────────────┐
          ▼                          ▼                          ▼
   Framework Detector        TypeScript AST Engine      Infra & Repo Hygiene
   • Express / Fastify       • SQLi, Cmd Injection, vm  • Dockerfile USER root
   • Hono / NestJS / Koa     • SSRF & Path Traversal    • .gitignore .env rules
   • Helmet / Rate-limit     • CORS, JWT, TLS, Crypto
          └──────────────────────────┼──────────────────────────┘
                                     ▼
                         Security Score (0–100) + Grade
                                     │
          ┌──────────────────────────┼──────────────────────────┐
          ▼                          ▼                          ▼
   Terminal Report             --fix Engine               JSON / SARIF v2.1.0
   Actionable code fixes       Safe deterministic edits   GitHub Code Scanning
```

---

## Requirements

- **Node.js** `>= 18.18.0`
- Works with **pnpm**, **npm**, and **yarn**

---

## Installation

```bash
# pnpm (recommended)
pnpm add -D node-security-check

# npm
npm install -D node-security-check

# yarn
yarn add -D node-security-check
```

Or run on demand without installing:

```bash
pnpm dlx node-security-check
# or
npx node-security-check
```

---

## Quick Start

Scan your backend project root:

```bash
pnpm exec node-security-check
# Short alias:
pnpm exec nodesec
```

Add scripts to your `package.json`:

```json
{
  "scripts": {
    "security": "node-security-check . --fail-on high",
    "security:fix": "node-security-check . --fix"
  }
}
```

---

## Sample Terminal Output

```text
node-security-check  (express)
──────────────────────────────────────────────────────────────
Scanned 28 files in 31ms
Security Score: 66/100 (Grade D)
Findings: 3 total (1 critical, 1 high, 1 medium, 0 low)

  1. [CRITICAL] NODE001 Potential SQL Injection via Dynamic Query String
     Location: src/routes/users.ts:14:9
     Code:     await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
     Issue:    SQL query passed to .query() uses string interpolation or concatenation.
     Fix:      Use parameterized placeholders ($1, ?) or tagged query builders instead of interpolating variables into SQL.
     Example:
       await db.query('SELECT * FROM users WHERE id = $1', [userId]);

  2. [HIGH] NODE007 Insecure JWT Verification or Hardcoded Secret
     Location: src/middleware/auth.ts:9:21
     Code:     const payload = jwt.verify(token, secret);
     Issue:    jwt.verify() called without an explicit { algorithms: [...] } allowlist.
     Fix:      Pass { algorithms: ["HS256"] } (or RS256/ES256) to prevent algorithm confusion attacks.
     Example:
       jwt.verify(token, secret, { algorithms: ['HS256'] });

  3. [MEDIUM] DOCKER001 Dockerfile Runs Container as Root User
     Location: Dockerfile:1:1
     Code:     Dockerfile (missing USER instruction)
     Issue:    Dockerfile does not switch to a non-root USER (defaults to UID 0 root).
     Fix:      Add `USER node` (available on official node Docker images) before CMD/ENTRYPOINT.
     Example:
       USER node
       CMD ["node", "dist/index.js"]
```

---

## Built-in Security Rules

| Rule ID | Severity | Category | What It Checks | Auto-Fix |
| :--- | :--- | :--- | :--- | :---: |
| `NODE001` | `critical` | Injection | Dynamic SQL string interpolation/concatenation in `.query()`, `.execute()`, `.$queryRawUnsafe()`. | — |
| `NODE002` | `critical` | Injection | `child_process` `exec()` / `execSync()` or `spawn(..., { shell: true })` with dynamic arguments. | — |
| `NODE003` | `critical` | Injection | `eval()`, `new Function()`, and `vm.runIn*()`. | — |
| `NODE004` | `high` | SSRF | `fetch()`, `axios`, `http.request()` using unvalidated `req.body/query/params`. | — |
| `NODE005` | `high` | Filesystem | `fs.*` or `res.sendFile()` using request input without base-directory boundary checks. | — |
| `NODE006` | `high` | HTTP | `cors({ origin: '*', credentials: true })` or reflected origin with credentials. | — |
| `NODE007` | `high` | Auth/Crypto | `jwt.verify()` missing `algorithms`, `jwt.decode()` without verify, or literal signing secret. | — |
| `NODE008` | `high` | HTTP | `rejectUnauthorized: false` or `NODE_TLS_REJECT_UNAUTHORIZED = '0'`. | — |
| `NODE009` | `medium` | Auth/Crypto | `md5` / `sha1`, deprecated `createCipher()`, or `Math.random()` for tokens/OTPs. | — |
| `NODE010` | `medium` | Injection | `new RegExp(req.*)` ReDoS risk. | — |
| `NODE011` | `medium` | HTTP | Express app missing `helmet()` or `disable('x-powered-by')`. | — |
| `NODE012` | `medium` | HTTP | `res.cookie()` explicitly disabling `httpOnly` or `secure`. | — |
| `NODE013` | `medium` | Injection | `Object.assign(target, req.body)` prototype pollution risk. | — |
| `NODE014` | `high` | HTTP | Open redirect in `res.redirect()`, `reply.redirect()`, or `c.redirect()` with request input. | — |
| `NODE015` | `high` | Injection | NoSQL injection via raw `req.body`/`req.query` filters or dynamic `$where` queries. | — |
| `NODE016` | `medium` | HTTP | Authentication routes (`/login`, `/register`, `/reset-password`) missing rate-limit middleware. | — |
| `SEC001` | `critical` | Secrets | Hardcoded Private Keys, AWS `AKIA`, Stripe `sk_live_`, GitHub/OpenAI/Slack keys, DB URIs with passwords. | — |
| `ENV001` | `high` | Secrets | `.env` files containing live keys, weak placeholder secrets, or `NODE_TLS_REJECT_UNAUTHORIZED=0`. | — |
| `NET001` | `medium` | HTTP | Non-localhost cleartext `http://` endpoints. | — |
| `GIT001` | `high` | Git | `.gitignore` missing `.env` / `.env*.local` rules. | Yes |
| `DOCKER001` | `medium` | Container | `Dockerfile` running as `root` or missing `USER`. | Yes (Node images) |

List all rules from the CLI anytime:

```bash
pnpm exec nodesec --rules
```

---

## Fix Examples (Before → After)

### SQL Injection (`NODE001`)
```ts
// ❌ Vulnerable
await db.query(`SELECT * FROM orders WHERE user_id = ${req.params.id}`);

// ✅ Safe
await db.query('SELECT * FROM orders WHERE user_id = $1', [req.params.id]);
```

### SSRF (`NODE004`)
```ts
// ❌ Vulnerable
const response = await fetch(req.body.webhookUrl);

// ✅ Safe
const parsed = new URL(req.body.webhookUrl);
if (parsed.protocol !== 'https:' || !ALLOWED_WEBHOOK_HOSTS.has(parsed.hostname)) {
  return res.status(400).json({ error: 'Invalid webhook host' });
}
const response = await fetch(parsed.toString());
```

### Path Traversal (`NODE005`)
```ts
// ❌ Vulnerable
res.sendFile(path.join('/var/uploads', req.params.file));

// ✅ Safe
const baseDir = path.resolve('/var/uploads');
const resolved = path.resolve(baseDir, path.basename(req.params.file));
if (!resolved.startsWith(baseDir + path.sep)) {
  return res.status(403).end();
}
res.sendFile(resolved);
```

### Express Headers & CORS (`NODE011`, `NODE006`)
```ts
import cors from 'cors';
import express from 'express';
import helmet from 'helmet';

const app = express();
app.use(helmet());
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
```

---

## CLI Options

```text
node-security-check [dir] [options]

Options:
  --format <pretty|json|sarif|markdown>     Output format (default: pretty)
  -o, --output <path>                       Write formatted report to a file
  --fail-on <critical|high|medium|low|none> Exit code 1 threshold (default: high)
  --min-score <0-100>                       Fail if Security Score is below threshold
  --fix                                     Apply safe automatic fixes
  --dry-run                                 Preview auto-fixes without writing files
  --baseline <path>                         Suppress findings recorded in a baseline file
  --save-baseline [path]                    Save findings baseline (default: .nodesec-baseline.json)
  --ignore <rule1,rule2>                    Comma-separated rule IDs to skip
  --only <rule1,rule2>                      Run only specific rule IDs
  --config <path>                           Custom JSON config file path
  --init                                    Create a starter node-security-check.config.json
  --rules                                   List all built-in security rules
  --no-color                                Disable ANSI colors
  -v, --version                             Print package version
  -h, --help                                Show help
```

---

## Inline Suppressions, Baselines & Custom Rules

Suppress intentional lines in TypeScript/JavaScript or Dockerfile:

```ts
// nodesec-ignore NODE008
const internalAgent = new https.Agent({ rejectUnauthorized: false });
```

```dockerfile
# nodesec-ignore DOCKER001
FROM node:22-alpine
```

### Baseline Mode (Adopt Incrementally in Existing Repos)

Capture existing findings once and fail CI only on **new** vulnerabilities:

```bash
# 1. Save a baseline snapshot
pnpm exec nodesec . --save-baseline .nodesec-baseline.json

# 2. Enforce on PRs (only newly introduced findings trigger failure)
pnpm exec nodesec . --baseline .nodesec-baseline.json --fail-on high --min-score 80
```

### Configuration & Custom Rules

Scaffold a starter config with `pnpm exec nodesec --init`, or create `node-security-check.config.json` (or `.nodesecrc.json`):

```json
{
  "ignoreRules": ["NET001"],
  "ignorePaths": ["scripts", "fixtures"],
  "failOn": "high",
  "minScore": 75,
  "baseline": ".nodesec-baseline.json",
  "customRules": [
    {
      "id": "CUSTOM001",
      "title": "Deprecated legacyTokenHelper usage",
      "severity": "high",
      "pattern": "legacyTokenHelper\\s*\\(",
      "message": "Use signAccessToken() instead of legacyTokenHelper().",
      "recommendation": "Migrate callers to signAccessToken() with RS256.",
      "fileExtensions": [".ts", ".js"]
    }
  ]
}
```

---

## CI/CD & Pre-commit Setup

### GitHub Actions (SARIF & Step Summary Markdown)

```yaml
name: Node Security Check
on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: pnpm/action-setup@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: pnpm dlx node-security-check . --format sarif --fail-on none -o nodesec.sarif
      - run: pnpm dlx node-security-check . --format markdown --fail-on high -o "$GITHUB_STEP_SUMMARY"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: nodesec.sarif
```

### Husky Pre-commit Hook

```bash
pnpm exec node-security-check . --fail-on critical
```

---

## Programmatic API

```ts
import {
  applyFixes,
  evaluateScanPolicy,
  formatMarkdownReport,
  formatPrettyReport,
  saveBaseline,
  scanNodeProject,
} from 'node-security-check';

const report = scanNodeProject({
  rootDir: process.cwd(),
  ignoreRules: ['NET001'],
  baselinePath: '.nodesec-baseline.json',
});

console.log(formatPrettyReport(report));
console.log(formatMarkdownReport(report));

if (report.summary.fixable > 0) {
  applyFixes({ rootDir: process.cwd(), findings: report.findings });
}

const policy = evaluateScanPolicy(report, { failOn: 'high', minScore: 80 });
if (!policy.passed) {
  console.error(policy.reasons.join('\n'));
  process.exit(1);
}
```

---

## Troubleshooting

### Scanning warnings only without breaking CI?
Run with `--fail-on none` (or set `"failOn": "none"` in `node-security-check.config.json`).

### `NODE011` flagged in a sub-router file?
`NODE011` only fires on `express()` app creation (`const app = express()`), not `express.Router()`. If `helmet` is installed in `package.json` or registered in the same file, it passes automatically.

---

## Development & Publishing

```bash
pnpm install
pnpm run typecheck
pnpm test
pnpm run build
```

---

## License

[MIT](./LICENSE) © rezasalehidev
