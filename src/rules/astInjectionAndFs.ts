import * as ts from 'typescript';
import {
  getNodeLocation,
  getObjectProperty,
  isDirectRequestCollection,
  isDynamicStringExpression,
  referencesRequestInput,
  walkAst,
} from '../astUtils.js';
import type { SecurityFinding, SourceRuleContext } from '../types.js';

const SQL_KEYWORD_PATTERN =
  /\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|MERGE)\b/i;

const SQL_METHODS = new Set(['query', 'execute', '$queryRawUnsafe', '$executeRawUnsafe', 'raw']);
const NOSQL_METHODS = new Set([
  'find',
  'findOne',
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'updateOne',
  'updateMany',
  'deleteOne',
  'deleteMany',
  'countDocuments',
]);
const SHELL_EXEC_FNS = new Set(['exec', 'execSync']);
const HTTP_CLIENT_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'request']);
const FS_DANGEROUS_METHODS = new Set([
  'readFile',
  'readFileSync',
  'writeFile',
  'writeFileSync',
  'createReadStream',
  'createWriteStream',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'sendFile',
]);

function checkSqlInjection(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  if (!ts.isPropertyAccessExpression(node.expression)) {
    return null;
  }
  const method = node.expression.name.text;
  if (!SQL_METHODS.has(method)) {
    return null;
  }

  const firstArg = node.arguments[0];
  if (!isDynamicStringExpression(firstArg)) {
    return null;
  }
  const argText = firstArg?.getText(ctx.sourceFile) ?? '';
  if (!SQL_KEYWORD_PATTERN.test(argText)) {
    return null;
  }

  const loc = getNodeLocation(ctx.sourceFile, node, lines);
  return {
    ruleId: 'NODE001',
    title: 'Potential SQL Injection via Dynamic Query String',
    severity: 'critical',
    category: 'injection',
    filePath: ctx.file.relativePath,
    line: loc.line,
    column: loc.column,
    snippet: loc.snippet,
    message: `SQL query passed to .${method}() uses string interpolation or concatenation.`,
    recommendation:
      'Use parameterized placeholders ($1, ?) or tagged query builders instead of interpolating variables into SQL.',
    fixExample: `await db.query('SELECT * FROM users WHERE id = $1', [userId]);`,
  };
}

function isChildProcessExec(
  node: ts.CallExpression,
  sourceFile: ts.SourceFile,
  fileContent: string
): string | null {
  if (ts.isIdentifier(node.expression)) {
    const name = node.expression.text;
    if (SHELL_EXEC_FNS.has(name) && /\bchild_process\b/.test(fileContent)) {
      return name;
    }
    return null;
  }

  if (ts.isPropertyAccessExpression(node.expression)) {
    const method = node.expression.name.text;
    const receiver = node.expression.expression.getText(sourceFile);
    if (
      SHELL_EXEC_FNS.has(method) &&
      /^(?:child_process|childProcess|cp)$/i.test(receiver)
    ) {
      return `${receiver}.${method}`;
    }
  }

  return null;
}

function checkCommandInjection(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  const execCallee = isChildProcessExec(node, ctx.sourceFile, ctx.content);
  if (execCallee) {
    const cmdArg = node.arguments[0];
    if (
      cmdArg &&
      !ts.isStringLiteral(cmdArg) &&
      !ts.isNoSubstitutionTemplateLiteral(cmdArg)
    ) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      return {
        ruleId: 'NODE002',
        title: 'Command Injection Risk in child_process',
        severity: 'critical',
        category: 'injection',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message: `${execCallee}() invokes a shell with a dynamic command expression.`,
        recommendation:
          'Use execFile() or spawn() with a static binary path, an argument array, and shell: false.',
        fixExample: `import { execFile } from 'node:child_process';\nexecFile('git', ['status', '--short'], { shell: false });`,
      };
    }
  }

  const calleeName = ts.isIdentifier(node.expression)
    ? node.expression.text
    : ts.isPropertyAccessExpression(node.expression)
      ? node.expression.name.text
      : null;

  if (calleeName === 'spawn' || calleeName === 'spawnSync') {
    const optsArg = node.arguments[2];
    if (optsArg && ts.isObjectLiteralExpression(optsArg)) {
      const shellProp = getObjectProperty(optsArg, 'shell');
      if (
        shellProp &&
        ts.isPropertyAssignment(shellProp) &&
        shellProp.initializer.kind === ts.SyntaxKind.TrueKeyword
      ) {
        const loc = getNodeLocation(ctx.sourceFile, node, lines);
        return {
          ruleId: 'NODE002',
          title: 'Command Injection Risk in child_process',
          severity: 'critical',
          category: 'injection',
          filePath: ctx.file.relativePath,
          line: loc.line,
          column: loc.column,
          snippet: loc.snippet,
          message: `${calleeName}() enables shell: true, allowing shell metacharacter injection.`,
          recommendation:
            'Remove shell: true (or set shell: false) and pass arguments as an array.',
          fixExample: `spawn('convert', [inputPath, outputPath], { shell: false });`,
        };
      }
    }
  }

  return null;
}

function checkSsrf(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  let isHttpCall = false;
  if (ts.isIdentifier(node.expression) && node.expression.text === 'fetch') {
    isHttpCall = true;
  } else if (ts.isPropertyAccessExpression(node.expression)) {
    const receiver = node.expression.expression.getText(ctx.sourceFile);
    const method = node.expression.name.text;
    if (
      /^(?:axios|http|https|got|undici)$/i.test(receiver) &&
      HTTP_CLIENT_METHODS.has(method)
    ) {
      isHttpCall = true;
    }
  }

  if (!isHttpCall) {
    return null;
  }

  const urlArg = node.arguments[0];
  if (!referencesRequestInput(urlArg, ctx.sourceFile)) {
    return null;
  }

  const loc = getNodeLocation(ctx.sourceFile, node, lines);
  return {
    ruleId: 'NODE004',
    title: 'Server-Side Request Forgery (SSRF) Risk',
    severity: 'high',
    category: 'ssrf',
    filePath: ctx.file.relativePath,
    line: loc.line,
    column: loc.column,
    snippet: loc.snippet,
    message:
      'Outgoing HTTP request URL includes unvalidated request input (req.body/query/params).',
    recommendation:
      'Parse with new URL(), enforce https: protocol, block private/metadata IP ranges (127.0.0.1, 169.254.169.254), and allowlist hostnames.',
    fixExample: `const parsed = new URL(inputUrl);\nif (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {\n  throw new Error('Blocked host');\n}`,
  };
}

function checkPathTraversal(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  if (!ts.isPropertyAccessExpression(node.expression)) {
    return null;
  }
  const method = node.expression.name.text;
  if (!FS_DANGEROUS_METHODS.has(method)) {
    return null;
  }

  const pathArg = node.arguments[0];
  if (!referencesRequestInput(pathArg, ctx.sourceFile)) {
    return null;
  }

  if (/startsWith\s*\(\s*baseDir|\bsafePath\b/i.test(ctx.content)) {
    return null;
  }

  const loc = getNodeLocation(ctx.sourceFile, node, lines);
  return {
    ruleId: 'NODE005',
    title: 'Path Traversal in Filesystem or SendFile Call',
    severity: 'high',
    category: 'filesystem',
    filePath: ctx.file.relativePath,
    line: loc.line,
    column: loc.column,
    snippet: loc.snippet,
    message: `.${method}() receives request input without an obvious base-directory boundary check.`,
    recommendation:
      'Resolve the path with path.resolve(baseDir, path.basename(input)) and verify resolved.startsWith(baseDir + path.sep).',
    fixExample: `const resolved = path.resolve(UPLOAD_DIR, path.basename(req.params.file));\nif (!resolved.startsWith(UPLOAD_DIR + path.sep)) return res.status(403).end();`,
  };
}

function checkDynamicCodeAndRegExp(
  node: ts.Node,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  if (ts.isCallExpression(node)) {
    const callee = node.expression.getText(ctx.sourceFile);
    if (
      callee === 'eval' ||
      /^vm\.(?:runInNewContext|runInThisContext|runInContext)$/.test(callee)
    ) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      return {
        ruleId: 'NODE003',
        title: 'Dynamic Code Execution (eval / new Function / vm)',
        severity: 'critical',
        category: 'injection',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message: `${callee}() executes dynamic code strings inside the Node.js runtime.`,
        recommendation:
          'Avoid eval/vm for untrusted input; use JSON.parse() or structured evaluators.',
        fixExample: `const data = JSON.parse(rawBody);`,
      };
    }

    if (
      callee === 'Object.assign' &&
      node.arguments.length >= 2 &&
      node.arguments.slice(1).some((arg) => referencesRequestInput(arg, ctx.sourceFile))
    ) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      return {
        ruleId: 'NODE013',
        title: 'Prototype Pollution Risk with Request Body',
        severity: 'medium',
        category: 'injection',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message:
          'Object.assign() merges raw request data without picking explicit allowlisted properties.',
        recommendation:
          'Validate request payloads with Zod/Valibot and assign only explicit whitelisted fields.',
        fixExample: `const { name, email } = userSchema.parse(req.body);\nObject.assign(target, { name, email });`,
      };
    }
  }

  if (ts.isNewExpression(node)) {
    const ctorName = node.expression.getText(ctx.sourceFile);
    if (ctorName === 'Function') {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      return {
        ruleId: 'NODE003',
        title: 'Dynamic Code Execution (eval / new Function / vm)',
        severity: 'critical',
        category: 'injection',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message: 'new Function() compiles and executes code dynamically.',
        recommendation: 'Replace dynamic code compilation with static functions.',
        fixExample: `// Use a static handler map instead of new Function()`,
      };
    }

    if (
      ctorName === 'RegExp' &&
      referencesRequestInput(node.arguments?.[0], ctx.sourceFile)
    ) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      return {
        ruleId: 'NODE010',
        title: 'Dynamic RegExp Construction (ReDoS Risk)',
        severity: 'medium',
        category: 'injection',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message:
          'Constructing new RegExp() from raw request input allows ReDoS CPU exhaustion.',
        recommendation:
          'Escape regex metacharacters or use plain string.includes() for user search queries.',
        fixExample: `const escaped = input.replace(/[.*+?^$\\{}()|[\\]\\\\]/g, '\\\\$&');\nconst re = new RegExp(escaped, 'i');`,
      };
    }
  }

  return null;
}

function hasUnsafeMongoWhere(
  filterArg: ts.ObjectLiteralExpression,
  sourceFile: ts.SourceFile
): boolean {
  const whereProp = getObjectProperty(filterArg, '$where');
  if (!whereProp || !ts.isPropertyAssignment(whereProp)) {
    return false;
  }
  return (
    isDynamicStringExpression(whereProp.initializer) ||
    referencesRequestInput(whereProp.initializer, sourceFile)
  );
}

function checkNoSqlInjection(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  if (!ts.isPropertyAccessExpression(node.expression)) {
    return null;
  }
  const method = node.expression.name.text;
  if (!NOSQL_METHODS.has(method)) {
    return null;
  }

  const filterArg = node.arguments[0];
  if (!filterArg) {
    return null;
  }

  const directCollection = isDirectRequestCollection(filterArg, ctx.sourceFile);
  const unsafeWhere =
    ts.isObjectLiteralExpression(filterArg) &&
    hasUnsafeMongoWhere(filterArg, ctx.sourceFile);

  if (!directCollection && !unsafeWhere) {
    return null;
  }

  const loc = getNodeLocation(ctx.sourceFile, node, lines);
  return {
    ruleId: 'NODE015',
    title: 'NoSQL Injection via Unsanitized Query Filter',
    severity: 'high',
    category: 'injection',
    filePath: ctx.file.relativePath,
    line: loc.line,
    column: loc.column,
    snippet: loc.snippet,
    message: unsafeWhere
      ? `.${method}() uses a dynamic $where operator, enabling JavaScript/NoSQL injection.`
      : `.${method}() passes raw request input directly as a database filter, allowing $ne/$gt operator injection.`,
    recommendation:
      'Validate and coerce input fields with Zod/Joi into explicit primitive values before building the query filter.',
    fixExample: `const { email } = loginSchema.parse(req.body);\nawait User.findOne({ email: String(email) });`,
  };
}

/** Runs AST checks for SQLi, command injection, SSRF, path traversal, ReDoS, NoSQLi, and prototype pollution. */
export function runInjectionAndFsRules(
  ctx: SourceRuleContext
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = ctx.content.split(/\r?\n/);

  walkAst(ctx.sourceFile, (node) => {
    const dynFinding = checkDynamicCodeAndRegExp(node, ctx, lines);
    if (dynFinding) {
      findings.push(dynFinding);
    }

    if (!ts.isCallExpression(node)) {
      return;
    }

    const sqlFinding = checkSqlInjection(node, ctx, lines);
    if (sqlFinding) findings.push(sqlFinding);

    const cmdFinding = checkCommandInjection(node, ctx, lines);
    if (cmdFinding) findings.push(cmdFinding);

    const ssrfFinding = checkSsrf(node, ctx, lines);
    if (ssrfFinding) findings.push(ssrfFinding);

    const fsFinding = checkPathTraversal(node, ctx, lines);
    if (fsFinding) findings.push(fsFinding);

    const noSqlFinding = checkNoSqlInjection(node, ctx, lines);
    if (noSqlFinding) findings.push(noSqlFinding);
  });

  return findings;
}
