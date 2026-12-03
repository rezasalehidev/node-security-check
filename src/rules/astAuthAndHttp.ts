import * as ts from 'typescript';
import { getNodeLocation, getObjectProperty, walkAst } from '../astUtils.js';
import type { SecurityFinding, SourceRuleContext } from '../types.js';

const WEAK_HASH_ALGOS = new Set(['md5', 'sha1']);
const SENSITIVE_RANDOM_CONTEXT = /(token|secret|session|otp|reset|key|nonce|password)/i;

function checkCorsCall(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  const callee = node.expression.getText(ctx.sourceFile);
  if (callee !== 'cors') {
    return null;
  }

  const arg = node.arguments[0];
  if (!arg || !ts.isObjectLiteralExpression(arg)) {
    return null;
  }

  const originProp = getObjectProperty(arg, 'origin');
  const credProp = getObjectProperty(arg, 'credentials');
  if (!originProp || !credProp) {
    return null;
  }

  const originText = originProp.getText(ctx.sourceFile);
  const credText = credProp.getText(ctx.sourceFile);

  if (
    /['"]\*['"]|:\s*true/.test(originText) &&
    /:\s*true/.test(credText)
  ) {
    const loc = getNodeLocation(ctx.sourceFile, node, lines);
    return {
      ruleId: 'NODE006',
      title: 'Permissive CORS Combined with Credentials',
      severity: 'high',
      category: 'http-security',
      filePath: ctx.file.relativePath,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      message:
        'cors() allows wildcard/reflected origin together with credentials: true.',
      recommendation:
        'Specify an explicit array of trusted HTTPS origins instead of "*" or `true`.',
      fixExample: `app.use(cors({ origin: ['https://app.example.com'], credentials: true }));`,
    };
  }

  return null;
}

function checkJwtUsage(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  if (!ts.isPropertyAccessExpression(node.expression)) {
    return null;
  }
  const receiver = node.expression.expression.getText(ctx.sourceFile);
  const method = node.expression.name.text;
  if (!/\bjwt\b/i.test(receiver)) {
    return null;
  }

  if (method === 'verify') {
    const optsArg = node.arguments[2];
    const hasAlgorithms =
      optsArg &&
      ts.isObjectLiteralExpression(optsArg) &&
      Boolean(getObjectProperty(optsArg, 'algorithms'));

    if (!hasAlgorithms) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      return {
        ruleId: 'NODE007',
        title: 'Insecure JWT Verification or Hardcoded Secret',
        severity: 'high',
        category: 'auth-crypto',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message:
          'jwt.verify() called without an explicit { algorithms: [...] } allowlist.',
        recommendation:
          'Pass { algorithms: ["HS256"] } (or RS256/ES256) to prevent algorithm confusion attacks.',
        fixExample: `jwt.verify(token, secret, { algorithms: ['HS256'] });`,
      };
    }
  }

  if (method === 'sign' && node.arguments[1] && ts.isStringLiteral(node.arguments[1])) {
    const loc = getNodeLocation(ctx.sourceFile, node, lines);
    return {
      ruleId: 'NODE007',
      title: 'Insecure JWT Verification or Hardcoded Secret',
      severity: 'high',
      category: 'auth-crypto',
      filePath: ctx.file.relativePath,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      message: 'jwt.sign() uses a hardcoded string literal secret.',
      recommendation:
        'Load signing keys from validated environment secrets or KMS, never hardcode them.',
      fixExample: `jwt.sign(payload, process.env.JWT_SECRET!, { algorithm: 'HS256', expiresIn: '15m' });`,
    };
  }

  if (method === 'decode' && !/\.verify\s*\(/.test(ctx.content)) {
    const loc = getNodeLocation(ctx.sourceFile, node, lines);
    return {
      ruleId: 'NODE007',
      title: 'Insecure JWT Verification or Hardcoded Secret',
      severity: 'high',
      category: 'auth-crypto',
      filePath: ctx.file.relativePath,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      message:
        'jwt.decode() reads claims without verifying the cryptographic signature.',
      recommendation:
        'Use jwt.verify() instead of jwt.decode() for any authentication or authorization decision.',
      fixExample: `const claims = jwt.verify(token, secret, { algorithms: ['HS256'] });`,
    };
  }

  return null;
}

function checkWeakCrypto(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  const calleeText = node.expression.getText(ctx.sourceFile);

  if (
    ts.isPropertyAccessExpression(node.expression) &&
    node.expression.name.text === 'createHash'
  ) {
    const algoArg = node.arguments[0];
    if (
      algoArg &&
      ts.isStringLiteral(algoArg) &&
      WEAK_HASH_ALGOS.has(algoArg.text.toLowerCase())
    ) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      return {
        ruleId: 'NODE009',
        title: 'Weak Cryptography or Non-CSPRNG Token Generation',
        severity: 'medium',
        category: 'auth-crypto',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message: `crypto.createHash('${algoArg.text}') uses a broken cryptographic hash algorithm.`,
        recommendation:
          'Use SHA-256/SHA-512 for integrity hashes and Argon2/scrypt/bcrypt for passwords.',
        fixExample: `crypto.createHash('sha256').update(input).digest('hex');`,
      };
    }
  }

  if (
    ts.isPropertyAccessExpression(node.expression) &&
    node.expression.name.text === 'createCipher'
  ) {
    const loc = getNodeLocation(ctx.sourceFile, node, lines);
    return {
      ruleId: 'NODE009',
      title: 'Weak Cryptography or Non-CSPRNG Token Generation',
      severity: 'medium',
      category: 'auth-crypto',
      filePath: ctx.file.relativePath,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      message:
        'crypto.createCipher() is deprecated and derives keys without a salt or explicit IV.',
      recommendation:
        'Use crypto.createCipheriv("aes-256-gcm", key, iv) with a random 12-byte IV.',
      fixExample: `const iv = crypto.randomBytes(12);\nconst cipher = crypto.createCipheriv('aes-256-gcm', key, iv);`,
    };
  }

  if (calleeText === 'Math.random') {
    const lineLoc = getNodeLocation(ctx.sourceFile, node, lines);
    if (SENSITIVE_RANDOM_CONTEXT.test(lineLoc.snippet)) {
      return {
        ruleId: 'NODE009',
        title: 'Weak Cryptography or Non-CSPRNG Token Generation',
        severity: 'medium',
        category: 'auth-crypto',
        filePath: ctx.file.relativePath,
        line: lineLoc.line,
        column: lineLoc.column,
        snippet: lineLoc.snippet,
        message:
          'Math.random() is not cryptographically secure and should not generate tokens, OTPs, or secrets.',
        recommendation:
          'Use crypto.randomBytes(), crypto.randomUUID(), or crypto.randomInt() from node:crypto.',
        fixExample: `import { randomBytes } from 'node:crypto';\nconst token = randomBytes(32).toString('hex');`,
      };
    }
  }

  return null;
}

function checkCookieCall(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  if (
    !ts.isPropertyAccessExpression(node.expression) ||
    node.expression.name.text !== 'cookie'
  ) {
    return null;
  }

  const optsArg = node.arguments[2];
  if (!optsArg || !ts.isObjectLiteralExpression(optsArg)) {
    return null;
  }

  const httpOnlyProp = getObjectProperty(optsArg, 'httpOnly');
  const secureProp = getObjectProperty(optsArg, 'secure');

  const disabledHttpOnly =
    httpOnlyProp &&
    ts.isPropertyAssignment(httpOnlyProp) &&
    httpOnlyProp.initializer.kind === ts.SyntaxKind.FalseKeyword;
  const disabledSecure =
    secureProp &&
    ts.isPropertyAssignment(secureProp) &&
    secureProp.initializer.kind === ts.SyntaxKind.FalseKeyword;

  if (!disabledHttpOnly && !disabledSecure) {
    return null;
  }

  const loc = getNodeLocation(ctx.sourceFile, node, lines);
  return {
    ruleId: 'NODE012',
    title: 'Cookie Missing httpOnly or secure Protection',
    severity: 'medium',
    category: 'http-security',
    filePath: ctx.file.relativePath,
    line: loc.line,
    column: loc.column,
    snippet: loc.snippet,
    message:
      'Cookie explicitly sets httpOnly: false or secure: false, exposing cookies to XSS or plaintext transit.',
    recommendation:
      'Set httpOnly: true, sameSite: "lax", and secure: process.env.NODE_ENV === "production".',
    fixExample: `res.cookie('sid', token, { httpOnly: true, secure: true, sameSite: 'lax' });`,
  };
}

/** Runs AST checks for CORS, JWT, TLS verification, weak crypto, Express Helmet, and cookies. */
export function runAuthAndHttpRules(
  ctx: SourceRuleContext
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = ctx.content.split(/\r?\n/);

  let expressInitNode: ts.CallExpression | null = null;
  let usesHelmetOrDisabledPoweredBy = /\bhelmet\s*\(|disable\s*\(\s*['"]x-powered-by['"]\s*\)/.test(
    ctx.content
  );

  walkAst(ctx.sourceFile, (node) => {
    if (
      ts.isPropertyAssignment(node) &&
      ts.isIdentifier(node.name) &&
      node.name.text === 'rejectUnauthorized' &&
      node.initializer.kind === ts.SyntaxKind.FalseKeyword
    ) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      findings.push({
        ruleId: 'NODE008',
        title: 'TLS Certificate Verification Disabled',
        severity: 'high',
        category: 'http-security',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message: 'rejectUnauthorized: false disables TLS certificate verification.',
        recommendation:
          'Keep TLS verification enabled and provide custom CA certs via `ca` option if needed.',
        fixExample: `rejectUnauthorized: true`,
      });
      return;
    }

    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      /NODE_TLS_REJECT_UNAUTHORIZED/.test(node.left.getText(ctx.sourceFile)) &&
      /['"]0['"]/.test(node.right.getText(ctx.sourceFile))
    ) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      findings.push({
        ruleId: 'NODE008',
        title: 'TLS Certificate Verification Disabled',
        severity: 'high',
        category: 'http-security',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message:
          'NODE_TLS_REJECT_UNAUTHORIZED = "0" disables TLS verification globally for the entire Node process.',
        recommendation:
          'Remove global TLS bypass and configure NODE_EXTRA_CA_CERTS for trusted internal CAs.',
        fixExample: `// Use NODE_EXTRA_CA_CERTS=/path/to/ca.pem instead of disabling TLS verification`,
      });
      return;
    }

    if (!ts.isCallExpression(node)) {
      return;
    }

    if (
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'express' &&
      node.arguments.length === 0
    ) {
      expressInitNode = node;
    }
    if (ts.isIdentifier(node.expression) && node.expression.text === 'helmet') {
      usesHelmetOrDisabledPoweredBy = true;
    }

    const corsFinding = checkCorsCall(node, ctx, lines);
    if (corsFinding) findings.push(corsFinding);

    const jwtFinding = checkJwtUsage(node, ctx, lines);
    if (jwtFinding) findings.push(jwtFinding);

    const cryptoFinding = checkWeakCrypto(node, ctx, lines);
    if (cryptoFinding) findings.push(cryptoFinding);

    const cookieFinding = checkCookieCall(node, ctx, lines);
    if (cookieFinding) findings.push(cookieFinding);
  });

  if (expressInitNode && !usesHelmetOrDisabledPoweredBy && !ctx.profile.hasHelmet) {
    const loc = getNodeLocation(ctx.sourceFile, expressInitNode, lines);
    findings.push({
      ruleId: 'NODE011',
      title: 'Express App Missing Helmet Security Headers',
      severity: 'medium',
      category: 'http-security',
      filePath: ctx.file.relativePath,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      message:
        'Express app initialized without helmet() middleware or disabling x-powered-by.',
      recommendation:
        'Install helmet and register `app.use(helmet())` early in your Express middleware chain.',
      fixExample: `import helmet from 'helmet';\nconst app = express();\napp.use(helmet());`,
    });
  }

  return findings;
}
