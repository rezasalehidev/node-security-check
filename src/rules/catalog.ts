import type { RuleDefinition } from '../types.js';

/** Complete registry of built-in Node.js backend security rules. */
export const RULE_DEFINITIONS: readonly RuleDefinition[] = [
  {
    id: 'NODE001',
    title: 'Potential SQL Injection via Dynamic Query String',
    severity: 'critical',
    category: 'injection',
    description:
      'Constructing SQL queries with template interpolation or string concatenation instead of parameterized bindings.',
  },
  {
    id: 'NODE002',
    title: 'Command Injection Risk in child_process',
    severity: 'critical',
    category: 'injection',
    description:
      'Using exec/execSync or spawn(..., { shell: true }) with dynamic input allows arbitrary shell execution.',
  },
  {
    id: 'NODE003',
    title: 'Dynamic Code Execution (eval / new Function / vm)',
    severity: 'critical',
    category: 'injection',
    description:
      'eval(), new Function(), and vm.runIn* execute arbitrary strings as code in the Node.js process.',
  },
  {
    id: 'NODE004',
    title: 'Server-Side Request Forgery (SSRF) Risk',
    severity: 'high',
    category: 'ssrf',
    description:
      'Passing request-controlled URLs directly into fetch/axios/http.request without host/protocol allowlisting.',
  },
  {
    id: 'NODE005',
    title: 'Path Traversal in Filesystem or SendFile Call',
    severity: 'high',
    category: 'filesystem',
    description:
      'Using request input in fs.* or res.sendFile() without verifying path.resolve() stays inside a base directory.',
  },
  {
    id: 'NODE006',
    title: 'Permissive CORS Combined with Credentials',
    severity: 'high',
    category: 'http-security',
    description:
      'Allowing wildcard/reflected origin alongside credentials: true exposes authenticated APIs cross-origin.',
  },
  {
    id: 'NODE007',
    title: 'Insecure JWT Verification or Hardcoded Secret',
    severity: 'high',
    category: 'auth-crypto',
    description:
      'jwt.verify() missing explicit algorithms allowlist, jwt.decode() without verification, or hardcoded literal JWT secret.',
  },
  {
    id: 'NODE008',
    title: 'TLS Certificate Verification Disabled',
    severity: 'high',
    category: 'http-security',
    description:
      'rejectUnauthorized: false or NODE_TLS_REJECT_UNAUTHORIZED=0 disables HTTPS certificate validation.',
  },
  {
    id: 'NODE009',
    title: 'Weak Cryptography or Non-CSPRNG Token Generation',
    severity: 'medium',
    category: 'auth-crypto',
    description:
      'Uses MD5/SHA1, deprecated crypto.createCipher(), or Math.random() for security-sensitive identifiers.',
  },
  {
    id: 'NODE010',
    title: 'Dynamic RegExp Construction (ReDoS Risk)',
    severity: 'medium',
    category: 'injection',
    description:
      'Building new RegExp() from unescaped request input risks Regular Expression Denial of Service.',
  },
  {
    id: 'NODE011',
    title: 'Express App Missing Helmet Security Headers',
    severity: 'medium',
    category: 'http-security',
    description:
      'Express application initialized without helmet() security headers middleware.',
  },
  {
    id: 'NODE012',
    title: 'Cookie Missing httpOnly or secure Protection',
    severity: 'medium',
    category: 'http-security',
    description:
      'Setting cookies with httpOnly: false or secure: false weakens XSS and MITM cookie protection.',
  },
  {
    id: 'NODE013',
    title: 'Prototype Pollution Risk with Request Body',
    severity: 'medium',
    category: 'injection',
    description:
      'Merging raw req.body via Object.assign without picking allowlisted fields risks prototype pollution.',
  },
  {
    id: 'NODE014',
    title: 'Open Redirect via Unvalidated Request Input',
    severity: 'high',
    category: 'http-security',
    description:
      'Passing request-controlled URLs directly into res.redirect() or ctx.redirect() enables phishing redirects.',
  },
  {
    id: 'NODE015',
    title: 'NoSQL Injection via Unsanitized Query Filter',
    severity: 'high',
    category: 'injection',
    description:
      'Passing raw req.body/req.query objects or dynamic $where expressions into MongoDB/Mongoose queries allows operator injection.',
  },
  {
    id: 'NODE016',
    title: 'Authentication Route Missing Rate Limiting',
    severity: 'medium',
    category: 'http-security',
    description:
      'Login, registration, or password-reset endpoints exposed without rate-limiting middleware are vulnerable to brute-force attacks.',
  },
  {
    id: 'SEC001',
    title: 'Hardcoded Secret, Private Key, or Database Password',
    severity: 'critical',
    category: 'secrets',
    description:
      'API keys, private keys, or credential-bearing connection strings hardcoded in backend source files.',
  },
  {
    id: 'ENV001',
    title: 'Insecure .env Secret or TLS Bypass Configuration',
    severity: 'high',
    category: 'secrets',
    description:
      '.env file contains live cloud/API credentials, weak placeholder secrets, or NODE_TLS_REJECT_UNAUTHORIZED=0.',
  },
  {
    id: 'NET001',
    title: 'Cleartext HTTP Outgoing Endpoint',
    severity: 'medium',
    category: 'http-security',
    description:
      'Non-localhost plain http:// URL transmits backend requests or tokens without TLS.',
  },
  {
    id: 'GIT001',
    title: '.gitignore Does Not Exclude .env Files',
    severity: 'high',
    category: 'git',
    description:
      'Missing .env ignore rules increases the risk of committing backend credentials.',
  },
  {
    id: 'DOCKER001',
    title: 'Dockerfile Runs Container as Root User',
    severity: 'medium',
    category: 'container',
    description:
      'Running Node.js containers without a non-root USER increases container breakout impact.',
  },
];

export const RULE_MAP = new Map<string, RuleDefinition>(
  RULE_DEFINITIONS.map((rule) => [rule.id, rule])
);
