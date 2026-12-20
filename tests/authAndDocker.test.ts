import { describe, expect, it } from 'vitest';
import { parseSourceAst } from '../src/astUtils.js';
import { runAuthAndHttpRules } from '../src/rules/astAuthAndHttp.js';
import { runSecretsAndNetworkRules } from '../src/rules/astSecretsAndNet.js';
import {
  scanDockerfile,
  scanEnvFile,
  scanGitignore,
} from '../src/rules/configAndDocker.js';
import { isFindingSuppressed } from '../src/suppressions.js';
import type { NodeProjectProfile, ScannedFile } from '../src/types.js';

const EXPRESS_PROFILE: NodeProjectProfile = {
  rootDir: '/tmp/api',
  packageName: 'api-server',
  frameworks: ['express'],
  hasHelmet: false,
  hasRateLimit: false,
};

function makeSourceCtx(filePath: string, content: string) {
  const file: ScannedFile = {
    absolutePath: `/tmp/api/${filePath}`,
    relativePath: filePath,
    kind: 'source',
  };
  return {
    file,
    content,
    sourceFile: parseSourceAst(file.absolutePath, content),
    profile: EXPRESS_PROFILE,
  };
}

describe('Auth, HTTP, secrets & Docker rules', () => {
  it('flags permissive CORS, weak JWT, TLS bypass, MD5/Math.random, missing Helmet, and insecure cookies', () => {
    const code = `
      const app = express();
      app.use(cors({ origin: '*', credentials: true }));
      const payload = jwt.verify(token, secret);
      const signed = jwt.sign({ id: 1 }, 'hardcoded-secret');
      const agent = new https.Agent({ rejectUnauthorized: false });
      const hash = crypto.createHash('md5').update('x').digest('hex');
      const resetToken = Math.random().toString(36);
      res.cookie('sid', 'abc', { httpOnly: false, secure: false });
    `;

    const findings = runAuthAndHttpRules(makeSourceCtx('src/server.ts', code));
    const ids = findings.map((f) => f.ruleId);

    expect(ids).toContain('NODE006');
    expect(ids).toContain('NODE007');
    expect(ids).toContain('NODE008');
    expect(ids).toContain('NODE009');
    expect(ids).toContain('NODE011');
    expect(ids).toContain('NODE012');
  });

  it('detects DB credentials and cleartext URLs while ignoring localhost & bare http://', () => {
    const code = `
      const prefix = 'http://';
      const local = 'http://localhost:5432';
      const remote = 'http://billing.internal-corp.com/api';
      const dbUrl = 'postgres://admin:superSecretPass99@prod-db.example.com:5432/app';
    `;
    const findings = runSecretsAndNetworkRules(makeSourceCtx('src/config.ts', code));
    expect(findings.map((f) => f.ruleId)).toEqual(['NET001', 'SEC001']);
  });

  it('checks Dockerfile USER and .gitignore .env rules with nodesec-ignore support', () => {
    const dockerFindings = scanDockerfile(
      { absolutePath: '/tmp/api/Dockerfile', relativePath: 'Dockerfile', kind: 'dockerfile' },
      'FROM node:22-alpine\nCMD ["node", "dist/index.js"]\n'
    );
    expect(dockerFindings[0]?.ruleId).toBe('DOCKER001');

    const safeDocker = scanDockerfile(
      { absolutePath: '/tmp/api/Dockerfile', relativePath: 'Dockerfile', kind: 'dockerfile' },
      'FROM node:22-alpine\nUSER node\nCMD ["node", "dist/index.js"]\n'
    );
    expect(safeDocker).toHaveLength(0);

    const gitFindings = scanGitignore(
      { absolutePath: '/tmp/api/.gitignore', relativePath: '.gitignore', kind: 'gitignore' },
      'node_modules\n'
    );
    expect(gitFindings[0]?.ruleId).toBe('GIT001');
    expect(gitFindings[0]?.autoFix?.apply('node_modules\n')).toContain('.env');

    expect(
      isFindingSuppressed(['// nodesec-ignore NODE008', 'rejectUnauthorized: false'], 2, 'NODE008')
    ).toBe(true);
  });

  it('flags open redirects (NODE014) and missing auth rate limiting (NODE016)', () => {
    const code = `
      app.post('/auth/login', async (req: any, res: any) => {
        res.redirect(302, req.query.next);
      });
      app.post('/auth/register', async (req: any, res: any) => {
        res.redirect('/welcome');
      });
      export const honoRedirect = (c: any) => c.redirect(c.req.query('returnTo'));
    `;
    const findings = runAuthAndHttpRules(makeSourceCtx('src/authRoutes.ts', code));
    const redirectFindings = findings.filter((f) => f.ruleId === 'NODE014');
    const rateLimitFindings = findings.filter((f) => f.ruleId === 'NODE016');

    expect(redirectFindings).toHaveLength(2);
    expect(rateLimitFindings).toHaveLength(1);

    const protectedCtx = {
      ...makeSourceCtx('src/protectedAuth.ts', code),
      profile: { ...EXPRESS_PROFILE, hasRateLimit: true },
    };
    const protectedFindings = runAuthAndHttpRules(protectedCtx);
    expect(protectedFindings.filter((f) => f.ruleId === 'NODE016')).toHaveLength(0);
  });

  it('audits .env files for live keys, weak defaults, and TLS bypass while ignoring clean values', () => {
    const fakeStripeKey = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWx'].join('_');
    const envContent = [
      '# Local config',
      'PORT=3000',
      'NODE_TLS_REJECT_UNAUTHORIZED=0',
      'JWT_SECRET=changeme',
      `STRIPE_KEY=${fakeStripeKey}`,
      'SAFE_SECRET=9f8e7d6c5b4a3210fedcba9876543210',
    ].join('\n');

    const findings = scanEnvFile(
      { absolutePath: '/tmp/api/.env', relativePath: '.env', kind: 'env' },
      envContent
    );
    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.ruleId === 'ENV001')).toBe(true);
    expect(findings[2]?.snippet).toContain('***');
    expect(findings[2]?.snippet).not.toContain('51AbCdEfGhIjKlMnOpQrStUvWx');
  });

  it('provides safe auto-fix for official node Dockerfiles without USER', () => {
    const nodeDocker = 'FROM node:22-alpine\nWORKDIR /app\nCMD ["node", "dist/index.js"]\n';
    const findings = scanDockerfile(
      { absolutePath: '/tmp/api/Dockerfile', relativePath: 'Dockerfile', kind: 'dockerfile' },
      nodeDocker
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]?.autoFix).toBeDefined();

    const fixed = findings[0]?.autoFix?.apply(nodeDocker) ?? '';
    expect(fixed).toBe(
      'FROM node:22-alpine\nWORKDIR /app\nUSER node\nCMD ["node", "dist/index.js"]\n'
    );
    expect(findings[0]?.autoFix?.apply(fixed)).toBe(fixed);

    const alpineFindings = scanDockerfile(
      { absolutePath: '/tmp/api/Dockerfile', relativePath: 'Dockerfile', kind: 'dockerfile' },
      'FROM alpine:3.20\nCMD ["sh"]\n'
    );
    expect(alpineFindings[0]?.autoFix).toBeUndefined();
  });
});
