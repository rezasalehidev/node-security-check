import { describe, expect, it } from 'vitest';
import { parseSourceAst } from '../src/astUtils.js';
import { runAuthAndHttpRules } from '../src/rules/astAuthAndHttp.js';
import { runSecretsAndNetworkRules } from '../src/rules/astSecretsAndNet.js';
import { scanDockerfile, scanGitignore } from '../src/rules/configAndDocker.js';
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
});
