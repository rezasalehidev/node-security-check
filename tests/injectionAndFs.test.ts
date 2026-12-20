import { describe, expect, it } from 'vitest';
import { parseSourceAst } from '../src/astUtils.js';
import { runInjectionAndFsRules } from '../src/rules/astInjectionAndFs.js';
import type { NodeProjectProfile, ScannedFile } from '../src/types.js';

const MOCK_PROFILE: NodeProjectProfile = {
  rootDir: '/tmp/api',
  packageName: 'api-server',
  frameworks: ['express'],
  hasHelmet: true,
  hasRateLimit: false,
};

function makeCtx(filePath: string, content: string) {
  const file: ScannedFile = {
    absolutePath: `/tmp/api/${filePath}`,
    relativePath: filePath,
    kind: 'source',
  };
  return {
    file,
    content,
    sourceFile: parseSourceAst(file.absolutePath, content),
    profile: MOCK_PROFILE,
  };
}

describe('Node.js injection, SSRF & filesystem rules', () => {
  it('flags SQL injection, command injection, eval, SSRF, path traversal, ReDoS, and Object.assign', () => {
    const code = `
      import { exec } from 'node:child_process';
      async function handler(req: any, res: any) {
        await db.query(\`SELECT * FROM users WHERE id = \${req.params.id}\`);
        exec(\`ls \${req.query.dir}\`);
        eval(req.body.expr);
        await fetch(req.body.webhookUrl);
        fs.readFile(req.query.filePath, 'utf8', () => {});
        const re = new RegExp(req.query.q);
        Object.assign(user, req.body);
      }
    `;

    const findings = runInjectionAndFsRules(makeCtx('src/routes.ts', code));
    const ids = findings.map((f) => f.ruleId);

    expect(ids).toContain('NODE001');
    expect(ids).toContain('NODE002');
    expect(ids).toContain('NODE003');
    expect(ids).toContain('NODE004');
    expect(ids).toContain('NODE005');
    expect(ids).toContain('NODE010');
    expect(ids).toContain('NODE013');
  });

  it('allows parameterized queries, RegExp.exec, and static execFile calls', () => {
    const code = `
      const pattern = /abc/;
      async function safeHandler(userId: string) {
        const match = pattern.exec(userId);
        await db.query('SELECT * FROM users WHERE id = $1', [userId]);
        execFile('git', ['status'], { shell: false });
        return match;
      }
    `;

    const findings = runInjectionAndFsRules(makeCtx('src/safe.ts', code));
    expect(findings).toHaveLength(0);
  });

  it('detects NoSQL injection via raw req.body/req.query or $where without flagging Array.find', () => {
    const vulnerableCode = `
      async function searchUsers(req: any, res: any) {
        const users = await User.find(req.query);
        const one = await User.findOne(req.body);
        const evalQuery = await User.find({ $where: req.query.expr });
        return res.json({ users, one, evalQuery });
      }
    `;
    const vulnFindings = runInjectionAndFsRules(
      makeCtx('src/users.ts', vulnerableCode)
    );
    const noSqlFindings = vulnFindings.filter((f) => f.ruleId === 'NODE015');
    expect(noSqlFindings).toHaveLength(3);

    const safeCode = `
      async function safeSearch(req: any, items: Array<{ id: string }>) {
        const match = items.find((item) => item.id === req.params.id);
        const user = await User.findOne({ id: String(req.params.id) });
        return { match, user };
      }
    `;
    const safeFindings = runInjectionAndFsRules(makeCtx('src/safeUsers.ts', safeCode));
    expect(safeFindings).toHaveLength(0);
  });
});
