import { afterEach, describe, expect, it } from 'vitest';
import { scanDirectory } from '../src/parsers/ast-parser.js';
import { makeProject, removeDir } from './helpers/fixtures.js';

const ALL_RULES = [
  'raw-sql',
  'missing-validation',
  'unsafe-eval',
  'hardcoded-secret',
  'unguarded-endpoint',
  'insecure-random',
];

let dir: string | undefined;
afterEach(() => {
  if (dir) removeDir(dir);
  dir = undefined;
});

function scan(source: string, rules: string[] = ALL_RULES, file = 'app.ts') {
  dir = makeProject({ [file]: source });
  return scanDirectory(dir, rules).map((c) => `${c.ruleId}:${c.lineStart}`);
}

describe('raw-sql', () => {
  it('flags a query built from an interpolated template literal', () => {
    expect(
      scan(
        'export const q = (db: any, id: string) => db.query(`select * from u where id = ${id}`);',
      ),
    ).toEqual(['raw-sql:1']);
  });

  it('ignores parameterised queries and static templates', () => {
    expect(
      scan(
        'export const q = (db: any, id: string) => [db.query("select * from u where id = $1", [id]), db.query(`select 1`)];',
      ),
    ).toEqual([]);
  });
});

describe('unsafe-eval', () => {
  it('flags eval() and new Function()', () => {
    expect(scan('eval("1");\nnew Function("return 1");')).toEqual([
      'unsafe-eval:1',
      'unsafe-eval:2',
    ]);
  });
});

describe('hardcoded-secret', () => {
  it('flags a long string literal assigned to a secret-looking name', () => {
    expect(scan('const apiKey = "sk-live-1234567890abcdef";')).toEqual(['hardcoded-secret:1']);
  });

  it('ignores short values, env lookups and unrelated names', () => {
    expect(
      scan(
        'const apiKey = process.env.API_KEY;\nconst token = "short";\nconst title = "a perfectly ordinary string";',
      ),
    ).toEqual([]);
  });
});

describe('missing-validation', () => {
  it('flags a request body typed as any', () => {
    expect(scan('export function create(body: any) { return body; }')).toEqual([
      'missing-validation:1',
    ]);
  });

  it('ignores a typed body', () => {
    expect(
      scan('interface Dto { a: string }\nexport function create(body: Dto) { return body; }'),
    ).toEqual([]);
  });
});

// These two rules walk up the tree, so they only work if the traversal sets parent pointers.
describe('insecure-random', () => {
  it('flags Math.random() feeding a token', () => {
    expect(scan('const token = Math.random().toString(36);')).toEqual(['insecure-random:1']);
  });

  it('ignores Math.random() in a non-security context', () => {
    expect(scan('const jitter = Math.random() * 100;')).toEqual([]);
  });
});

describe('unguarded-endpoint', () => {
  const decorators = 'declare const Get: any, UseGuards: any, AuthGuard: any;\n';

  it('flags a route handler in a class with no guard', () => {
    expect(scan(`${decorators}class C {\n  @Get() list() {}\n}`)).toEqual(['unguarded-endpoint:3']);
  });

  it('ignores a class protected by UseGuards', () => {
    expect(scan(`${decorators}@UseGuards(AuthGuard)\nclass C {\n  @Get() list() {}\n}`)).toEqual(
      [],
    );
  });
});

describe('scanDirectory', () => {
  it('only runs the rules it is given', () => {
    const source = 'eval("1");\nconst apiKey = "sk-live-1234567890abcdef";';
    expect(scan(source, ['unsafe-eval'])).toEqual(['unsafe-eval:1']);
  });

  it('skips node_modules and non-JS files', () => {
    dir = makeProject({
      'node_modules/pkg/index.js': 'eval("1");',
      'notes.md': 'eval("1");',
      'src/a.js': 'eval("1");',
    });
    const found = scanDirectory(dir, ALL_RULES);
    expect(found).toHaveLength(1);
    expect(found[0].filePath.endsWith('a.js')).toBe(true);
  });

  it('keeps going when one file fails to parse', () => {
    dir = makeProject({ 'broken.ts': 'const = ;', 'ok.ts': 'eval("1");' });
    expect(scanDirectory(dir, ALL_RULES).map((c) => c.ruleId)).toEqual(['unsafe-eval']);
  });

  it('captures the flagged line and numbered context', () => {
    dir = makeProject({ 'a.ts': 'const a = 1;\neval("1");\n' });
    const [candidate] = scanDirectory(dir, ['unsafe-eval']);
    expect(candidate.snippet).toBe('eval("1");');
    expect(candidate.context).toContain('2: eval("1");');
  });
});
