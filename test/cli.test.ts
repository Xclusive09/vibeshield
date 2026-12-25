import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync, spawn } from 'node:child_process';
import { tmpdir } from 'node:os';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { makeProject, removeDir, startStubLlm, type StubLlm } from './helpers/fixtures.js';
import type { Finding } from '../src/types/index.js';

// End-to-end tests against the built CLI. `npm test` builds first (see the pretest script).
const CLI = resolve(__dirname, '../dist/index.js');

const SOURCE = [
  'const apiKey = "sk-live-1234567890abcdef";',
  'const token = Math.random().toString(36);',
  'eval("1");',
].join('\n');

let home: string;
let project: string;
let stub: StubLlm | undefined;

// Must be async: the stub LLM server lives in this process, so a blocking spawn would deadlock it.
function run(
  args: string[],
  extraEnv: Record<string, string> = {},
): Promise<{ code: number | null; out: string }> {
  return new Promise((resolvePromise, reject) => {
    // A private HOME keeps the developer's real ~/.config/vibeshield out of the tests.
    const child = spawn(process.execPath, [CLI, ...args], {
      cwd: project,
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        NO_COLOR: '1',
        VIBESHIELD_BASE_URL: '',
        VIBESHIELD_MODEL: '',
        ...extraEnv,
      },
    });
    let out = '';
    child.stdout.on('data', (chunk) => (out += chunk));
    child.stderr.on('data', (chunk) => (out += chunk));
    child.on('error', reject);
    child.on('close', (code) => resolvePromise({ code, out }));
  });
}

function state<T>(file: string): T {
  const data = join(project, '.vibeshield', 'data');
  return JSON.parse(readFileSync(join(data, readdirSync(data)[0], file), 'utf-8')) as T;
}

beforeAll(() => {
  if (!existsSync(CLI)) throw new Error('dist/index.js is missing: run `npm run build` first');
  home = makeProject({});
});
afterAll(() => removeDir(home));
afterEach(async () => {
  await stub?.close();
  stub = undefined;
  removeDir(project);
});

describe('scan', () => {
  it('runs all six rules by default and re-scans every time', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    const first = await run(['scan', '.']);
    expect(first.code).toBe(0);
    expect(first.out).toContain('with 6 rules');
    expect(first.out).toContain('Found 3 candidate site(s)');

    const second = await run(['scan', '.', '--force']);
    expect(second.code).toBe(0);
    expect(second.out).toContain('Found 3 candidate site(s)');
    expect(second.out).not.toContain('Skipping');
  });

  it('honours --rules and warns about unknown names', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    const result = await run(['scan', '.', '--rules', 'unsafe-eval,bogus']);
    expect(result.out).toContain('unknown rule(s) ignored: bogus');
    expect(result.out).toContain('Found 1 candidate site(s)');
  });
});

describe('pipeline', () => {
  it('runs scan to report through an OpenAI-compatible endpoint', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm();
    const llm = ['--provider', 'ollama', '--model', 'stub', '--base-url', stub.url];

    expect((await run(['scan', '.'])).code).toBe(0);
    expect((await run(['process', '.', ...llm])).out).toContain('3 suspect(s)');
    expect((await run(['triage', '.', ...llm])).out).toContain('P1: 3');
    expect((await run(['revalidate', '.', ...llm])).out).toContain('3 confirmed');
    expect((await run(['report', '.'])).code).toBe(0);

    // Ollama must be reached on the chat-completions route, with /v1 added to the base URL.
    expect(new Set(stub.paths)).toEqual(new Set(['/v1/chat/completions']));

    const sarif = state<{ runs: { tool: { driver: { name: string } }; results: unknown[] }[] }>(
      'report.sarif.json',
    );
    expect(sarif.runs[0].tool.driver.name).toBe('Vibeshield');
    expect(sarif.runs[0].results).toHaveLength(3);
  });

  it('fails loudly and keeps candidates when every LLM call fails', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm({ fail: true });
    await run(['scan', '.']);

    const result = await run([
      'process',
      '.',
      '--provider',
      'ollama',
      '--model',
      'stub',
      '--base-url',
      stub.url,
    ]);
    expect(result.code).toBe(1);
    expect(result.out).toContain('3/3 candidate(s) could not be reviewed');

    const findings = state<Finding[]>('findings.json');
    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.status === 'UNREVIEWED')).toBe(true);
  }, 30_000);

  it('refuses to run a cloud provider without an API key', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    await run(['scan', '.']);
    const result = await run(['process', '.', '--provider', 'openai'], { OPENAI_API_KEY: '' });
    expect(result.code).toBe(1);
    expect(result.out).toContain('No API key found for openai');
  });
});

describe('run', () => {
  it('runs the whole pipeline in one command and prints the findings', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm();

    const result = await run([
      'run',
      '.',
      '--provider',
      'ollama',
      '--model',
      'stub',
      '--base-url',
      stub.url,
    ]);

    expect(result.code).toBe(0);
    expect(result.out).toContain('Scan: 3 candidate site(s) in 1 file(s), 6 rules');
    expect(result.out).toContain('Review: 3 suspect(s), 0 false positive(s)');
    expect(result.out).toContain('Triage: P1 3');
    expect(result.out).toContain('Revalidate: 3 confirmed, 0 more dismissed');
    expect(result.out).toContain('Findings');
    expect(result.out).toContain('app.ts:3');
    expect(result.out).toContain('stub explanation');
    expect(result.out).toContain(
      'Summary: 3 confirmed (P1 3), 0 dismissed as false positive, 0 not reviewed',
    );
    expect(result.out).toContain('report.sarif.json');

    const report = state<Finding[]>('report.json');
    expect(report.map((f) => f.status)).toEqual(['CONFIRMED', 'CONFIRMED', 'CONFIRMED']);
    expect(
      state<{ runs: { results: unknown[] }[] }>('report.sarif.json').runs[0].results,
    ).toHaveLength(3);
  });

  it('is the default command', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm();

    const result = await run(['--provider', 'ollama', '--model', 'stub', '--base-url', stub.url]);

    expect(result.code).toBe(0);
    expect(result.out).toContain('Summary: 3 confirmed');
  });

  it('honours --rules and --format', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm();

    const result = await run([
      'run',
      '.',
      '--rules',
      'unsafe-eval',
      '--format',
      'sarif',
      '--provider',
      'ollama',
      '--model',
      'stub',
      '--base-url',
      stub.url,
    ]);

    expect(result.code).toBe(0);
    expect(result.out).toContain('Summary: 1 confirmed');
    expect(result.out).toContain('report.sarif.json');
    expect(result.out).not.toContain('report.md');
  });

  it('needs no LLM or API key when the scan finds nothing, and still writes reports', async () => {
    project = makeProject({ 'app.ts': 'export const answer = 42;' });

    const result = await run(['run', '.', '--provider', 'openai'], { OPENAI_API_KEY: '' });

    expect(result.code).toBe(0);
    expect(result.out).toContain('No candidate sites found.');
    expect(state<Finding[]>('report.json')).toEqual([]);
    expect(state<{ runs: { results: unknown[] }[] }>('report.sarif.json').runs[0].results).toEqual(
      [],
    );
  });

  it('replaces the results of an earlier run instead of reporting stale findings', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm();
    const llm = ['--provider', 'ollama', '--model', 'stub', '--base-url', stub.url];

    expect((await run(['run', '.', ...llm])).out).toContain('Summary: 3 confirmed');

    writeFileSync(join(project, 'app.ts'), 'export const answer = 42;');
    const second = await run(['run', '.', ...llm]);

    expect(second.out).toContain('No candidate sites found.');
    expect(state<Finding[]>('report.json')).toEqual([]);
  });

  it('exits 1 when every LLM call fails', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm({ fail: true });

    const result = await run([
      'run',
      '.',
      '--provider',
      'ollama',
      '--model',
      'stub',
      '--base-url',
      stub.url,
    ]);

    expect(result.code).toBe(1);
    expect(result.out).toContain('3/3 candidate(s) could not be reviewed');
    expect(result.out).not.toContain('Summary:');
  }, 30_000);

  it('exits 1 with a clear message when candidates exist but no API key is configured', async () => {
    project = makeProject({ 'app.ts': SOURCE });

    const result = await run(['run', '.', '--provider', 'openai'], { OPENAI_API_KEY: '' });

    expect(result.code).toBe(1);
    expect(result.out).toContain('No API key found for openai');
  });
});

describe('ci mode', () => {
  const llm = () => ['--provider', 'ollama', '--model', 'stub', '--base-url', stub!.url];

  it('exits 2 when a new finding reaches the --fail-on threshold, 0 when below it', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm(); // the stub rates everything P1

    const failing = await run(['run', '.', '--fail-on', 'P1', ...llm()]);
    expect(failing.code).toBe(2);
    expect(failing.out).toContain('Failed --fail-on P1: 3 new finding(s) at P1 or above.');

    const passing = await run(['run', '.', '--fail-on', 'p0', ...llm()]);
    expect(passing.code).toBe(0);

    // The same threshold can be applied to an existing report.
    expect((await run(['report', '.', '--fail-on', 'P2'])).code).toBe(2);
  });

  it('rejects an unknown severity before doing any work', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm();

    const result = await run(['run', '.', '--fail-on', 'critical', ...llm()]);
    expect(result.code).toBe(1);
    expect(result.out).toContain("Unknown severity 'critical'");
    expect(stub.paths).toEqual([]);
  });

  it('answers a repeated run from the verdict cache, unless --no-cache is given', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm();

    const first = await run(['run', '.', ...llm()]);
    expect(first.out).toContain('LLM: 9 call(s), 0 answered from cache');
    expect(stub.paths).toHaveLength(9);

    const second = await run(['run', '.', ...llm()]);
    expect(second.out).toContain('LLM: 0 call(s), 9 answered from cache');
    expect(second.out).toContain('Summary: 3 confirmed');
    expect(stub.paths).toHaveLength(9);

    const third = await run(['run', '.', '--no-cache', ...llm()]);
    expect(third.out).toContain('LLM: 9 call(s), 0 answered from cache');
    expect(stub.paths).toHaveLength(18);
  });

  it('keeps baselined findings out of the failure count and reports only new ones', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm();

    await run(['run', '.', ...llm()]);
    const baseline = await run(['baseline', '.']);
    expect(baseline.code).toBe(0);
    expect(baseline.out).toContain('with 3 finding(s)');
    expect(existsSync(join(project, '.vibeshield-baseline.json'))).toBe(true);

    const known = await run(['run', '.', '--fail-on', 'LOW', ...llm()]);
    expect(known.code).toBe(0);
    expect(known.out).toContain('Summary: 0 confirmed');
    expect(known.out).toContain('3 in baseline');

    // Lines move down and one new problem appears: only the new one counts.
    writeFileSync(join(project, 'app.ts'), `// header\n\n${SOURCE}\nnew Function("return 1");\n`);
    const changed = await run(['run', '.', '--fail-on', 'LOW', ...llm()]);
    expect(changed.code).toBe(2);
    expect(changed.out).toContain('Summary: 1 confirmed (P1 1)');
    expect(changed.out).toContain('3 in baseline');
    expect(changed.out).toContain('Failed --fail-on LOW: 1 new finding(s)');
  });

  it('fails clearly on a corrupt baseline file instead of ignoring it', async () => {
    project = makeProject({ 'app.ts': SOURCE, '.vibeshield-baseline.json': '{ not json' });
    stub = await startStubLlm();

    const result = await run(['run', '.', ...llm()]);
    expect(result.code).toBe(1);
    expect(result.out).toContain('Could not read the baseline file');
  });

  it('reports suppressed sites without sending them to the LLM', async () => {
    project = makeProject({
      'app.ts': 'eval("1"); // vibeshield-ignore unsafe-eval -- fixed input\nnew Function("x");\n',
    });
    stub = await startStubLlm();

    const result = await run(['run', '.', '--fail-on', 'P0', ...llm()]);
    expect(result.code).toBe(0);
    expect(result.out).toContain('Scan: 1 candidate site(s)');
    expect(result.out).toContain('Suppressed by vibeshield-ignore: 1');
    expect(result.out).toContain('(fixed input)');
    expect(result.out).toContain('1 suppressed');
    expect(stub.paths).toHaveLength(3);

    const report = state<Finding[]>('report.json');
    expect(report.map((f) => f.status).sort()).toEqual(['CONFIRMED', 'SUPPRESSED']);
  });

  it('with --diff, only scans files changed since the given ref', async () => {
    project = makeProject({ 'old.ts': 'eval("old");', 'keep.ts': 'export const a = 1;' });
    const git = (...args: string[]) =>
      execFileSync(
        'git',
        ['-c', 'user.name=test', '-c', 'user.email=test@example.invalid', ...args],
        {
          cwd: project,
          stdio: 'pipe',
        },
      );
    git('init', '-q', '-b', 'main');
    git('add', '.');
    git('commit', '-q', '-m', 'initial');
    git('checkout', '-q', '-b', 'feature');
    writeFileSync(join(project, 'committed.ts'), 'eval("committed");');
    git('add', '.');
    git('commit', '-q', '-m', 'change');
    writeFileSync(join(project, 'untracked.ts'), 'eval("untracked");');
    writeFileSync(join(project, 'keep.ts'), 'export const a = 2; eval("modified");');

    const result = await run(['scan', '.', '--diff', 'main']);
    expect(result.code).toBe(0);
    expect(result.out).toContain('Found 3 candidate site(s) across 3 file(s)');

    const scanned = state<{ candidates: { snippet: string }[] }>('files.json').candidates;
    expect(scanned.map((c) => c.snippet).sort()).toEqual([
      'eval("committed");',
      'eval("untracked");',
      'export const a = 2; eval("modified");',
    ]);
  });

  it('with --diff outside a git repository, fails with a clear message', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    const result = await run(['scan', '.', '--diff', 'main'], {
      GIT_CEILING_DIRECTORIES: tmpdir(),
    });
    expect(result.code).toBe(1);
    expect(result.out).toContain("Could not list files changed since 'main'");
  });
});

describe('config file', () => {
  it.skipIf(process.platform === 'win32')('is not created by scanning', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    await run(['scan', '.']);
    expect(existsSync(join(home, '.config', 'vibeshield', 'config.json'))).toBe(false);
    expect(statSync(join(project, '.vibeshield')).isDirectory()).toBe(true);
  });
});
