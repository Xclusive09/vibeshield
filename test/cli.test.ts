import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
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

function run(args: string[]) {
  // A private HOME keeps the developer's real ~/.config/vibeshield out of the tests.
  const result = spawnSync(process.execPath, [CLI, ...args], {
    cwd: project,
    encoding: 'utf-8',
    env: {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      NO_COLOR: '1',
      VIBESHIELD_BASE_URL: '',
      VIBESHIELD_MODEL: '',
    },
  });
  return { code: result.status, out: `${result.stdout}${result.stderr}` };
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
  it('runs all six rules by default and re-scans every time', () => {
    project = makeProject({ 'app.ts': SOURCE });
    const first = run(['scan', '.']);
    expect(first.code).toBe(0);
    expect(first.out).toContain('with 6 rules');
    expect(first.out).toContain('Found 3 candidate site(s)');

    const second = run(['scan', '.', '--force']);
    expect(second.code).toBe(0);
    expect(second.out).toContain('Found 3 candidate site(s)');
    expect(second.out).not.toContain('Skipping');
  });

  it('honours --rules and warns about unknown names', () => {
    project = makeProject({ 'app.ts': SOURCE });
    const result = run(['scan', '.', '--rules', 'unsafe-eval,bogus']);
    expect(result.out).toContain('unknown rule(s) ignored: bogus');
    expect(result.out).toContain('Found 1 candidate site(s)');
  });
});

describe('pipeline', () => {
  it('runs scan to report through an OpenAI-compatible endpoint', async () => {
    project = makeProject({ 'app.ts': SOURCE });
    stub = await startStubLlm();
    const llm = ['--provider', 'ollama', '--model', 'stub', '--base-url', stub.url];

    expect(run(['scan', '.']).code).toBe(0);
    expect(run(['process', '.', ...llm]).out).toContain('3 suspect(s)');
    expect(run(['triage', '.', ...llm]).out).toContain('P1: 3');
    expect(run(['revalidate', '.', ...llm]).out).toContain('3 confirmed');
    expect(run(['report', '.']).code).toBe(0);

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
    run(['scan', '.']);

    const result = run([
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

  it('refuses to run a cloud provider without an API key', () => {
    project = makeProject({ 'app.ts': SOURCE });
    run(['scan', '.']);
    const env = { OPENAI_API_KEY: process.env.OPENAI_API_KEY };
    delete process.env.OPENAI_API_KEY;
    const result = run(['process', '.', '--provider', 'openai']);
    process.env.OPENAI_API_KEY = env.OPENAI_API_KEY;
    expect(result.code).toBe(1);
    expect(result.out).toContain('No API key found for openai');
  });
});

describe('config file', () => {
  it.skipIf(process.platform === 'win32')('is not created by scanning', () => {
    project = makeProject({ 'app.ts': SOURCE });
    run(['scan', '.']);
    expect(existsSync(join(home, '.config', 'vibeshield', 'config.json'))).toBe(false);
    expect(statSync(join(project, '.vibeshield')).isDirectory()).toBe(true);
  });
});
