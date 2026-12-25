import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { DepsReport } from '../src/deps/types.js';
import { CLEAN, MALICIOUS } from './helpers/deps-corpus.js';
import { makeProject, removeDir, startStubLlm, startStubRegistry } from './helpers/fixtures.js';

const CLI = resolve(__dirname, '../dist/index.js');

type Closable = { url: string; paths: string[]; close: () => Promise<void> };
let home: string;
let project: string;
const open: Closable[] = [];

function run(
  args: string[],
  env: Record<string, string> = {},
): Promise<{ code: number | null; out: string }> {
  return new Promise((done, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      cwd: project,
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        NO_COLOR: '1',
        GEMINI_API_KEY: '',
        GOOGLE_API_KEY: '',
        ...env,
      },
    });
    let out = '';
    child.stdout.on('data', (chunk) => (out += chunk));
    child.stderr.on('data', (chunk) => (out += chunk));
    child.on('error', reject);
    child.on('close', (code) => done({ code, out }));
  });
}

function report(): DepsReport {
  const data = join(project, '.vibeshield', 'data');
  return JSON.parse(
    readFileSync(join(data, readdirSync(data)[0], 'deps-report.json'), 'utf-8'),
  ) as DepsReport;
}

/** A project with a package-lock.json and the given packages "installed" as plain text files. */
function npmProject(
  packages: { name: string; version: string; pkg?: (typeof CLEAN)[number] }[],
): string {
  const files: Record<string, string> = {};
  const lock: Record<string, unknown> = {
    '': { dependencies: Object.fromEntries(packages.map((p) => [p.name, p.version])) },
  };
  for (const { name, version, pkg } of packages) {
    lock[`node_modules/${name}`] = { version };
    if (pkg) {
      files[`node_modules/${name}/package.json`] = JSON.stringify({
        name,
        version,
        ...pkg.manifest,
      });
      for (const file of pkg.files) files[`node_modules/${name}/${file.path}`] = file.content;
    }
  }
  files['package-lock.json'] = JSON.stringify({ lockfileVersion: 3, packages: lock });
  return makeProject(files);
}

async function services(options: Parameters<typeof startStubRegistry>[0] = {}) {
  const stub = await startStubRegistry(options);
  open.push(stub);
  return { stub, env: { VIBESHIELD_OSV_URL: stub.url, VIBESHIELD_NPM_REGISTRY: stub.url } };
}

beforeAll(() => {
  if (!existsSync(CLI)) throw new Error('dist/index.js is missing: run `npm run build` first');
  home = makeProject({});
});
afterAll(() => removeDir(home));
afterEach(async () => {
  await Promise.all(open.splice(0).map((s) => s.close()));
  removeDir(project);
});

describe('deps', () => {
  it('reports known vulnerabilities and known-malicious packages from OSV', async () => {
    project = npmProject([
      { name: 'lodash', version: '4.17.15' },
      { name: 'evil-pkg', version: '1.0.0' },
      { name: 'fine', version: '1.0.0' },
    ]);
    const { stub, env } = await services({
      advisories: {
        'lodash@4.17.15': [
          {
            id: 'GHSA-test-0001',
            summary: 'Command Injection in lodash',
            severity: 'HIGH',
            fixed: '4.17.21',
          },
        ],
        'evil-pkg@1.0.0': [{ id: 'MAL-2026-1', summary: 'Malicious code in evil-pkg (npm)' }],
      },
    });

    const result = await run(['deps', '.', '--fail-on', 'P1'], env);

    expect(result.out).toContain('3 package(s) from 1 lockfile(s) checked');
    expect(result.out).toMatch(/P0\s+malicious\s+evil-pkg@1\.0\.0\s+MAL-2026-1/);
    expect(result.out).toMatch(/P1\s+vulnerability\s+lodash@4\.17\.15\s+GHSA-test-0001/);
    expect(result.out).toContain('(fixed in 4.17.21)');
    expect(result.out).toContain('Summary: 2 finding(s) (P0 1, P1 1)');
    expect(result.out).toContain('Failed --fail-on P1: 2 finding(s) at P1 or above.');
    expect(result.code).toBe(2);

    // Only names and versions were sent.
    expect(stub.paths.filter((p) => p.startsWith('/v1/'))).toEqual([
      '/v1/querybatch',
      '/v1/vulns/GHSA-test-0001',
      '/v1/vulns/MAL-2026-1',
    ]);
    const sarif = JSON.parse(
      readFileSync(
        join(
          project,
          '.vibeshield',
          'data',
          readdirSync(join(project, '.vibeshield', 'data'))[0],
          'deps-report.sarif.json',
        ),
        'utf-8',
      ),
    ) as {
      runs: {
        results: {
          ruleId: string;
          locations: { physicalLocation: { artifactLocation: { uri: string } } }[];
        }[];
      }[];
    };
    expect(sarif.runs[0].results.map((r) => r.ruleId).sort()).toEqual([
      'dependency-malicious',
      'dependency-vulnerability',
    ]);
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      'package-lock.json',
    );
  });

  it('answers a second run from the OSV cache', async () => {
    project = npmProject([{ name: 'fine', version: '1.0.0' }]);
    const { stub, env } = await services();
    await run(['deps', '.'], env);
    const before = stub.paths.length;
    const second = await run(['deps', '.'], env);
    expect(second.code).toBe(0);
    expect(stub.paths.length).toBe(before);
  });

  it('flags installed packages by behaviour and passes clean ones, without any LLM', async () => {
    project = npmProject([
      ...MALICIOUS.map((pkg) => ({ name: pkg.name, version: '1.0.0', pkg })),
      ...CLEAN.map((pkg) => ({ name: pkg.name, version: '1.0.0', pkg })),
    ]);
    // Registry metadata exists for every package, so nothing is "incomplete".
    const packages = Object.fromEntries(
      [...MALICIOUS, ...CLEAN].map((pkg) => [
        pkg.name,
        { '1.0.0': { files: {}, publishedAt: '2020-01-01T00:00:00Z' } },
      ]),
    );
    const { env } = await services({ packages });

    const result = await run(['deps', '.'], env);
    const flagged = report()
      .findings.filter((f) => f.kind === 'suspicious')
      .map((f) => f.name)
      .sort();

    expect(flagged).toEqual(MALICIOUS.map((pkg) => pkg.name).sort());
    expect(result.out).toContain('LLM review skipped');
    expect(result.out).toContain(
      'No LLM was used: suspicious packages are rated by heuristics alone.',
    );
    expect(result.code).toBe(0);
  });

  it('lets an LLM dismiss a soft finding but never one with a hard signal', async () => {
    const soft = MALICIOUS.find((p) => p.name === 'corpus-env-exfil')!; // no hard signal
    const hard = MALICIOUS.find((p) => p.name === 'corpus-install-stealer')!;
    project = npmProject([
      { name: soft.name, version: '1.0.0', pkg: soft },
      { name: hard.name, version: '1.0.0', pkg: hard },
    ]);
    const { env } = await services({
      packages: {
        [soft.name]: { '1.0.0': { files: {} } },
        [hard.name]: { '1.0.0': { files: {} } },
      },
    });
    const llm = await startStubLlm({ packageVerdict: 'benign' });
    open.push(llm);

    const result = await run(
      [
        'deps',
        '.',
        '--provider',
        'ollama',
        '--model',
        'stub',
        '--base-url',
        llm.url,
        '--fail-on',
        'P1',
      ],
      env,
    );
    const findings = report().findings;

    expect(findings.find((f) => f.name === soft.name)?.dismissed).toBe(true);
    const kept = findings.find((f) => f.name === hard.name)!;
    expect(kept.dismissed).toBeUndefined();
    expect(kept.severity).toBe('P1');
    expect(kept.details).toContain('a hard signal keeps this finding open');
    expect(result.out).toContain('1 dismissed after review');
    expect(result.code).toBe(2);
  });

  it('raises a package to P0 when the LLM calls it malicious', async () => {
    const pkg = MALICIOUS.find((p) => p.name === 'corpus-env-exfil')!;
    project = npmProject([{ name: pkg.name, version: '1.0.0', pkg }]);
    const { env } = await services({ packages: { [pkg.name]: { '1.0.0': { files: {} } } } });
    const llm = await startStubLlm({ packageVerdict: 'malicious' });
    open.push(llm);

    await run(['deps', '.', '--provider', 'ollama', '--model', 'stub', '--base-url', llm.url], env);
    const finding = report().findings[0];
    expect(finding.severity).toBe('P0');
    expect(finding.review).toEqual({ verdict: 'malicious', explanation: 'stub package review' });
  });

  it('says so, and fails the gate, when the vulnerability lookup cannot run', async () => {
    project = npmProject([{ name: 'fine', version: '1.0.0' }]);
    const { env } = await services({ osvDown: true });

    const plain = await run(['deps', '.'], env);
    expect(plain.code).toBe(0);
    expect(plain.out).toContain('Checks that could not run');
    expect(plain.out).toContain('Known-vulnerability lookup failed');

    const gated = await run(['deps', '.', '--fail-on', 'P0'], env);
    expect(gated.code).toBe(2);
    expect(gated.out).toContain('Failed --fail-on P0: 1 check(s) could not run.');
  });

  it('makes no network request with --offline, and still inspects installed packages', async () => {
    const pkg = MALICIOUS[0];
    project = npmProject([{ name: pkg.name, version: '1.0.0', pkg }]);
    const { stub, env } = await services();

    const result = await run(['deps', '.', '--offline'], env);
    expect(stub.paths).toEqual([]);
    expect(result.out).toContain('Offline: known-vulnerability and registry checks were skipped.');
    expect(report().findings.map((f) => f.name)).toEqual([pkg.name]);
  });

  it('with --diff, reviews a changed package from the registry and flags a new install script', async () => {
    project = makeProject({
      'package-lock.json': JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': {},
          'node_modules/widget': { version: '1.0.0' },
          'node_modules/steady': { version: '2.0.0' },
        },
      }),
    });
    const git = (...args: string[]) =>
      execFileSync(
        'git',
        ['-c', 'user.name=test', '-c', 'user.email=test@example.invalid', ...args],
        { cwd: project, stdio: 'pipe' },
      );
    git('init', '-q', '-b', 'main');
    git('add', '.');
    git('commit', '-q', '-m', 'initial');
    writeFileSync(
      join(project, 'package-lock.json'),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': {},
          'node_modules/widget': { version: '1.0.1' },
          'node_modules/steady': { version: '2.0.0' },
        },
      }),
    );

    const stealer = MALICIOUS[0];
    const { stub, env } = await services({
      packages: {
        widget: {
          '1.0.0': {
            files: {
              'package.json': '{"name":"widget","main":"index.js"}',
              'index.js': 'module.exports = 1;',
            },
            publisher: 'alice',
          },
          '1.0.1': {
            files: {
              'package.json': JSON.stringify({ name: 'widget', ...stealer.manifest }),
              ...Object.fromEntries(stealer.files.map((f) => [f.path, f.content])),
            },
            publisher: 'mallory',
            publishedAt: new Date().toISOString(),
          },
        },
      },
    });

    const result = await run(['deps', '.', '--diff', 'main', '--fail-on', 'P1'], env);
    const finding = report().findings.find((f) => f.name === 'widget')!;
    const ids = finding.signals.map((s) => s.id);

    expect(result.out).toContain('1 npm package(s) are new or changed since main.');
    expect(ids).toContain('new-install-script');
    expect(ids).toContain('install-script-credentials');
    expect(ids).toContain('recently-published');
    expect(ids).toContain('publisher-changed');
    expect(finding.version).toBe('1.0.1');
    expect(result.code).toBe(2);
    // The unchanged package was not downloaded.
    expect(stub.paths.some((p) => p.includes('steady'))).toBe(false);
  });

  it('reads several ecosystems in one run', async () => {
    project = makeProject({
      'requirements.txt': 'django==2.2.0\n',
      'backend/go.sum': 'golang.org/x/text v0.3.5 h1:abc=\n',
      'Cargo.lock':
        '[[package]]\nname = "time"\nversion = "0.1.43"\nsource = "registry+https://example.invalid"\n',
    });
    const { env } = await services({
      advisories: {
        'django@2.2.0': [
          { id: 'GHSA-test-0002', summary: 'SQL injection in Django', severity: 'CRITICAL' },
        ],
      },
    });

    const result = await run(['deps', '.'], env);
    expect(result.out).toContain('3 package(s) from 3 lockfile(s) checked');
    expect(result.out).toMatch(/P0\s+vulnerability\s+django@2\.2\.0/);
    expect(
      report()
        .lockfiles.map((l) => l.ecosystem)
        .sort(),
    ).toEqual(['Go', 'PyPI', 'crates.io']);
  });

  it('warns when there is nothing to check', async () => {
    project = makeProject({ 'README.md': '# empty' });
    const result = await run(['deps', '.', '--offline']);
    expect(result.code).toBe(0);
    expect(result.out).toContain('No lockfile or dependency manifest found.');
  });
});
