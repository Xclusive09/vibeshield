import { describe, expect, it } from 'vitest';
import { generateMarkdown, generateSarif } from '../src/commands/report.js';
import type { Finding } from '../src/types/index.js';
import { VERSION } from '../src/version.js';

function finding(overrides: Partial<Finding>): Finding {
  return {
    id: 'aaaaaaaaaaaaaaaa',
    ruleId: 'raw-sql',
    filePath: 'src/db.ts',
    lineStart: 3,
    lineEnd: 3,
    snippet: 'db.query(`...${id}`)',
    vulnerabilityDescription: 'SQL injection',
    recommendedFix: 'use parameters',
    status: 'CONFIRMED',
    severity: 'P0',
    ...overrides,
  };
}

const findings: Finding[] = [
  finding({}),
  finding({ ruleId: 'insecure-random', filePath: 'src\\win\\a.ts', severity: 'P2' }),
  finding({ ruleId: 'unsafe-eval', severity: 'LOW' }),
  finding({ ruleId: 'hardcoded-secret', status: 'FALSE_POSITIVE' }),
  finding({
    ruleId: 'unsafe-eval',
    filePath: 'src/later.ts',
    status: 'UNREVIEWED',
    severity: undefined,
  }),
];

interface SarifRun {
  tool: {
    driver: { name: string; version: string; informationUri: string; rules: { id: string }[] };
  };
  results: {
    ruleId: string;
    level: string;
    locations: { physicalLocation: { artifactLocation: { uri: string } } }[];
  }[];
}

describe('generateSarif', () => {
  const sarif = generateSarif(findings) as { version: string; runs: SarifRun[] };
  const run = sarif.runs[0];

  it('uses the SARIF 2.1.0 tool.driver shape', () => {
    expect(sarif.version).toBe('2.1.0');
    expect(run).not.toHaveProperty('toolDriver');
    expect(run.tool.driver.name).toBe('Vibeshield');
    expect(run.tool.driver.version).toBe(VERSION);
    expect(run.tool.driver.informationUri).toMatch(/^https:\/\/github\.com\//);
  });

  it('reports only confirmed findings and declares their rules', () => {
    expect(run.results.map((r) => r.ruleId)).toEqual(['raw-sql', 'insecure-random', 'unsafe-eval']);
    expect(run.tool.driver.rules.map((r) => r.id).sort()).toEqual([
      'insecure-random',
      'raw-sql',
      'unsafe-eval',
    ]);
  });

  it('maps severity to SARIF levels', () => {
    expect(run.results.map((r) => r.level)).toEqual(['error', 'warning', 'note']);
  });

  it('writes forward-slash URIs', () => {
    expect(run.results[1].locations[0].physicalLocation.artifactLocation.uri).toBe('src/win/a.ts');
  });
});

describe('generateMarkdown', () => {
  const md = generateMarkdown(findings, 'abc123', '2026-01-01T00:00:00.000Z');

  it('summarises counts and stamps the real version', () => {
    expect(md).toContain('**Confirmed:** 3 | **False Positives:** 1 | **Unreviewed:** 1');
    expect(md).toContain(`Vibeshield v${VERSION}`);
    expect(md).not.toContain('1.0.0-MVP');
  });

  it('lists unreviewed candidates so a failed LLM call is never invisible', () => {
    expect(md).toContain('## Unreviewed (LLM call failed)');
    expect(md).toContain('- unsafe-eval - src/later.ts:3');
  });

  it('still surfaces unreviewed candidates when nothing is confirmed', () => {
    const only = generateMarkdown([finding({ status: 'UNREVIEWED' })], 'abc123', 'now');
    expect(only).toContain('No confirmed vulnerabilities found.');
    expect(only).toContain('## Unreviewed (LLM call failed)');
  });
});

describe('version', () => {
  it('matches package.json', async () => {
    const pkg = (await import('../package.json', { with: { type: 'json' } })).default as {
      version: string;
    };
    expect(VERSION).toBe(pkg.version);
  });
});

describe('baseline and suppression in reports', () => {
  const mixed: Finding[] = [
    finding({ id: 'new0000000000000' }),
    finding({ id: 'old0000000000000', baselined: true, severity: 'P1' }),
    finding({ id: 'sup0000000000000', status: 'SUPPRESSED', suppressionReason: 'test fixture' }),
  ];

  it('gives every SARIF result a line-independent fingerprint', () => {
    const run = (generateSarif(mixed) as { runs: { results: Record<string, unknown>[] }[] })
      .runs[0];
    expect(run.results.map((r) => r.partialFingerprints)).toEqual([
      { 'vibeshield/v1': 'new0000000000000' },
      { 'vibeshield/v1': 'old0000000000000' },
      { 'vibeshield/v1': 'sup0000000000000' },
    ]);
  });

  it('marks baselined and suppressed results instead of hiding them', () => {
    const run = (generateSarif(mixed) as { runs: { results: Record<string, unknown>[] }[] })
      .runs[0];
    expect(run.results[0].baselineState).toBe('new');
    expect(run.results[0].suppressions).toBeUndefined();
    expect(run.results[1].baselineState).toBe('unchanged');
    expect(run.results[1].suppressions).toEqual([
      { kind: 'external', justification: 'In the Vibeshield baseline' },
    ]);
    expect(run.results[2].suppressions).toEqual([
      { kind: 'inSource', justification: 'test fixture' },
    ]);
  });

  it('separates them in the Markdown report', () => {
    const md = generateMarkdown(mixed, 'abc123', 'now');
    expect(md).toContain('**Confirmed:** 1 |');
    expect(md).toContain('**In baseline:** 1 | **Suppressed:** 1');
    expect(md).toContain('## In Baseline (known, not counted as new)');
    expect(md).toContain('reason: test fixture');
  });
});
