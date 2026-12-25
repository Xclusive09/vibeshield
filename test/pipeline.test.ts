import { describe, expect, it } from 'vitest';
import { evaluatePolicy, mapLimit, parseSeverity, StageError } from '../src/pipeline.js';
import type { Finding } from '../src/types/index.js';

function finding(overrides: Partial<Finding>): Finding {
  return {
    id: 'aaaaaaaaaaaaaaaa',
    ruleId: 'raw-sql',
    filePath: 'src/db.ts',
    lineStart: 3,
    lineEnd: 3,
    snippet: 'db.query(`...`)',
    vulnerabilityDescription: 'SQL injection',
    recommendedFix: 'use parameters',
    status: 'CONFIRMED',
    severity: 'P1',
    ...overrides,
  };
}

describe('evaluatePolicy', () => {
  it('fails on a confirmed finding at the threshold', () => {
    expect(evaluatePolicy([finding({ severity: 'P1' })], 'P1').failed).toBe(true);
  });

  it('fails on a finding more severe than the threshold', () => {
    expect(evaluatePolicy([finding({ severity: 'P0' })], 'P2').failed).toBe(true);
  });

  it('passes when every finding is below the threshold', () => {
    expect(
      evaluatePolicy([finding({ severity: 'P2' }), finding({ severity: 'LOW' })], 'P1').failed,
    ).toBe(false);
  });

  it('ignores baselined findings, false positives and suppressed sites', () => {
    const report = [
      finding({ severity: 'P0', baselined: true }),
      finding({ severity: 'P0', status: 'FALSE_POSITIVE' }),
      finding({ severity: 'P0', status: 'SUPPRESSED' }),
    ];
    expect(evaluatePolicy(report, 'LOW').failed).toBe(false);
  });

  it('fails when a candidate was never reviewed, whatever the threshold', () => {
    const result = evaluatePolicy([finding({ status: 'UNREVIEWED', severity: undefined })], 'P0');
    expect(result.failed).toBe(true);
    expect(result.blocking).toEqual([]);
    expect(result.unreviewed).toHaveLength(1);
  });

  it('treats a finding with no severity as P2', () => {
    expect(evaluatePolicy([finding({ severity: undefined })], 'P2').failed).toBe(true);
    expect(evaluatePolicy([finding({ severity: undefined })], 'P1').failed).toBe(false);
  });
});

describe('parseSeverity', () => {
  it('accepts any case', () => {
    expect(parseSeverity('p1')).toBe('P1');
    expect(parseSeverity('low')).toBe('LOW');
  });

  it('rejects unknown values', () => {
    expect(() => parseSeverity('critical')).toThrow(StageError);
  });
});

describe('mapLimit', () => {
  it('keeps the input order and respects the limit', async () => {
    let running = 0;
    let peak = 0;
    const result = await mapLimit([30, 5, 20, 1, 10], 2, async (ms, index) => {
      peak = Math.max(peak, ++running);
      await new Promise((resolve) => setTimeout(resolve, ms));
      running--;
      return index;
    });
    expect(result).toEqual([0, 1, 2, 3, 4]);
    expect(peak).toBe(2);
  });

  it('handles an empty list', async () => {
    expect(await mapLimit([], 4, async () => 1)).toEqual([]);
  });
});
