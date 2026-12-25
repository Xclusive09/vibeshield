import { afterEach, describe, expect, it } from 'vitest';
import { DEFAULT_RULES, generateProjectId, loadConfig, saveConfig } from '../src/config.js';
import { makeProject, removeDir } from './helpers/fixtures.js';

let dir: string | undefined;
afterEach(() => {
  if (dir) removeDir(dir);
  dir = undefined;
});

describe('loadConfig', () => {
  it('defaults to all six rules', () => {
    dir = makeProject({});
    expect(DEFAULT_RULES).toHaveLength(6);
    expect(loadConfig({ targetPath: dir }).rules).toEqual(DEFAULT_RULES);
  });

  it('lets an explicit rules override win over the saved project config', () => {
    dir = makeProject({});
    saveConfig({ ...loadConfig({ targetPath: dir }), rules: ['raw-sql'] });
    expect(loadConfig({ targetPath: dir }).rules).toEqual(['raw-sql']);
    expect(loadConfig({ targetPath: dir, rules: ['unsafe-eval'] }).rules).toEqual(['unsafe-eval']);
  });

  it('derives a stable project id from the path', () => {
    expect(generateProjectId('/a/b')).toBe(generateProjectId('/a/b'));
    expect(generateProjectId('/a/b')).not.toBe(generateProjectId('/a/c'));
    expect(generateProjectId('/a/b')).toMatch(/^[0-9a-f]{12}$/);
  });
});
