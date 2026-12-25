import { Command } from 'commander';
import { resolve } from 'node:path';
import { baselineStage } from '../pipeline.js';
import { fail } from './shared.js';

export const baselineCommand = new Command('baseline')
  .description(
    'Record the confirmed findings of the last run as known, so later runs report only new ones',
  )
  .argument('[path]', 'Target directory', '.')
  .option('--baseline <file>', 'Baseline file to write (default: .vibeshield-baseline.json)')
  .action(async (path: string, opts: { baseline?: string }) => {
    try {
      const result = baselineStage(resolve(path), opts.baseline);
      console.info(`Baseline written to ${result.path} with ${result.count} finding(s).`);
      console.info(
        'Commit this file. Findings listed in it are still reported, but never fail a run.',
      );
    } catch (error) {
      fail('Baseline failed', error);
    }
  });
