import { Command } from 'commander';
import { resolve } from 'node:path';
import ora from 'ora';
import { DEFAULT_RULES } from '../config.js';
import { parseRules, scanStage } from '../pipeline.js';

export const scanCommand = new Command('scan')
  .description('Run static AST analysis to identify candidate vulnerability sites')
  .argument('[path]', 'Target directory to scan', '.')
  .option(
    '-r, --rules <rules>',
    `Comma-separated rule names to run (default: ${DEFAULT_RULES.join(',')})`,
  )
  .option(
    '--force',
    'Re-scan even if a previous scan exists (kept for compatibility; scans are always fresh)',
  )
  .option('--diff <git-ref>', 'Only scan files that differ from this git ref (for example main)')
  .action(async (path: string, opts: { rules?: string; force?: boolean; diff?: string }) => {
    const targetPath = resolve(path);
    const rules = parseRules(opts.rules);
    const spinner = ora(`Scanning ${targetPath} with ${rules.length} rules...`).start();

    try {
      const { config, candidates, suppressed, fileCount } = await scanStage(targetPath, rules, {
        diff: opts.diff,
      });

      spinner.succeed(
        `Scan complete. Found ${candidates.length} candidate site(s) across ${fileCount} file(s).`,
      );
      if (suppressed.length > 0) {
        spinner.info(`${suppressed.length} site(s) suppressed by vibeshield-ignore comments.`);
      }
      spinner.info(`State saved to .vibeshield/data/${config.projectId}/files.json`);

      if (candidates.length > 0) {
        console.info('\nTop candidates:');
        const byFile = new Map<string, number>();
        for (const c of candidates) {
          byFile.set(c.filePath, (byFile.get(c.filePath) || 0) + 1);
        }
        for (const [file, count] of [...byFile.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5)) {
          console.info(`  ${file}: ${count} candidate(s)`);
        }
      }
    } catch (err) {
      spinner.fail(`Scan failed: ${(err as Error).message}`);
      process.exit(1);
    }
  });
