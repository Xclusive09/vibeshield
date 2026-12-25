import { Command } from 'commander';
import { resolve } from 'node:path';
import ora from 'ora';
import { DEFAULT_RULES, loadConfig, saveConfig, getProjectDir, writeStateFile } from '../config.js';
import { scanDirectory } from '../parsers/ast-parser.js';
import type { ScanState } from '../types/index.js';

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
  .action(async (path: string, opts: { rules?: string; force?: boolean }) => {
    const targetPath = resolve(path);
    const rules = opts.rules
      ? opts.rules
          .split(',')
          .map((r) => r.trim())
          .filter(Boolean)
      : [...DEFAULT_RULES];
    const config = loadConfig({ targetPath, rules });
    saveConfig(config);

    const spinner = ora(`Scanning ${targetPath} with ${config.rules.length} rules...`).start();

    try {
      const candidates = scanDirectory(targetPath, config.rules);

      const state: ScanState = {
        projectId: config.projectId,
        scannedAt: new Date().toISOString(),
        candidates,
      };

      const projectDir = getProjectDir(config.targetPath, config.projectId);
      writeStateFile(projectDir, 'files.json', state);

      spinner.succeed(
        `Scan complete. Found ${candidates.length} candidate site(s) across ${new Set(candidates.map((c) => c.filePath)).size} file(s).`,
      );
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
