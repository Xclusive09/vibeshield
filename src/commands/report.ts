import { Command } from 'commander';
import { resolve } from 'node:path';
import ora from 'ora';
import { reportStage } from '../pipeline.js';
import { enforceFailOn, fail } from './shared.js';

export { generateMarkdown, generateSarif } from '../report-formats.js';

export const reportCommand = new Command('report')
  .description('Generate final report in Markdown, JSON, or SARIF format')
  .argument('[path]', 'Target directory', '.')
  .option('-f, --format <format>', 'Output format: markdown, json, sarif, all', 'all')
  .option(
    '-o, --output <path>',
    'Output file path (default: .vibeshield/data/<project-id>/report.*)',
  )
  .option(
    '--fail-on <severity>',
    'Exit 2 if new findings at or above this severity exist (P0, P1, P2, LOW)',
  )
  .action(async (path: string, opts: { format: string; output?: string; failOn?: string }) => {
    try {
      const result = reportStage(resolve(path), opts);
      const spinner = ora('Generating reports...').start();
      for (const format of result.unknownFormats) {
        spinner.warn(`Unknown format: ${format}`);
      }
      for (const { format, path: outputPath } of result.written) {
        spinner.info(`${format.toUpperCase()} report written to ${outputPath}`);
      }
      spinner.succeed(
        `Reports generated. ${result.confirmed} confirmed vulnerability/vulnerabilities.`,
      );
      enforceFailOn(result.report, opts.failOn);
    } catch (error) {
      fail('Report failed', error);
    }
  });
