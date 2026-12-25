import { Command } from 'commander';
import { resolve } from 'node:path';
import ora from 'ora';
import { getProjectDir, loadConfig, readStateFile } from '../config.js';
import { createGateway, resolveConcurrency, revalidateStage } from '../pipeline.js';
import type { Finding } from '../types/index.js';
import { fail, llmFlags, spinnerHooks, toLlmOptions } from './shared.js';

export const revalidateCommand = new Command('revalidate')
  .description('Double-check findings to reduce false positives with independent audit')
  .argument('[path]', 'Target directory', '.')
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider')
  .option('--model <model>', 'LLM model to use for investigation')
  .option('-c, --concurrency <n>', 'Max concurrent AI requests')
  .option('--baseline <file>', 'Baseline file (default: .vibeshield-baseline.json)')
  .action(async (path: string, _localOpts: unknown, command: Command) => {
    const flags = llmFlags(command) as ReturnType<typeof llmFlags> & { baseline?: string };
    const targetPath = resolve(path);
    const config = loadConfig({ targetPath });
    const projectDir = getProjectDir(config.targetPath, config.projectId);
    const findings = readStateFile<Finding[]>(projectDir, 'findings.json');

    if (!findings || findings.length === 0) {
      console.error("No findings found. Run 'process' first.");
      process.exit(1);
    }

    const suspects = findings.filter((f) => f.status === 'SUSPECT').length;
    if (suspects === 0) {
      // Still writes report.json, so 'report' reflects this run instead of a stale one.
      await revalidateStage(targetPath, undefined, {}, { baseline: flags.baseline });
      console.info('No suspect findings to revalidate.');
      return;
    }

    try {
      const ai = createGateway(toLlmOptions(flags), targetPath);
      const spinner = ora(
        `Revalidating ${suspects} finding(s) with independent audit using ${ai.getProviderInfo()}...`,
      ).start();

      const result = await revalidateStage(targetPath, ai, spinnerHooks(spinner), {
        concurrency: resolveConcurrency(flags.concurrency),
        baseline: flags.baseline,
      });

      spinner.succeed(
        `Revalidation complete. ${result.confirmed} confirmed, ${result.falsePositives} filtered as false positive(s).`,
      );
      spinner.info(`Report saved to .vibeshield/data/${result.projectId}/report.json`);
    } catch (error) {
      fail('Revalidation failed', error);
    }
  });
