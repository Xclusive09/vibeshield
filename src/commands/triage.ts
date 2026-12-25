import { Command } from 'commander';
import { resolve } from 'node:path';
import ora from 'ora';
import { getProjectDir, loadConfig, readStateFile } from '../config.js';
import { createGateway, resolveConcurrency, triageStage } from '../pipeline.js';
import type { Finding } from '../types/index.js';
import { fail, llmFlags, spinnerHooks, toLlmOptions } from './shared.js';

export const triageCommand = new Command('triage')
  .description('Classify findings by severity (P0/P1/P2/LOW) using a cheaper model')
  .argument('[path]', 'Target directory', '.')
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider')
  .option('--triage-model <model>', 'LLM model to use for triage')
  .option('-c, --concurrency <n>', 'Max concurrent AI requests')
  .action(async (path: string, _localOpts: unknown, command: Command) => {
    const flags = llmFlags(command);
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
      console.info('No suspect findings to triage.');
      return;
    }

    try {
      const ai = createGateway(toLlmOptions(flags), targetPath);
      const spinner = ora(
        `Triaging ${suspects} suspect(s) with ${ai.getProviderInfo()}...`,
      ).start();

      const result = await triageStage(
        targetPath,
        ai,
        resolveConcurrency(flags.concurrency),
        spinnerHooks(spinner),
      );

      spinner.succeed('Triage complete. Severity breakdown:');
      for (const [severity, count] of result.counts) {
        console.info(`  ${severity}: ${count}`);
      }
    } catch (error) {
      fail('Triage failed', error);
    }
  });
