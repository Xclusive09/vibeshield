import { Command } from 'commander';
import { resolve } from 'node:path';
import ora from 'ora';
import { getProjectDir, loadConfig, readStateFile } from '../config.js';
import { createGateway, processStage, resolveConcurrency } from '../pipeline.js';
import type { ScanState } from '../types/index.js';
import { addBudgetOptions, fail, llmFlags, spinnerHooks, toLlmOptions } from './shared.js';

export const processCommand = addBudgetOptions(new Command('process'))
  .description('Run LLM investigation on candidate sites to generate findings')
  .argument('[path]', 'Target directory', '.')
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider')
  .option('--model <model>', 'LLM model to use for investigation')
  .option('-c, --concurrency <n>', 'Max concurrent AI requests')
  .option('--deep', 'Let the reviewer read other files in the repository before deciding')
  .option('--max-steps <n>', 'Most LLM calls per candidate in --deep mode (default: 6)')
  .action(async (path: string, _localOpts: unknown, command: Command) => {
    const flags = llmFlags(command) as ReturnType<typeof llmFlags> & {
      deep?: boolean;
      maxSteps?: string;
    };
    const targetPath = resolve(path);
    const config = loadConfig({ targetPath });
    const projectDir = getProjectDir(config.targetPath, config.projectId);
    const scanState = readStateFile<ScanState>(projectDir, 'files.json');

    if (!scanState || scanState.candidates.length === 0) {
      console.error("No candidates found. Run 'scan' first.");
      process.exit(1);
    }

    try {
      const concurrency = resolveConcurrency(flags.concurrency);
      const ai = createGateway({ ...toLlmOptions(flags), concurrency }, targetPath);

      const spinner = ora(
        `Processing ${scanState.candidates.length} candidates with ${ai.getProviderInfo()}...`,
      ).start();

      const result = await processStage(targetPath, ai, concurrency, spinnerHooks(spinner), {
        deep: flags.deep,
        maxSteps: flags.maxSteps ? parseInt(flags.maxSteps, 10) : undefined,
      });
      const counts = `${result.suspects} suspect(s), ${result.falsePositives} filtered as false positive(s).`;

      if (result.failures.length > 0) {
        const summary = `${result.failures.length}/${result.total} candidate(s) could not be reviewed. First error: ${result.failures[0]}`;
        if (result.failures.length === result.total) {
          spinner.fail(`Processing failed. ${summary}`);
          console.error(
            "No candidate was reviewed. Check your provider, model and API key (run 'vibeshield init').",
          );
          process.exit(1);
        }
        spinner.warn(`Processing finished with errors. ${counts} ${summary}`);
        console.warn(
          "Unreviewed candidates are kept in the report as UNREVIEWED. Re-run 'process' to retry.",
        );
      } else {
        spinner.succeed(`Processing complete. ${counts}`);
      }
      spinner.info(`Findings saved to .vibeshield/data/${result.projectId}/findings.json`);
    } catch (error) {
      fail('Processing failed', error);
    }
  });
