import { Command } from 'commander';
import { resolve } from 'node:path';
import chalk from 'chalk';
import ora from 'ora';
import { createGateway } from '../pipeline.js';
import { profileStage } from '../profile/index.js';
import type { AiGateway } from '../services/ai-gateway-v2.js';
import { addBudgetOptions, fail, llmFlags, toLlmOptions, usageLine } from './shared.js';

export const profileCommand = addBudgetOptions(new Command('profile'))
  .description(
    'Build or refresh the repo profile: what the repository is and how it is put together',
  )
  .argument('[path]', 'Target directory', '.')
  .option('--no-llm', 'Only extract local facts; do not ask an LLM for a summary')
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider')
  .option('--model <model>', 'LLM model used to write the summary')
  .action(async (path: string, _localOpts: unknown, command: Command) => {
    const flags = llmFlags(command) as ReturnType<typeof llmFlags> & { llm?: boolean };
    const targetPath = resolve(path);
    const spinner = ora('Reading the repository...').start();

    try {
      // The summary is optional: the local facts are useful on their own.
      let ai: AiGateway | undefined;
      let skipped = '';
      if (flags.llm !== false) {
        try {
          ai = createGateway(toLlmOptions(flags), targetPath);
        } catch (err) {
          skipped = (err as Error).message;
        }
      }

      const result = await profileStage(targetPath, ai);
      const { profile } = result;
      spinner.succeed(
        `Profile: ${result.analyzed} file(s) analysed, ${result.reused} unchanged, summary ${result.summary}`,
      );
      if (result.note) spinner.warn(result.note);
      if (skipped) spinner.info(`No summary written: ${skipped}`);

      const row = (label: string, value: string) =>
        console.info(`  ${chalk.bold(label.padEnd(14))} ${value}`);
      console.info('');
      row(
        'Languages',
        profile.languages.map((l) => `${l.name} (${l.files})`).join(', ') || 'none found',
      );
      row('Frameworks', profile.frameworks.join(', ') || 'none detected');
      row('Data stores', profile.dataStores.join(', ') || 'none detected');
      row('Entry points', profile.entryPoints.join(', ') || 'none detected');
      row('Auth', profile.auth.mechanisms.join(', ') || 'none detected');
      row('Routes', `${profile.routes.total} in ${profile.routes.files.length} file(s)`);
      row(
        'Calls out to',
        [...new Set(profile.outbound.map((o) => o.target))].slice(0, 12).join(', ') ||
          'nothing detected',
      );
      row('Env vars', `${profile.envVars.length} read`);
      if (profile.summary) {
        console.info('');
        row('Purpose', profile.summary.purpose);
        row('Architecture', profile.summary.architecture);
        row('Authentication', profile.summary.authApproach);
        row('Input enters', profile.summary.trustBoundaries.join('; ') || 'not determined');
        row('Sensitive', profile.summary.sensitiveAreas.join('; ') || 'not determined');
      }
      if (ai) console.info(`\n${chalk.bold('LLM:')} ${usageLine(ai)}`);
      console.info(`\nSaved to ${result.path}. Later runs use it automatically.`);
    } catch (error) {
      if (spinner.isSpinning) spinner.stop();
      fail('Profile failed', error);
    }
  });
