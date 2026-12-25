import { Command } from 'commander';
import { resolve } from 'node:path';
import chalk from 'chalk';
import ora from 'ora';
import { depsStage } from '../deps/index.js';
import { activeFindings } from '../deps/report.js';
import { createGateway, parseSeverity, POLICY_EXIT_CODE, SEVERITY_ORDER } from '../pipeline.js';
import type { AiGateway } from '../services/ai-gateway-v2.js';
import type { Severity } from '../types/index.js';
import { fail, spinnerHooks, toLlmOptions, type LlmFlags } from './shared.js';

const COLOR: Record<Severity, (text: string) => string> = {
  P0: chalk.red.bold,
  P1: chalk.red,
  P2: chalk.yellow,
  LOW: chalk.blue,
};

interface DepsFlags extends LlmFlags {
  offline?: boolean;
  diff?: string;
  llm?: boolean;
  format?: string;
  output?: string;
  failOn?: string;
}

export const depsCommand = new Command('deps')
  .description(
    'Check dependencies for known vulnerabilities, known-malicious packages and suspicious behaviour',
  )
  .argument('[path]', 'Target directory', '.')
  .option(
    '--diff <git-ref>',
    'Also review npm packages added or changed since this git ref, from the registry',
  )
  .option('--offline', 'Make no network requests (skips OSV and registry checks)')
  .option('--no-llm', 'Do not ask an LLM to review suspicious packages')
  .option('-f, --format <format>', 'Report formats: markdown, json, sarif, all', 'all')
  .option(
    '-o, --output <path>',
    'Report output path (default: .vibeshield/data/<project-id>/deps-report.*)',
  )
  .option(
    '--fail-on <severity>',
    'Exit 2 if findings at or above this severity exist, or a check could not run',
  )
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider')
  .option('--model <model>', 'LLM model used to review suspicious packages')
  .action(async (path: string, _localOpts: unknown, command: Command) => {
    const flags = command.optsWithGlobals<DepsFlags>();
    const targetPath = resolve(path);
    const spinner = ora('Reading lockfiles...').start();

    try {
      const failOn = flags.failOn ? parseSeverity(flags.failOn) : undefined;

      // The LLM is optional here: known-bad lookups and heuristics work without one.
      let ai: AiGateway | undefined;
      let llmNote = '';
      if (flags.llm !== false) {
        try {
          ai = createGateway(toLlmOptions(flags), targetPath);
        } catch (err) {
          llmNote = `LLM review skipped: ${(err as Error).message}`;
        }
      }

      const { report, written } = await depsStage(
        targetPath,
        {
          offline: flags.offline,
          diff: flags.diff,
          ai,
          format: flags.format,
          output: flags.output,
        },
        spinnerHooks(spinner),
      );

      if (report.lockfiles.length === 0) {
        spinner.warn('No lockfile or dependency manifest found.');
      } else {
        spinner.succeed(
          `Dependencies: ${report.packages} package(s) from ${report.lockfiles.length} lockfile(s) checked`,
        );
      }

      const active = activeFindings(report);
      if (active.length > 0) {
        console.info(`\n${chalk.bold('Findings')}`);
        for (const f of active) {
          console.info(
            `  ${COLOR[f.severity](f.severity.padEnd(3))}  ${f.kind.padEnd(13)} ${chalk.cyan(`${f.name}@${f.version}`)}  ${chalk.gray(f.advisories[0] || '')}`,
          );
          console.info(
            `       ${f.title}${f.fixedVersion ? chalk.gray(` (fixed in ${f.fixedVersion})`) : ''}`,
          );
          if (f.review)
            console.info(
              chalk.gray(
                `       LLM (${f.review.verdict}): ${f.review.explanation.split('\n')[0]}`,
              ),
            );
        }
      }

      if (report.incomplete.length > 0) {
        console.info(`\n${chalk.yellow.bold('Checks that could not run')}`);
        for (const item of report.incomplete) console.info(chalk.yellow(`  ${item}`));
      }
      for (const note of [...report.notes, llmNote].filter(Boolean)) {
        console.info(chalk.gray(`\nNote: ${note}`));
      }

      const counts = SEVERITY_ORDER.map((sev) => {
        const count = active.filter((f) => f.severity === sev).length;
        return count > 0 ? `${sev} ${count}` : '';
      }).filter(Boolean);
      const dismissed = report.findings.length - active.length;
      console.info(
        `\n${chalk.bold('Summary:')} ${active.length} finding(s)${counts.length ? ` (${counts.join(', ')})` : ''}, ` +
          `${dismissed} dismissed after review, ${report.incomplete.length} check(s) could not run`,
      );

      if (written.length > 0) {
        console.info(`\n${chalk.bold('Reports:')}`);
        for (const file of written) console.info(`  ${file.path}`);
      }

      if (failOn) {
        const limit = SEVERITY_ORDER.indexOf(failOn);
        const blocking = active.filter((f) => SEVERITY_ORDER.indexOf(f.severity) <= limit);
        const reasons: string[] = [];
        if (blocking.length > 0)
          reasons.push(`${blocking.length} finding(s) at ${failOn} or above`);
        // A check that did not run proves nothing, so it fails the gate too.
        if (report.incomplete.length > 0)
          reasons.push(`${report.incomplete.length} check(s) could not run`);
        if (reasons.length > 0) {
          console.error(`\nFailed --fail-on ${failOn}: ${reasons.join(' and ')}.`);
          process.exit(POLICY_EXIT_CODE);
        }
      }
    } catch (error) {
      if (spinner.isSpinning) spinner.stop();
      fail('Dependency check failed', error);
    }
  });
