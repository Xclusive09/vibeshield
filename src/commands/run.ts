import { Command } from 'commander';
import { resolve } from 'node:path';
import chalk from 'chalk';
import ora from 'ora';
import { DEFAULT_RULES, getProjectDir, writeStateFile } from '../config.js';
import {
  createGateway,
  parseRules,
  processStage,
  reportStage,
  resolveConcurrency,
  revalidateStage,
  scanStage,
  SEVERITY_ORDER,
  triageStage,
} from '../pipeline.js';
import type { Finding, Severity } from '../types/index.js';
import { fail, llmFlags, spinnerHooks, toLlmOptions } from './shared.js';

const SEVERITY_COLOR: Record<Severity, (text: string) => string> = {
  P0: chalk.red.bold,
  P1: chalk.red,
  P2: chalk.yellow,
  LOW: chalk.blue,
};

function firstLine(text: string, max = 200): string {
  const line = text.split('\n')[0].trim();
  return line.length > max ? `${line.slice(0, max - 1)}…` : line;
}

function location(f: Finding): string {
  return `${f.filePath}:${f.lineStart}`;
}

/** Print the findings of a finished run. Exported for tests. */
export function renderFindings(report: Finding[]): string {
  const lines: string[] = [];
  const confirmed = report.filter((f) => f.status === 'CONFIRMED');
  const unreviewed = report.filter((f) => f.status === 'UNREVIEWED');
  const dismissed = report.filter((f) => f.status === 'FALSE_POSITIVE').length;

  if (confirmed.length > 0) {
    lines.push('', chalk.bold('Findings'));
    for (const severity of SEVERITY_ORDER) {
      for (const f of confirmed.filter((c) => (c.severity || 'P2') === severity)) {
        lines.push(
          `  ${SEVERITY_COLOR[severity](severity.padEnd(3))}  ${f.ruleId.padEnd(20)} ${chalk.cyan(location(f))}`,
        );
        lines.push(`       ${firstLine(f.vulnerabilityDescription)}`);
      }
    }
  }

  if (unreviewed.length > 0) {
    lines.push('', chalk.yellow.bold(`Not reviewed (the LLM call failed): ${unreviewed.length}`));
    for (const f of unreviewed) {
      lines.push(`  ${f.ruleId.padEnd(20)} ${chalk.cyan(location(f))}`);
    }
  }

  const bySeverity = SEVERITY_ORDER.map((sev) => {
    const count = confirmed.filter((c) => (c.severity || 'P2') === sev).length;
    return count > 0 ? `${sev} ${count}` : '';
  }).filter(Boolean);

  lines.push(
    '',
    `${chalk.bold('Summary:')} ${confirmed.length} confirmed${bySeverity.length ? ` (${bySeverity.join(', ')})` : ''}, ` +
      `${dismissed} dismissed as false positive, ${unreviewed.length} not reviewed`,
  );
  return lines.join('\n');
}

export const runCommand = new Command('run')
  .description('Run the whole pipeline: scan, review, triage, revalidate and report (default)')
  .argument('[path]', 'Target directory', '.')
  .option(
    '-r, --rules <rules>',
    `Comma-separated rule names to run (default: ${DEFAULT_RULES.join(',')})`,
  )
  .option('-f, --format <format>', 'Report formats: markdown, json, sarif, all', 'all')
  .option(
    '-o, --output <path>',
    'Report output path (default: .vibeshield/data/<project-id>/report.*)',
  )
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider')
  .option('--model <model>', 'LLM model to use for investigation')
  .option('--triage-model <model>', 'LLM model to use for triage')
  .option('-c, --concurrency <n>', 'Max concurrent AI requests')
  .action(async (path: string, _localOpts: unknown, command: Command) => {
    const flags = command.optsWithGlobals<
      ReturnType<typeof llmFlags> & { rules?: string; format?: string; output?: string }
    >();
    const targetPath = resolve(path);
    const rules = parseRules(flags.rules);
    const spinner = ora(`Scanning ${targetPath} with ${rules.length} rules...`).start();

    try {
      // 1. Scan: local and free.
      const scan = scanStage(targetPath, rules);
      spinner.succeed(
        `Scan: ${scan.candidates.length} candidate site(s) in ${scan.fileCount} file(s), ${rules.length} rules`,
      );

      if (scan.candidates.length === 0) {
        // Nothing to review, so no LLM (and no API key) is needed. Still reset the state and write
        // empty reports, so a later upload step never picks up results from an older run.
        const projectDir = getProjectDir(scan.config.targetPath, scan.config.projectId);
        writeStateFile(projectDir, 'findings.json', []);
        await revalidateStage(targetPath, undefined);
      } else {
        const concurrency = resolveConcurrency(flags.concurrency);
        const ai = createGateway({ ...toLlmOptions(flags), concurrency });
        const hooks = spinnerHooks(spinner);

        // 2. Review each candidate.
        spinner.start(
          `Reviewing ${scan.candidates.length} candidate(s) with ${ai.getProviderInfo()}...`,
        );
        const review = await processStage(targetPath, ai, concurrency, hooks);
        if (review.failures.length === review.total) {
          spinner.fail(
            `Review failed: ${review.total}/${review.total} candidate(s) could not be reviewed. First error: ${review.failures[0]}`,
          );
          console.error(
            "No candidate was reviewed. Check your provider, model and API key (run 'vibeshield init').",
          );
          process.exit(1);
        }
        const reviewLine = `Review: ${review.suspects} suspect(s), ${review.falsePositives} false positive(s)`;
        if (review.failures.length > 0) {
          spinner.warn(
            `${reviewLine}, ${review.failures.length} not reviewed. First error: ${review.failures[0]}`,
          );
        } else {
          spinner.succeed(reviewLine);
        }

        // 3. Triage and 4. revalidate only matter when something is suspect.
        if (review.suspects > 0) {
          spinner.start(`Triaging ${review.suspects} suspect(s)...`);
          const triage = await triageStage(targetPath, ai, hooks);
          spinner.succeed(
            `Triage: ${triage.counts.map(([sev, count]) => `${sev} ${count}`).join(', ')}`,
          );

          spinner.start(`Revalidating ${review.suspects} suspect(s)...`);
          const revalidated = await revalidateStage(targetPath, ai, hooks);
          spinner.succeed(
            `Revalidate: ${revalidated.confirmed} confirmed, ${revalidated.falsePositives - review.falsePositives} more dismissed`,
          );
        } else {
          await revalidateStage(targetPath, undefined);
        }
      }

      // 5. Report.
      const result = reportStage(targetPath, { format: flags.format, output: flags.output });
      for (const format of result.unknownFormats) {
        spinner.warn(`Unknown report format: ${format}`);
      }

      if (scan.candidates.length === 0) {
        console.info(`\n${chalk.green('No candidate sites found.')} Nothing needed LLM review.`);
      } else {
        console.info(renderFindings(result.report));
      }

      if (result.written.length > 0) {
        console.info(`\n${chalk.bold('Reports:')}`);
        for (const { path: outputPath } of result.written) {
          console.info(`  ${outputPath}`);
        }
      }
    } catch (error) {
      if (spinner.isSpinning) spinner.stop();
      fail('Run failed', error);
    }
  });
