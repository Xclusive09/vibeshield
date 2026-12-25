import { Command } from 'commander';
import { resolve } from 'node:path';
import chalk from 'chalk';
import ora from 'ora';
import { DEFAULT_RULES } from '../config.js';
import {
  createGateway,
  parseRules,
  parseSeverity,
  processStage,
  reportStage,
  resolveConcurrency,
  revalidateStage,
  scanStage,
  SEVERITY_ORDER,
  triageStage,
} from '../pipeline.js';
import type { Finding, Severity } from '../types/index.js';
import {
  addBudgetOptions,
  enforceFailOn,
  fail,
  spinnerHooks,
  toLlmOptions,
  usageLine,
  type LlmFlags,
} from './shared.js';
import { profileStage } from '../profile/index.js';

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
  const fresh = confirmed.filter((f) => !f.baselined);
  const baselined = confirmed.length - fresh.length;
  const unreviewed = report.filter((f) => f.status === 'UNREVIEWED');
  const suppressed = report.filter((f) => f.status === 'SUPPRESSED');
  const dismissed = report.filter((f) => f.status === 'FALSE_POSITIVE').length;

  if (fresh.length > 0) {
    lines.push('', chalk.bold('Findings'));
    for (const severity of SEVERITY_ORDER) {
      for (const f of fresh.filter((c) => (c.severity || 'P2') === severity)) {
        lines.push(
          `  ${SEVERITY_COLOR[severity](severity.padEnd(3))}  ${f.ruleId.padEnd(20)} ${chalk.cyan(location(f))}  ${chalk.gray(f.id)}`,
        );
        lines.push(`       ${firstLine(f.vulnerabilityDescription)}`);
        if (f.needsHumanReview) {
          lines.push(chalk.yellow(`       Needs a human look: ${f.needsHumanReview}`));
        }
        for (const e of f.evidence || []) {
          lines.push(chalk.gray(`       evidence: ${e.file}:${e.line}  ${firstLine(e.note, 120)}`));
        }
      }
    }
  }

  if (unreviewed.length > 0) {
    lines.push('', chalk.yellow.bold(`Not reviewed (the LLM call failed): ${unreviewed.length}`));
    for (const f of unreviewed) {
      lines.push(`  ${f.ruleId.padEnd(20)} ${chalk.cyan(location(f))}`);
    }
  }

  if (suppressed.length > 0) {
    lines.push('', chalk.gray.bold(`Suppressed by vibeshield-ignore: ${suppressed.length}`));
    for (const f of suppressed) {
      lines.push(
        chalk.gray(
          `  ${f.ruleId.padEnd(20)} ${location(f)}  (${f.suppressionReason || 'no reason given'})`,
        ),
      );
    }
  }

  const bySeverity = SEVERITY_ORDER.map((sev) => {
    const count = fresh.filter((c) => (c.severity || 'P2') === sev).length;
    return count > 0 ? `${sev} ${count}` : '';
  }).filter(Boolean);

  const parts = [
    `${fresh.length} confirmed${bySeverity.length ? ` (${bySeverity.join(', ')})` : ''}`,
    `${dismissed} dismissed as false positive`,
    `${unreviewed.length} not reviewed`,
  ];
  if (baselined > 0) parts.push(`${baselined} in baseline`);
  if (suppressed.length > 0) parts.push(`${suppressed.length} suppressed`);

  lines.push('', `${chalk.bold('Summary:')} ${parts.join(', ')}`);
  return lines.join('\n');
}

interface RunFlags extends LlmFlags {
  deep?: boolean;
  maxSteps?: string;
  profile?: boolean;
  rules?: string;
  format?: string;
  output?: string;
  failOn?: string;
  diff?: string;
  baseline?: string;
}

export const runCommand = addBudgetOptions(new Command('run'))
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
  .option(
    '--fail-on <severity>',
    'Exit 2 if new findings at or above this severity exist (P0, P1, P2, LOW)',
  )
  .option('--diff <git-ref>', 'Only scan files that differ from this git ref (for example main)')
  .option('--baseline <file>', 'Baseline file (default: .vibeshield-baseline.json)')
  .option(
    '--deep',
    'Let the reviewer read other files in the repository before deciding (more LLM calls)',
  )
  .option('--max-steps <n>', 'Most LLM calls per candidate in --deep mode (default: 6)')
  .option(
    '--profile',
    'Build or refresh the repo profile first, so reviews know what the repo does',
  )
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider')
  .option('--model <model>', 'LLM model to use for investigation')
  .option('--triage-model <model>', 'LLM model to use for triage')
  .option('-c, --concurrency <n>', 'Max concurrent AI requests')
  .action(async (path: string, _localOpts: unknown, command: Command) => {
    const flags = command.optsWithGlobals<RunFlags>();
    const targetPath = resolve(path);
    const rules = parseRules(flags.rules);
    const spinner = ora(`Scanning ${targetPath} with ${rules.length} rules...`).start();

    try {
      // Validate the threshold before spending anything.
      if (flags.failOn) parseSeverity(flags.failOn);

      // 1. Scan: local and free.
      const scan = await scanStage(targetPath, rules, { diff: flags.diff });
      const scope = flags.diff
        ? `${scan.filesScanned} file(s) changed since ${flags.diff}`
        : `${scan.filesScanned} file(s)`;
      spinner.succeed(
        `Scan: ${scan.candidates.length} candidate site(s) in ${scan.fileCount} file(s), ${rules.length} rules, ${scope} scanned`,
      );

      const concurrency = resolveConcurrency(flags.concurrency);
      const hooks = spinnerHooks(spinner);
      // No candidates means nothing to review, so no LLM (and no API key) is needed. The later
      // stages still run, so state and reports never carry results over from an older run.
      const ai =
        scan.candidates.length > 0
          ? createGateway({ ...toLlmOptions(flags), concurrency }, targetPath)
          : undefined;

      if (ai && flags.profile) {
        spinner.start('Building the repo profile...');
        const built = await profileStage(targetPath, ai);
        spinner.succeed(
          `Profile: ${built.analyzed} file(s) analysed, ${built.reused} unchanged, summary ${built.summary}`,
        );
        if (built.note) spinner.warn(built.note);
      }

      // 2. Review each candidate.
      if (ai) {
        spinner.start(
          `Reviewing ${scan.candidates.length} candidate(s) with ${ai.getProviderInfo()}...`,
        );
      }
      const review = await processStage(targetPath, ai, concurrency, hooks, {
        deep: flags.deep,
        maxSteps: flags.maxSteps ? parseInt(flags.maxSteps, 10) : undefined,
      });
      if (review.total > 0 && review.failures.length === review.total) {
        spinner.fail(
          `Review failed: ${review.total}/${review.total} candidate(s) could not be reviewed. First error: ${review.failures[0]}`,
        );
        console.error(
          "No candidate was reviewed. Check your provider, model and API key (run 'vibeshield init').",
        );
        process.exit(1);
      }
      if (review.total > 0) {
        const reviewLine = `Review: ${review.suspects} suspect(s), ${review.falsePositives} false positive(s)`;
        if (review.failures.length > 0) {
          spinner.warn(
            `${reviewLine}, ${review.failures.length} not reviewed. First error: ${review.failures[0]}`,
          );
        } else {
          spinner.succeed(reviewLine);
        }
      }

      // 3. Triage and 4. revalidate only cost anything when something is suspect.
      if (ai && review.suspects > 0) {
        spinner.start(`Triaging ${review.suspects} suspect(s)...`);
        const triage = await triageStage(targetPath, ai, concurrency, hooks);
        spinner.succeed(
          `Triage: ${triage.counts.map(([sev, count]) => `${sev} ${count}`).join(', ')}`,
        );
        spinner.start(`Revalidating ${review.suspects} suspect(s)...`);
      }
      const revalidated = await revalidateStage(targetPath, ai, hooks, {
        concurrency,
        baseline: flags.baseline,
      });
      if (ai && review.suspects > 0) {
        spinner.succeed(
          `Revalidate: ${revalidated.confirmed} confirmed, ${revalidated.falsePositives - review.falsePositives} more dismissed`,
        );
      }

      // 5. Report.
      const result = reportStage(targetPath, { format: flags.format, output: flags.output });
      for (const format of result.unknownFormats) {
        spinner.warn(`Unknown report format: ${format}`);
      }

      if (scan.candidates.length === 0) {
        console.info(`\n${chalk.green('No candidate sites found.')} Nothing needed LLM review.`);
      }
      if (result.report.length > 0) {
        console.info(renderFindings(result.report));
      }

      if (ai) console.info(`${chalk.bold('LLM:')} ${usageLine(ai)}`);

      if (result.written.length > 0) {
        console.info(`\n${chalk.bold('Reports:')}`);
        for (const { path: outputPath } of result.written) {
          console.info(`  ${outputPath}`);
        }
      }

      enforceFailOn(result.report, flags.failOn);
    } catch (error) {
      if (spinner.isSpinning) spinner.stop();
      fail('Run failed', error);
    }
  });
