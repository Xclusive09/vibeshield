import type { Command } from 'commander';
import type { AiGateway } from '../services/ai-gateway-v2.js';
import type { Ora } from 'ora';
import {
  evaluatePolicy,
  parseSeverity,
  POLICY_EXIT_CODE,
  StageError,
  type LlmOptions,
  type StageHooks,
} from '../pipeline.js';
import type { Finding, LlmProvider } from '../types/index.js';

export interface LlmFlags {
  provider?: string;
  apiKey?: string;
  model?: string;
  triageModel?: string;
  baseUrl?: string;
  concurrency?: string;
  /** Commander turns --no-cache into cache: false. */
  cache?: boolean;
  maxTokens?: string;
  maxCost?: string;
  priceInput?: string;
  priceOutput?: string;
}

/**
 * The root program declares the LLM flags too, so commander may attach them there instead of to
 * the subcommand. Always read both.
 */
export function llmFlags(command: Command): LlmFlags {
  return command.optsWithGlobals<LlmFlags>();
}

function positiveNumber(value: string | undefined, flag: string): number | undefined {
  if (value === undefined || value === '') return undefined;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new StageError(`${flag} must be a number, got '${value}'.`);
  }
  return parsed;
}

export function toLlmOptions(flags: LlmFlags): LlmOptions {
  return {
    provider: flags.provider as LlmProvider | undefined,
    apiKey: flags.apiKey,
    model: flags.model,
    triageModel: flags.triageModel,
    baseUrl: flags.baseUrl,
    noCache: flags.cache === false,
    budget: {
      maxTokens: positiveNumber(flags.maxTokens, '--max-tokens'),
      maxCostUsd: positiveNumber(flags.maxCost, '--max-cost'),
      priceInput: positiveNumber(
        flags.priceInput ?? process.env.VIBESHIELD_PRICE_INPUT,
        '--price-input',
      ),
      priceOutput: positiveNumber(
        flags.priceOutput ?? process.env.VIBESHIELD_PRICE_OUTPUT,
        '--price-output',
      ),
    },
  };
}

export function spinnerHooks(spinner: Ora): StageHooks {
  return {
    progress: (text) => {
      spinner.text = text;
    },
    warn: (text) => console.warn(text),
  };
}

/** Print a stage failure and exit 1. */
export function fail(prefix: string, error: unknown): never {
  const message = (error as Error).message;
  console.error(error instanceof StageError ? message : `${prefix}: ${message}`);
  process.exit(1);
}

/**
 * Apply a `--fail-on` threshold to a finished report: print why it failed and exit with the policy
 * exit code. Does nothing when no threshold was given or the report is within it.
 */
export function enforceFailOn(report: Finding[], failOn?: string): void {
  if (!failOn) return;
  const policy = evaluatePolicy(report, parseSeverity(failOn));
  if (!policy.failed) return;

  const reasons: string[] = [];
  if (policy.blocking.length > 0) {
    reasons.push(`${policy.blocking.length} new finding(s) at ${failOn.toUpperCase()} or above`);
  }
  if (policy.unreviewed.length > 0) {
    reasons.push(`${policy.unreviewed.length} candidate(s) could not be reviewed`);
  }
  console.error(`\nFailed --fail-on ${failOn.toUpperCase()}: ${reasons.join(' and ')}.`);
  process.exit(POLICY_EXIT_CODE);
}

/** One line on what the run cost: calls, cache hits, tokens, and dollars when prices are known. */
export function usageLine(ai: AiGateway): string {
  const { calls, cacheHits, inputTokens, outputTokens } = ai.usage;
  const cost = ai.estimatedCost();
  return (
    `${calls} call(s), ${cacheHits} answered from cache, ${inputTokens} input and ${outputTokens} output tokens` +
    (cost === undefined ? '' : `, about $${cost.toFixed(4)}`)
  );
}

/** Flags shared by every command that reviews code with an LLM. */
export function addBudgetOptions(command: Command): Command {
  return command
    .option('--max-tokens <n>', 'Stop asking the LLM once this many tokens were used in this run')
    .option(
      '--max-cost <usd>',
      'Stop asking the LLM once the estimated spend reaches this many US dollars',
    )
    .option('--price-input <usd>', 'Price per million input tokens, for cost estimates')
    .option('--price-output <usd>', 'Price per million output tokens, for cost estimates');
}
