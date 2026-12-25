import type { Command } from 'commander';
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
}

/**
 * The root program declares the LLM flags too, so commander may attach them there instead of to
 * the subcommand. Always read both.
 */
export function llmFlags(command: Command): LlmFlags {
  return command.optsWithGlobals<LlmFlags>();
}

export function toLlmOptions(flags: LlmFlags): LlmOptions {
  return {
    provider: flags.provider as LlmProvider | undefined,
    apiKey: flags.apiKey,
    model: flags.model,
    triageModel: flags.triageModel,
    baseUrl: flags.baseUrl,
    noCache: flags.cache === false,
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
