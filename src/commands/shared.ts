import type { Command } from 'commander';
import type { Ora } from 'ora';
import { StageError, type LlmOptions, type StageHooks } from '../pipeline.js';
import type { LlmProvider } from '../types/index.js';

export interface LlmFlags {
  provider?: string;
  apiKey?: string;
  model?: string;
  triageModel?: string;
  baseUrl?: string;
  concurrency?: string;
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
