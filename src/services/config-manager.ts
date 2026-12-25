import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export type LlmProvider = 'openai' | 'anthropic' | 'gemini' | 'ollama';

export interface VibeshieldUserConfig {
  provider: LlmProvider;
  apiKey?: string;
  baseUrl?: string;
  model: string;
  triageModel?: string;
  concurrency: number;
}

const CONFIG_DIR = join(homedir(), '.config', 'vibeshield');
const CONFIG_FILE = join(CONFIG_DIR, 'config.json');

export class ConfigManager {
  /**
   * Get the config file path
   */
  static getConfigPath(): string {
    return CONFIG_FILE;
  }

  /**
   * Ensure config directory exists
   */
  static ensureConfigDir(): void {
    if (!existsSync(CONFIG_DIR)) {
      mkdirSync(CONFIG_DIR, { recursive: true });
    }
  }

  /**
   * Load configuration from file
   */
  static loadConfig(): VibeshieldUserConfig | null {
    try {
      if (!existsSync(CONFIG_FILE)) {
        return null;
      }
      const content = readFileSync(CONFIG_FILE, 'utf-8');
      return JSON.parse(content) as VibeshieldUserConfig;
    } catch (error) {
      console.warn(
        'Warning: Failed to load config file:',
        error instanceof Error ? error.message : String(error),
      );
      return null;
    }
  }

  /**
   * Save configuration to file
   */
  static saveConfig(config: VibeshieldUserConfig): void {
    this.ensureConfigDir();
    try {
      // The file holds an API key in plain text: keep it readable by the owner only.
      writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2), {
        encoding: 'utf-8',
        mode: 0o600,
      });
      chmodSync(CONFIG_FILE, 0o600);
    } catch (error) {
      throw new Error(
        `Failed to save config: ${error instanceof Error ? error.message : String(error)}`,
        {
          cause: error,
        },
      );
    }
  }

  /**
   * Get API key from various sources with fallback chain
   */
  static getApiKey(provider: LlmProvider, cliKey?: string): string | undefined {
    // 1. CLI override
    if (cliKey) {
      return cliKey;
    }

    // 2. Config file
    const config = this.loadConfig();
    if (config && config.provider === provider && config.apiKey) {
      return config.apiKey;
    }

    // 3. Environment variables based on provider
    const envKeys: Record<LlmProvider, string[]> = {
      openai: ['OPENAI_API_KEY'],
      anthropic: ['ANTHROPIC_API_KEY'],
      gemini: ['GEMINI_API_KEY', 'GOOGLE_API_KEY'],
      ollama: [], // Ollama doesn't need API key
    };

    for (const envKey of envKeys[provider]) {
      const value = process.env[envKey];
      if (value) {
        return value;
      }
    }

    return undefined;
  }

  /**
   * Get model selection from various sources
   */
  static getModel(provider: LlmProvider, cliModel?: string): string {
    // 1. CLI override
    if (cliModel) {
      return cliModel;
    }

    // 2. Config file
    const config = this.loadConfig();
    if (config && config.provider === provider && config.model) {
      return config.model;
    }

    // 3. Environment variables
    const envModel = process.env.VIBESHIELD_MODEL;
    if (envModel) {
      return envModel;
    }

    // 4. Defaults
    const defaults: Record<LlmProvider, string> = {
      openai: 'gpt-4o-mini',
      anthropic: 'claude-sonnet-5-6',
      gemini: 'gemini-2.5-flash',
      ollama: 'deepseek-coder',
    };

    return defaults[provider];
  }

  /**
   * Get base URL for providers that need it (Ollama, custom endpoints)
   */
  static getBaseUrl(provider: LlmProvider, cliUrl?: string): string | undefined {
    // 1. CLI override
    if (cliUrl) {
      return cliUrl;
    }

    // 2. Config file
    const config = this.loadConfig();
    if (config && config.provider === provider && config.baseUrl) {
      return config.baseUrl;
    }

    // 3. Environment variables
    const envUrl = process.env.VIBESHIELD_BASE_URL;
    if (envUrl) {
      return envUrl;
    }

    // 4. Defaults for Ollama
    if (provider === 'ollama') {
      return process.env.OLLAMA_HOST || 'http://localhost:11434';
    }

    return undefined;
  }

  /**
   * Get concurrency setting
   */
  static getConcurrency(cliConcurrency?: number): number {
    // 1. CLI override
    if (cliConcurrency !== undefined && cliConcurrency > 0) {
      return cliConcurrency;
    }

    // 2. Config file
    const config = this.loadConfig();
    if (config && config.concurrency > 0) {
      return config.concurrency;
    }

    // 3. Environment variable
    const envConcurrency = process.env.VIBESHIELD_CONCURRENCY;
    if (envConcurrency) {
      const parsed = parseInt(envConcurrency, 10);
      if (!isNaN(parsed) && parsed > 0) {
        return parsed;
      }
    }

    // 4. Default
    return 5;
  }

  /**
   * Validate that necessary credentials are available
   */
  static validateConfig(
    provider: LlmProvider,
    cliKey?: string,
  ): { valid: boolean; error?: string } {
    if (provider === 'ollama') {
      // Ollama doesn't require API key
      return { valid: true };
    }

    const apiKey = this.getApiKey(provider, cliKey);
    if (!apiKey) {
      return {
        valid: false,
        error: `No API key found for ${provider}. Run 'vibeshield init' to configure, or set the appropriate environment variable.`,
      };
    }

    return { valid: true };
  }
}
