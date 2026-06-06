import { Command } from "commander";
import inquirer from "inquirer";
import { ConfigManager, type LlmProvider, type VibeshieldUserConfig } from "../services/config-manager.js";
import chalk from "chalk";

export const initCommand = new Command("init")
  .description("Initialize Vibeshield configuration")
  .action(async () => {
    console.info(chalk.cyan("\n🛡️  Vibeshield Configuration Setup\n"));
    console.info(chalk.gray("This will guide you through setting up your LLM provider and API keys.\n"));

    try {
      // Step 1: Select Provider
      const { provider } = await inquirer.prompt<{ provider: LlmProvider }>([
        {
          type: "list",
          name: "provider",
          message: "Which LLM provider do you prefer?",
          choices: [
            { name: "OpenAI (gpt-4o-mini, gpt-4o, etc.)", value: "openai" },
            { name: "Anthropic Claude (sonnet, opus, etc.)", value: "anthropic" },
            { name: "Google Gemini (1.5-pro, 2.0-flash, etc.)", value: "gemini" },
            { name: "Ollama (local LLM)", value: "ollama" },
          ],
          default: "gemini",
        },
      ]);

      console.info(`\n${chalk.green("✓")} Selected provider: ${chalk.bold(provider)}\n`);

      // Step 2: Get API Key or Base URL
      let apiKey: string | undefined;
      let baseUrl: string | undefined;

      if (provider === "ollama") {
        const { ollamaUrl } = await inquirer.prompt<{ ollamaUrl: string }>([
          {
            type: "input",
            name: "ollamaUrl",
            message: "Ollama Base URL:",
            default: "http://localhost:11434",
            validate: (input) => {
              if (!input) return "Base URL is required";
              try {
                new URL(input);
                return true;
              } catch {
                return "Invalid URL format";
              }
            },
          },
        ]);
        baseUrl = ollamaUrl;
        console.info(`\n${chalk.green("✓")} Ollama URL: ${chalk.bold(baseUrl)}\n`);
      } else {
        const { key } = await inquirer.prompt<{ key: string }>([
          {
            type: "password",
            name: "key",
            message: `${provider.toUpperCase()} API Key:`,
            mask: "*",
            validate: (input) => {
              if (!input) return "API Key is required";
              if (input.length < 10) return "API Key seems too short";
              return true;
            },
          },
        ]);
        apiKey = key;
        console.info(`\n${chalk.green("✓")} API Key configured (${apiKey.substring(0, 4)}...${apiKey.substring(apiKey.length - 4)})\n`);
      }

      // Step 3: Select Model
      const modelChoices: Record<LlmProvider, string[]> = {
        openai: ["gpt-4o-mini", "gpt-4o", "gpt-4-turbo", "gpt-3.5-turbo"],
        anthropic: [
          "claude-3-5-sonnet-20241022",
          "claude-3-opus-20250219",
          "claude-3-haiku-20240307",
        ],
        gemini: ["gemini-1.5-pro", "gemini-2.0-flash", "gemini-1.5-flash"],
        ollama: ["deepseek-coder", "llama2", "mistral", "neural-chat"],
      };

      const { model } = await inquirer.prompt<{ model: string }>([
        {
          type: "list",
          name: "model",
          message: "Select default model for security analysis:",
          choices: modelChoices[provider],
          default: modelChoices[provider][0],
        },
      ]);

      console.info(`\n${chalk.green("✓")} Model selected: ${chalk.bold(model)}\n`);

      // Step 4: Concurrency setting
      const { concurrency } = await inquirer.prompt<{ concurrency: number }>([
        {
          type: "number",
          name: "concurrency",
          message: "Max concurrent API requests (1-10):",
          default: 5,
          validate: (input?: number) => {
            if (typeof input !== "number" || Number.isNaN(input) || input < 1 || input > 10) {
              return "Must be between 1 and 10";
            }
            return true;
          },
        },
      ]);

      console.info(`\n${chalk.green("✓")} Concurrency: ${chalk.bold(concurrency)}\n`);

      // Save configuration
      const config: VibeshieldUserConfig = {
        provider,
        apiKey,
        baseUrl,
        model,
        concurrency: typeof concurrency === "number" ? concurrency : 5,
      };

      ConfigManager.saveConfig(config);
      const configPath = ConfigManager.getConfigPath();

      console.info(chalk.green("\n✅ Configuration saved successfully!\n"));
      console.info(chalk.gray(`Config location: ${configPath}\n`));

      // Summary
      console.info(chalk.cyan("Configuration Summary:"));
      console.info(chalk.gray(`  Provider:    ${chalk.white(provider)}`));
      console.info(chalk.gray(`  Model:       ${chalk.white(model)}`));
      console.info(chalk.gray(`  Concurrency: ${chalk.white(String(concurrency))}`));
      if (baseUrl) {
        console.info(chalk.gray(`  Base URL:    ${chalk.white(baseUrl)}`));
      }
      console.info();

      console.info(chalk.cyan("Next steps:"));
      console.info(chalk.gray("  1. Run your first scan: vibeshield scan /path/to/project"));
      console.info(chalk.gray("  2. Investigate findings:  vibeshield process /path/to/project"));
      console.info(chalk.gray("  3. View help:             vibeshield --help\n"));
    } catch (error) {
      if (error instanceof Error && error.message === "User force closed the prompt") {
        console.info(chalk.yellow("\n✋ Setup cancelled by user\n"));
        process.exit(0);
      }
      throw error;
    }
  });
