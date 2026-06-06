import { Command } from "commander";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { dirname } from "node:path";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

let version = "1.0.0-MVP";
try {
  const pkgPath = join(__dirname, "../package.json");
  const pkg = JSON.parse(readFileSync(pkgPath, "utf-8"));
  version = pkg.version;
} catch {
  // ignore
}

const program = new Command();

program
  .name("vibeshield")
  .description("Hybrid (AST + LLM) security scanner for detecting application vulnerabilities")
  .version(version)
  .option("--provider <provider>", "LLM provider (openai, anthropic, gemini, ollama)")
  .option("--api-key <key>", "API key for the LLM provider (masked for security)")
  .option("--model <model>", "LLM model to use for investigation")
  .option("--triage-model <model>", "LLM model to use for triage")
  .option("--base-url <url>", "Base URL for Ollama or custom LLM endpoint")
  .option("--concurrency <number>", "Max concurrent API requests", "5")
  .addHelpText(
    "after",
    `
Examples:
  $ vibeshield init                    # Configure your API key and provider
  $ vibeshield scan                    # Scan current directory with all rules
  $ vibeshield scan ./backend          # Scan specific directory
  $ vibeshield process                 # Investigate candidates with AI
  $ vibeshield triage                  # Classify findings by severity
  $ vibeshield revalidate              # Audit findings to reduce false positives
  $ vibeshield report                  # Generate all report formats
  $ vibeshield report -f markdown      # Generate only Markdown report

Pipeline:
  scan → process → triage → revalidate → report

Configuration:
  Run 'vibeshield init' to configure your LLM provider and API keys.
  Configuration is stored in: ~/.config/vibeshield/config.json

Supported Providers:
  - openai      (gpt-4o-mini, gpt-4o, gpt-4-turbo)
  - anthropic   (claude-3-sonnet, claude-3-opus, claude-3-haiku)
  - gemini      (gemini-1.5-pro, gemini-2.0-flash)
  - ollama      (local LLM, requires Ollama running on http://localhost:11434)

Environment Variables:
  OPENAI_API_KEY              OpenAI API key
  ANTHROPIC_API_KEY           Anthropic API key
  GEMINI_API_KEY              Google Gemini API key
  VIBESHIELD_MODEL            Default model for investigation
  VIBESHIELD_BASE_URL         Base URL for Ollama or custom endpoints
  VIBESHIELD_CONCURRENCY      Max parallel API requests (default: 5)
`
  );

import { scanCommand } from "./commands/scan.js";
import { processCommand } from "./commands/process.js";
import { triageCommand } from "./commands/triage.js";
import { revalidateCommand } from "./commands/revalidate.js";
import { reportCommand } from "./commands/report.js";
import { initCommand } from "./commands/init.js";

program.addCommand(initCommand);
program.addCommand(scanCommand);
program.addCommand(processCommand);
program.addCommand(triageCommand);
program.addCommand(revalidateCommand);
program.addCommand(reportCommand);

program.parse();
