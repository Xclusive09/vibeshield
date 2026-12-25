import { Command } from 'commander';
import { VERSION } from './version.js';

const program = new Command();

program
  .name('vibeshield')
  .description('Hybrid (AST + LLM) security scanner for detecting application vulnerabilities')
  .version(VERSION)
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider (masked for security)')
  .option('--model <model>', 'LLM model to use for investigation')
  .option('--triage-model <model>', 'LLM model to use for triage')
  .option('--base-url <url>', 'Base URL for Ollama or custom LLM endpoint')
  .option('--concurrency <number>', 'Max concurrent API requests (default: from config, else 5)')
  .option('--no-cache', 'Ignore cached LLM verdicts and ask again')
  .addHelpText(
    'after',
    `
Examples:
  $ vibeshield init                    # Configure your API key and provider
  $ vibeshield                         # Run the whole pipeline on the current directory
  $ vibeshield run ./backend           # Run the whole pipeline on a specific directory
  $ vibeshield run -f sarif            # Only write the SARIF report
  $ vibeshield run --fail-on P1        # Exit 2 on new P0/P1 findings (for CI)
  $ vibeshield run --diff main         # Only scan files changed since main
  $ vibeshield baseline                # Accept current findings as known
  $ vibeshield deps                    # Check dependencies for known-bad and suspicious packages
  $ vibeshield deps --diff main        # Also review packages changed since main
  $ vibeshield profile                 # Learn what the repo does; later runs use it
  $ vibeshield run --deep              # Let the reviewer follow code across files

Pipeline stages (run does all five; each can also be run on its own):
  scan → process → triage → revalidate → report

Configuration:
  Run 'vibeshield init' to configure your LLM provider and API keys.
  Configuration is stored in: ~/.config/vibeshield/config.json

Supported Providers:
  openai, anthropic, gemini, ollama (local, defaults to http://localhost:11434)

Environment Variables:
  OPENAI_API_KEY              OpenAI API key
  ANTHROPIC_API_KEY           Anthropic API key
  GEMINI_API_KEY              Google Gemini API key
  VIBESHIELD_MODEL            Default model for investigation
  VIBESHIELD_BASE_URL         Base URL for Ollama or custom endpoints
  VIBESHIELD_CONCURRENCY      Max parallel API requests (default: 5)
`,
  );

import { scanCommand } from './commands/scan.js';
import { processCommand } from './commands/process.js';
import { triageCommand } from './commands/triage.js';
import { revalidateCommand } from './commands/revalidate.js';
import { reportCommand } from './commands/report.js';
import { initCommand } from './commands/init.js';
import { runCommand } from './commands/run.js';
import { baselineCommand } from './commands/baseline.js';
import { depsCommand } from './commands/deps.js';
import { profileCommand } from './commands/profile.js';

program.addCommand(runCommand, { isDefault: true });
program.addCommand(initCommand);
program.addCommand(scanCommand);
program.addCommand(processCommand);
program.addCommand(triageCommand);
program.addCommand(revalidateCommand);
program.addCommand(reportCommand);
program.addCommand(baselineCommand);
program.addCommand(depsCommand);
program.addCommand(profileCommand);

program.parse();
