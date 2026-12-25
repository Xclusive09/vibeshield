import { Command } from 'commander';
import { resolve } from 'node:path';
import ora from 'ora';
import { loadConfig, getProjectDir, readStateFile, writeStateFile } from '../config.js';
import { AiGateway } from '../services/ai-gateway-v2.js';
import type { Finding, LlmProvider } from '../types/index.js';

export const triageCommand = new Command('triage')
  .description('Classify findings by severity (P0/P1/P2/LOW) using a cheaper model')
  .argument('[path]', 'Target directory', '.')
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider')
  .option('--triage-model <model>', 'LLM model to use for triage')
  .action(async (path: string, _localOpts: unknown, command: Command) => {
    const opts = command.optsWithGlobals<{
      provider?: string;
      apiKey?: string;
      model?: string;
      triageModel?: string;
      baseUrl?: string;
    }>();
    const targetPath = resolve(path);
    const config = loadConfig({ targetPath });

    const projectDir = getProjectDir(config.targetPath, config.projectId);
    const findings = readStateFile<Finding[]>(projectDir, 'findings.json');

    if (!findings || findings.length === 0) {
      console.error("No findings found. Run 'process' first.");
      process.exit(1);
    }

    const suspects = findings.filter((f) => f.status === 'SUSPECT');
    if (suspects.length === 0) {
      console.info('No suspect findings to triage.');
      return;
    }

    // Initialize multi-provider AI gateway
    try {
      const ai = new AiGateway({
        provider: opts.provider as LlmProvider | undefined,
        apiKey: opts.apiKey,
        model: opts.model,
        triageModel: opts.triageModel,
        baseUrl: opts.baseUrl,
      });

      const spinner = ora(
        `Triaging ${suspects.length} suspect(s) with ${ai.getProviderInfo()}...`,
      ).start();

      for (const finding of suspects) {
        try {
          const result = await ai.triage(
            finding.ruleId,
            finding.filePath,
            finding.vulnerabilityDescription,
            finding.snippet,
          );
          finding.severity = result.severity;
          spinner.text = `Triaged ${suspects.indexOf(finding) + 1}/${suspects.length} - ${finding.filePath}`;
        } catch (err) {
          console.warn(`Failed to triage ${finding.filePath}: ${(err as Error).message}`);
          finding.severity = 'P2';
        }
      }

      writeStateFile(projectDir, 'findings.json', findings);

      const severityCounts = new Map<string, number>();
      for (const f of suspects) {
        const sev = f.severity || 'P2';
        severityCounts.set(sev, (severityCounts.get(sev) || 0) + 1);
      }

      const summary = [...severityCounts.entries()].sort((a, b) => {
        const order = ['P0', 'P1', 'P2', 'LOW'];
        return order.indexOf(a[0]) - order.indexOf(b[0]);
      });

      spinner.succeed('Triage complete. Severity breakdown:');
      for (const [severity, count] of summary) {
        console.info(`  ${severity}: ${count}`);
      }
    } catch (error) {
      console.error('Failed to initialize AI gateway:', (error as Error).message);
      process.exit(1);
    }
  });
