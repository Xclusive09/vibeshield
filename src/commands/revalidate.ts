import { Command } from 'commander';
import { resolve } from 'node:path';
import ora from 'ora';
import { loadConfig, getProjectDir, readStateFile, writeStateFile } from '../config.js';
import { AiGateway } from '../services/ai-gateway-v2.js';
import type { Finding, LlmProvider, ScanState } from '../types/index.js';

export const revalidateCommand = new Command('revalidate')
  .description('Double-check findings to reduce false positives with independent audit')
  .argument('[path]', 'Target directory', '.')
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider')
  .option('--model <model>', 'LLM model to use for investigation')
  .action(async (path: string, _localOpts: unknown, command: Command) => {
    const opts = command.optsWithGlobals<{
      provider?: string;
      apiKey?: string;
      model?: string;
      baseUrl?: string;
    }>();
    const targetPath = resolve(path);
    const config = loadConfig({ targetPath });

    const projectDir = getProjectDir(config.targetPath, config.projectId);
    const findings = readStateFile<Finding[]>(projectDir, 'findings.json');
    const scanState = readStateFile<ScanState>(projectDir, 'files.json');

    if (!findings || findings.length === 0) {
      console.error("No findings found. Run 'process' first.");
      process.exit(1);
    }

    const candidates = scanState?.candidates || [];
    const candidatesByPath = new Map<string, (typeof candidates)[0]>();
    for (const c of candidates) {
      candidatesByPath.set(`${c.filePath}:${c.lineStart}`, c);
    }

    const suspects = findings.filter((f) => f.status === 'SUSPECT');
    if (suspects.length === 0) {
      // Still write the report so 'report' reflects this run instead of a stale one.
      writeStateFile(
        projectDir,
        'report.json',
        findings.map((f) => ({ ...f, severity: f.severity || 'P2' })),
      );
      console.info('No suspect findings to revalidate.');
      return;
    }

    // Initialize multi-provider AI gateway
    try {
      const ai = new AiGateway({
        provider: opts.provider as LlmProvider | undefined,
        apiKey: opts.apiKey,
        model: opts.model,
        baseUrl: opts.baseUrl,
      });

      const spinner = ora(
        `Revalidating ${suspects.length} finding(s) with independent audit using ${ai.getProviderInfo()}...`,
      ).start();

      for (const finding of suspects) {
        const candidate = candidatesByPath.get(`${finding.filePath}:${finding.lineStart}`);
        const context = candidate?.context || '';

        try {
          const result = await ai.revalidate(
            finding.ruleId,
            finding.filePath,
            finding.vulnerabilityDescription,
            finding.recommendedFix,
            finding.snippet,
            context,
          );

          if (!result.agreeWithFinding) {
            finding.status = 'FALSE_POSITIVE';
            finding.vulnerabilityDescription += `\n[Revalidation: Disputed - ${result.reasoning}]`;
          } else {
            finding.status = 'CONFIRMED';
          }

          spinner.text = `Revalidated ${suspects.indexOf(finding) + 1}/${suspects.length} - ${finding.filePath}`;
        } catch (err) {
          // Fail closed: a finding we could not double-check stays in the report.
          console.warn(`Failed to revalidate ${finding.filePath}: ${(err as Error).message}`);
          finding.status = 'CONFIRMED';
        }
      }

      const report = findings.map((f) => ({
        ...f,
        severity: f.severity || 'P2',
        status: f.status,
      }));

      writeStateFile(projectDir, 'report.json', report);

      const confirmed = findings.filter((f) => f.status === 'CONFIRMED').length;
      const filtered = findings.filter((f) => f.status === 'FALSE_POSITIVE').length;

      spinner.succeed(
        `Revalidation complete. ${confirmed} confirmed, ${filtered} filtered as false positive(s).`,
      );
      spinner.info(`Report saved to .vibeshield/data/${config.projectId}/report.json`);
    } catch (error) {
      console.error('Failed to initialize AI gateway:', (error as Error).message);
      process.exit(1);
    }
  });
