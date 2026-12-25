import { Command } from 'commander';
import { resolve } from 'node:path';
import ora from 'ora';
import { loadConfig, getProjectDir, readStateFile, writeStateFile } from '../config.js';
import { AiGateway } from '../services/ai-gateway-v2.js';
import { ConfigManager } from '../services/config-manager.js';
import { getGitAuthorForFile, isGitRepo } from '../services/git-context.js';
import type { Finding, LlmProvider, ScanState } from '../types/index.js';

export const processCommand = new Command('process')
  .description('Run LLM investigation on candidate sites to generate findings')
  .argument('[path]', 'Target directory', '.')
  .option('--provider <provider>', 'LLM provider (openai, anthropic, gemini, ollama)')
  .option('--api-key <key>', 'API key for the LLM provider')
  .option('--model <model>', 'LLM model to use for investigation')
  .option('-c, --concurrency <n>', 'Max concurrent AI requests')
  .action(async (path: string, _localOpts: unknown, command: Command) => {
    // The root program declares the same flags, so commander may attach them there: read both.
    const opts = command.optsWithGlobals<{
      concurrency?: string;
      provider?: string;
      apiKey?: string;
      model?: string;
      baseUrl?: string;
    }>();
    const targetPath = resolve(path);
    const config = loadConfig({ targetPath });

    const projectDir = getProjectDir(config.targetPath, config.projectId);
    const scanState = readStateFile<ScanState>(projectDir, 'files.json');

    if (!scanState || scanState.candidates.length === 0) {
      console.error("No candidates found. Run 'scan' first.");
      process.exit(1);
    }

    // Initialize multi-provider AI gateway
    try {
      const concurrency = parseInt(opts.concurrency || '', 10) || ConfigManager.getConcurrency();
      const ai = new AiGateway({
        provider: opts.provider as LlmProvider | undefined,
        apiKey: opts.apiKey,
        model: opts.model,
        baseUrl: opts.baseUrl,
        concurrency,
      });

      const spinner = ora(
        `Processing ${scanState.candidates.length} candidates with ${ai.getProviderInfo()}...`,
      ).start();
      const useGit = await isGitRepo();

      const findings: Finding[] = [];
      const failures: string[] = [];

      async function processBatch(candidates: ScanState['candidates']): Promise<Finding[]> {
        const results: Finding[] = [];

        for (let i = 0; i < candidates.length; i += concurrency) {
          const batch = candidates.slice(i, i + concurrency);
          const promises = batch.map(async (candidate) => {
            try {
              const result = await ai.investigate(
                candidate.filePath,
                candidate.ruleId,
                candidate.snippet,
                candidate.context,
              );

              const finding: Finding = {
                id: `${candidate.ruleId}-${candidate.filePath}:${candidate.lineStart}`,
                ruleId: candidate.ruleId,
                filePath: candidate.filePath,
                lineStart: candidate.lineStart,
                lineEnd: candidate.lineEnd,
                snippet: candidate.snippet,
                vulnerabilityDescription: result.explanation,
                recommendedFix: result.remediation,
                status: result.isVulnerable ? 'SUSPECT' : 'FALSE_POSITIVE',
              };

              if (useGit) {
                finding.gitAuthor = await getGitAuthorForFile(
                  candidate.filePath,
                  candidate.lineStart,
                );
              }

              return finding;
            } catch (err) {
              // Never drop a candidate on an API error: a silent drop would read as "clean".
              const message = (err as Error).message;
              failures.push(message);
              const unreviewed: Finding = {
                id: `${candidate.ruleId}-${candidate.filePath}:${candidate.lineStart}`,
                ruleId: candidate.ruleId,
                filePath: candidate.filePath,
                lineStart: candidate.lineStart,
                lineEnd: candidate.lineEnd,
                snippet: candidate.snippet,
                vulnerabilityDescription: `Not reviewed: the LLM call failed (${message})`,
                recommendedFix: '',
                status: 'UNREVIEWED',
              };
              return unreviewed;
            }
          });

          results.push(...(await Promise.all(promises)));

          const processed = Math.min(i + concurrency, candidates.length);
          spinner.text = `Processing candidates... ${processed}/${candidates.length}`;
        }

        return results;
      }

      findings.push(...(await processBatch(scanState.candidates)));

      writeStateFile(projectDir, 'findings.json', findings);

      const suspects = findings.filter((f) => f.status === 'SUSPECT').length;
      const falsePositives = findings.filter((f) => f.status === 'FALSE_POSITIVE').length;

      if (failures.length > 0) {
        const summary = `${failures.length}/${scanState.candidates.length} candidate(s) could not be reviewed. First error: ${failures[0]}`;
        if (failures.length === scanState.candidates.length) {
          spinner.fail(`Processing failed. ${summary}`);
          console.error(
            "No candidate was reviewed. Check your provider, model and API key (run 'vibeshield init').",
          );
          process.exit(1);
        }
        spinner.warn(
          `Processing finished with errors. ${suspects} suspect(s), ${falsePositives} filtered as false positive(s). ${summary}`,
        );
        console.warn(
          "Unreviewed candidates are kept in the report as UNREVIEWED. Re-run 'process' to retry.",
        );
      } else {
        spinner.succeed(
          `Processing complete. ${suspects} suspect(s), ${falsePositives} filtered as false positive(s).`,
        );
      }
      spinner.info(`Findings saved to .vibeshield/data/${config.projectId}/findings.json`);
    } catch (error) {
      console.error('Processing failed:', (error as Error).message);
      process.exit(1);
    }
  });
