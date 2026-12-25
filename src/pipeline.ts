import { dirname, join, resolve } from 'node:path';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import {
  DEFAULT_RULES,
  getProjectDir,
  loadConfig,
  readStateFile,
  saveConfig,
  writeStateFile,
} from './config.js';
import { scanDirectory } from './parsers/ast-parser.js';
import { generateMarkdown, generateSarif } from './report-formats.js';
import { AiGateway, type AiGatewayOptions } from './services/ai-gateway-v2.js';
import { ConfigManager } from './services/config-manager.js';
import { getGitAuthorForFile, isGitRepo } from './services/git-context.js';
import type { CandidateSite, Finding, ScanState, VibeshieldConfig } from './types/index.js';

/**
 * The pipeline stages as plain functions. They never print and never exit the process, so the
 * single-stage commands and `run` can share them and decide for themselves how to report.
 */

/** A stage could not run at all (missing input, bad configuration). */
export class StageError extends Error {}

export interface StageHooks {
  /** Short status line for a spinner. */
  progress?: (text: string) => void;
  /** Something went wrong but the stage carried on. */
  warn?: (text: string) => void;
}

export type LlmOptions = AiGatewayOptions;

function projectDirFor(targetPath: string): { config: VibeshieldConfig; projectDir: string } {
  const config = loadConfig({ targetPath });
  return { config, projectDir: getProjectDir(config.targetPath, config.projectId) };
}

function findingId(candidate: CandidateSite): string {
  return `${candidate.ruleId}-${candidate.filePath}:${candidate.lineStart}`;
}

export function parseRules(rules?: string): string[] {
  if (!rules) return [...DEFAULT_RULES];
  return rules
    .split(',')
    .map((r) => r.trim())
    .filter(Boolean);
}

export function createGateway(options: LlmOptions): AiGateway {
  try {
    return new AiGateway(options);
  } catch (err) {
    throw new StageError((err as Error).message);
  }
}

// ---------------------------------------------------------------------------------------------
// scan
// ---------------------------------------------------------------------------------------------

export interface ScanResult {
  config: VibeshieldConfig;
  candidates: CandidateSite[];
  fileCount: number;
}

export function scanStage(targetPath: string, rules: string[]): ScanResult {
  const config = loadConfig({ targetPath, rules });
  saveConfig(config);

  const candidates = scanDirectory(targetPath, config.rules);
  const state: ScanState = {
    projectId: config.projectId,
    scannedAt: new Date().toISOString(),
    candidates,
  };
  writeStateFile(getProjectDir(config.targetPath, config.projectId), 'files.json', state);

  return { config, candidates, fileCount: new Set(candidates.map((c) => c.filePath)).size };
}

// ---------------------------------------------------------------------------------------------
// process
// ---------------------------------------------------------------------------------------------

export interface ProcessResult {
  findings: Finding[];
  total: number;
  suspects: number;
  falsePositives: number;
  /** One message per candidate whose LLM call failed. */
  failures: string[];
  projectId: string;
}

export async function processStage(
  targetPath: string,
  ai: AiGateway,
  concurrency: number,
  hooks: StageHooks = {},
): Promise<ProcessResult> {
  const { config, projectDir } = projectDirFor(targetPath);
  const candidates = readStateFile<ScanState>(projectDir, 'files.json')?.candidates || [];
  const useGit = candidates.length > 0 && (await isGitRepo());

  const findings: Finding[] = [];
  const failures: string[] = [];

  for (let i = 0; i < candidates.length; i += concurrency) {
    const batch = candidates.slice(i, i + concurrency);
    const results = await Promise.all(
      batch.map(async (candidate): Promise<Finding> => {
        const base = {
          id: findingId(candidate),
          ruleId: candidate.ruleId,
          filePath: candidate.filePath,
          lineStart: candidate.lineStart,
          lineEnd: candidate.lineEnd,
          snippet: candidate.snippet,
        };
        try {
          const result = await ai.investigate(
            candidate.filePath,
            candidate.ruleId,
            candidate.snippet,
            candidate.context,
          );
          const finding: Finding = {
            ...base,
            vulnerabilityDescription: result.explanation,
            recommendedFix: result.remediation,
            status: result.isVulnerable ? 'SUSPECT' : 'FALSE_POSITIVE',
          };
          if (useGit) {
            finding.gitAuthor = await getGitAuthorForFile(candidate.filePath, candidate.lineStart);
          }
          return finding;
        } catch (err) {
          // Never drop a candidate on an API error: a silent drop would read as "clean".
          const message = (err as Error).message;
          failures.push(message);
          return {
            ...base,
            vulnerabilityDescription: `Not reviewed: the LLM call failed (${message})`,
            recommendedFix: '',
            status: 'UNREVIEWED',
          };
        }
      }),
    );
    findings.push(...results);
    hooks.progress?.(
      `Processing candidates... ${Math.min(i + concurrency, candidates.length)}/${candidates.length}`,
    );
  }

  writeStateFile(projectDir, 'findings.json', findings);

  return {
    findings,
    total: candidates.length,
    suspects: findings.filter((f) => f.status === 'SUSPECT').length,
    falsePositives: findings.filter((f) => f.status === 'FALSE_POSITIVE').length,
    failures,
    projectId: config.projectId,
  };
}

// ---------------------------------------------------------------------------------------------
// triage
// ---------------------------------------------------------------------------------------------

export const SEVERITY_ORDER = ['P0', 'P1', 'P2', 'LOW'] as const;

export interface TriageResult {
  triaged: number;
  /** Severity counts in P0, P1, P2, LOW order; severities with no findings are left out. */
  counts: [string, number][];
}

export async function triageStage(
  targetPath: string,
  ai: AiGateway,
  hooks: StageHooks = {},
): Promise<TriageResult> {
  const { projectDir } = projectDirFor(targetPath);
  const findings = readStateFile<Finding[]>(projectDir, 'findings.json') || [];
  const suspects = findings.filter((f) => f.status === 'SUSPECT');

  for (const [index, finding] of suspects.entries()) {
    try {
      const result = await ai.triage(
        finding.ruleId,
        finding.filePath,
        finding.vulnerabilityDescription,
        finding.snippet,
      );
      finding.severity = result.severity;
    } catch (err) {
      hooks.warn?.(`Failed to triage ${finding.filePath}: ${(err as Error).message}`);
      finding.severity = 'P2';
    }
    hooks.progress?.(`Triaged ${index + 1}/${suspects.length} - ${finding.filePath}`);
  }

  if (suspects.length > 0) writeStateFile(projectDir, 'findings.json', findings);

  const counts = SEVERITY_ORDER.map((sev): [string, number] => [
    sev,
    suspects.filter((f) => (f.severity || 'P2') === sev).length,
  ]).filter(([, count]) => count > 0);

  return { triaged: suspects.length, counts };
}

// ---------------------------------------------------------------------------------------------
// revalidate
// ---------------------------------------------------------------------------------------------

export interface RevalidateResult {
  report: Finding[];
  revalidated: number;
  confirmed: number;
  falsePositives: number;
  projectId: string;
}

/** `ai` may be omitted when the caller already knows there is nothing to revalidate. */
export async function revalidateStage(
  targetPath: string,
  ai: AiGateway | undefined,
  hooks: StageHooks = {},
): Promise<RevalidateResult> {
  const { config, projectDir } = projectDirFor(targetPath);
  const findings = readStateFile<Finding[]>(projectDir, 'findings.json') || [];
  const candidates = readStateFile<ScanState>(projectDir, 'files.json')?.candidates || [];
  const contextBySite = new Map(candidates.map((c) => [`${c.filePath}:${c.lineStart}`, c.context]));

  const suspects = findings.filter((f) => f.status === 'SUSPECT');
  if (suspects.length > 0 && !ai) {
    throw new StageError('An LLM provider is required to revalidate suspect findings.');
  }

  for (const [index, finding] of suspects.entries()) {
    try {
      const result = await ai!.revalidate(
        finding.ruleId,
        finding.filePath,
        finding.vulnerabilityDescription,
        finding.recommendedFix,
        finding.snippet,
        contextBySite.get(`${finding.filePath}:${finding.lineStart}`) || '',
      );
      if (result.agreeWithFinding) {
        finding.status = 'CONFIRMED';
      } else {
        finding.status = 'FALSE_POSITIVE';
        finding.vulnerabilityDescription += `\n[Revalidation: Disputed - ${result.reasoning}]`;
      }
    } catch (err) {
      // Fail closed: a finding we could not double-check stays in the report.
      hooks.warn?.(`Failed to revalidate ${finding.filePath}: ${(err as Error).message}`);
      finding.status = 'CONFIRMED';
    }
    hooks.progress?.(`Revalidated ${index + 1}/${suspects.length} - ${finding.filePath}`);
  }

  // Always written, so 'report' reflects this run instead of a stale one.
  const report = findings.map((f) => ({ ...f, severity: f.severity || ('P2' as const) }));
  writeStateFile(projectDir, 'report.json', report);

  return {
    report,
    revalidated: suspects.length,
    confirmed: report.filter((f) => f.status === 'CONFIRMED').length,
    falsePositives: report.filter((f) => f.status === 'FALSE_POSITIVE').length,
    projectId: config.projectId,
  };
}

// ---------------------------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------------------------

export interface ReportOptions {
  /** "all" or a comma-separated list of markdown, json, sarif. */
  format?: string;
  /** Base output path; the extension is replaced per format. */
  output?: string;
}

export interface ReportResult {
  report: Finding[];
  written: { format: string; path: string }[];
  unknownFormats: string[];
  confirmed: number;
}

const REPORT_FILES: Record<string, { extension: string; filename: string }> = {
  markdown: { extension: '.md', filename: 'report.md' },
  json: { extension: '.json', filename: 'report.json' },
  sarif: { extension: '.sarif.json', filename: 'report.sarif.json' },
};

export function reportStage(targetPath: string, options: ReportOptions = {}): ReportResult {
  const { config, projectDir } = projectDirFor(targetPath);
  const report = readStateFile<Finding[]>(projectDir, 'report.json');
  if (!report) {
    throw new StageError("No report found. Run 'revalidate' first.");
  }

  const scannedAt =
    readStateFile<{ scannedAt: string }>(projectDir, 'files.json')?.scannedAt ||
    new Date().toISOString();

  const requested =
    !options.format || options.format === 'all' ? 'markdown,json,sarif' : options.format;
  const formats = requested
    .split(',')
    .map((f) => f.trim())
    .filter(Boolean);

  const written: ReportResult['written'] = [];
  const unknownFormats: string[] = [];

  for (const format of formats) {
    const target = REPORT_FILES[format];
    if (!target) {
      unknownFormats.push(format);
      continue;
    }

    const content =
      format === 'markdown'
        ? generateMarkdown(report, config.projectId, scannedAt)
        : JSON.stringify(format === 'sarif' ? generateSarif(report) : report, null, 2);

    const outputPath = options.output
      ? resolve(options.output.replace(/\.[^./\\]+$/, '') + target.extension)
      : join(projectDir, target.filename);

    const outputDir = dirname(outputPath);
    if (!existsSync(outputDir)) mkdirSync(outputDir, { recursive: true });
    writeFileSync(outputPath, content);
    written.push({ format, path: outputPath });
  }

  return {
    report,
    written,
    unknownFormats,
    confirmed: report.filter((f) => f.status === 'CONFIRMED').length,
  };
}

/** Concurrency from a CLI flag, falling back to the saved config and then the default. */
export function resolveConcurrency(flag?: string): number {
  return parseInt(flag || '', 10) || ConfigManager.getConcurrency();
}
