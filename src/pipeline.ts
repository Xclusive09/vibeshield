import { dirname, join, resolve } from 'node:path';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { readFileSync } from 'node:fs';
import {
  DEFAULT_RULES,
  getProjectDir,
  getVibeshieldDir,
  loadConfig,
  readStateFile,
  saveConfig,
  writeStateFile,
} from './config.js';
import { scanDirectory } from './parsers/ast-parser.js';
import { generateMarkdown, generateSarif } from './report-formats.js';
import { AiGateway, type AiGatewayOptions } from './services/ai-gateway-v2.js';
import { ConfigManager } from './services/config-manager.js';
import { changedFilesSince, getGitAuthorForFile, isGitRepo } from './services/git-context.js';
import { loadProfile, profileExcerpt } from './profile/index.js';
import { deepReview } from './review/agent.js';
import { injectionNote } from './review/injection.js';
import type {
  CandidateSite,
  Evidence,
  Finding,
  ScanState,
  Severity,
  VibeshieldConfig,
} from './types/index.js';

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

/** Run `task` over `items`, at most `limit` at a time, keeping the input order. */
export async function mapLimit<T, R>(
  items: T[],
  limit: number,
  task: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await task(items[index], index);
    }
  });
  await Promise.all(workers);
  return results;
}

export function parseRules(rules?: string): string[] {
  if (!rules) return [...DEFAULT_RULES];
  return rules
    .split(',')
    .map((r) => r.trim())
    .filter(Boolean);
}

/** Build the LLM gateway. With a target path, verdicts are cached under `.vibeshield/cache`. */
export function createGateway(options: LlmOptions, targetPath?: string): AiGateway {
  try {
    return new AiGateway({
      ...options,
      cacheDir: targetPath ? join(getVibeshieldDir(targetPath), 'cache') : options.cacheDir,
    });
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
  suppressed: CandidateSite[];
  fileCount: number;
  filesScanned: number;
}

export interface ScanStageOptions {
  /** Only scan files that differ from this git ref. */
  diff?: string;
}

export async function scanStage(
  targetPath: string,
  rules: string[],
  options: ScanStageOptions = {},
): Promise<ScanResult> {
  const config = loadConfig({ targetPath, rules });
  saveConfig(config);

  let only: Set<string> | undefined;
  if (options.diff) {
    try {
      only = await changedFilesSince(targetPath, options.diff);
    } catch (err) {
      throw new StageError(
        `Could not list files changed since '${options.diff}': ${(err as Error).message.trim()}`,
      );
    }
  }

  const { candidates, suppressed, filesScanned } = scanDirectory(targetPath, config.rules, {
    only,
  });
  const state: ScanState = {
    projectId: config.projectId,
    scannedAt: new Date().toISOString(),
    candidates,
    suppressed,
    diffBase: options.diff,
  };
  writeStateFile(getProjectDir(config.targetPath, config.projectId), 'files.json', state);

  return {
    config,
    candidates,
    suppressed,
    fileCount: new Set(candidates.map((c) => c.filePath)).size,
    filesScanned,
  };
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

function baseFinding(candidate: CandidateSite) {
  return {
    id: candidate.id,
    ruleId: candidate.ruleId,
    filePath: candidate.filePath,
    lineStart: candidate.lineStart,
    lineEnd: candidate.lineEnd,
    snippet: candidate.snippet,
  };
}

export interface ProcessOptions {
  /** Let the reviewer read other files in the repository before deciding. Costs more calls. */
  deep?: boolean;
  /** Upper bound on LLM calls per candidate in deep mode. */
  maxSteps?: number;
}

/**
 * Keep only evidence the reviewer could actually have seen: the flagged file, or a file it read
 * in deep mode. Anything else is a guess and is dropped.
 */
export function validateEvidence(
  evidence: Evidence[],
  candidate: CandidateSite,
  filesRead: string[] = [],
): Evidence[] {
  const norm = (path: string) => path.trim().replace(/\\/g, '/').replace(/^\.\//, '');
  const flagged = norm(candidate.filePath);
  const allowed = new Set(filesRead.map(norm));
  const kept: Evidence[] = [];
  for (const item of evidence) {
    const file = norm(item.file);
    const inFlagged =
      file === flagged || flagged.endsWith(`/${file}`) || file.endsWith(`/${flagged}`);
    if (!Number.isInteger(item.line) || item.line < 1) continue;
    if (inFlagged) kept.push({ file: flagged, line: item.line, note: item.note });
    else if (allowed.has(file)) kept.push({ file, line: item.line, note: item.note });
  }
  return kept.slice(0, 8);
}

/** `ai` may be omitted when the scan produced no candidates: nothing needs a review then. */
export async function processStage(
  targetPath: string,
  ai: AiGateway | undefined,
  concurrency: number,
  hooks: StageHooks = {},
  options: ProcessOptions = {},
): Promise<ProcessResult> {
  const { config, projectDir } = projectDirFor(targetPath);
  const scanState = readStateFile<ScanState>(projectDir, 'files.json');
  const candidates = scanState?.candidates || [];
  if (candidates.length > 0 && !ai) {
    throw new StageError('An LLM provider is required to review candidates.');
  }
  const useGit = candidates.length > 0 && (await isGitRepo());
  const profile = loadProfile(targetPath);

  const failures: string[] = [];
  let done = 0;

  const findings = await mapLimit(candidates, concurrency, async (candidate): Promise<Finding> => {
    let finding: Finding;
    try {
      const background = profile ? profileExcerpt(profile, candidate.filePath) : undefined;
      let filesRead: string[] = [];
      let planted = candidate.injectionSuspected;
      let result;
      if (options.deep) {
        const deep = await deepReview(ai!, targetPath, candidate, {
          profile: background,
          maxSteps: options.maxSteps,
        });
        filesRead = deep.filesRead;
        planted ||= deep.injectionSuspected;
        result = deep;
      } else {
        result = await ai!.investigate(
          candidate.filePath,
          candidate.ruleId,
          candidate.snippet,
          candidate.context,
          background,
        );
      }

      finding = {
        ...baseFinding(candidate),
        vulnerabilityDescription: result.explanation,
        recommendedFix: result.remediation,
        status: result.isVulnerable ? 'SUSPECT' : 'FALSE_POSITIVE',
      };
      const evidence = validateEvidence(result.evidence, candidate, filesRead);
      if (evidence.length > 0) finding.evidence = evidence;

      if (planted) {
        // The code talks to the reviewer. Whatever the model said, a person has to look.
        finding.needsHumanReview = injectionNote(planted);
        if (!result.isVulnerable) {
          finding.status = 'SUSPECT';
          finding.vulnerabilityDescription = `The reviewer judged this safe, but that verdict is not trusted. Reviewer's reasoning: ${result.explanation}`;
        }
      }
      if (useGit) {
        finding.gitAuthor = await getGitAuthorForFile(candidate.filePath, candidate.lineStart);
      }
    } catch (err) {
      // Never drop a candidate on an API error: a silent drop would read as "clean".
      const message = (err as Error).message;
      failures.push(message);
      finding = {
        ...baseFinding(candidate),
        vulnerabilityDescription: `Not reviewed: the LLM call failed (${message})`,
        recommendedFix: '',
        status: 'UNREVIEWED',
      };
    }
    hooks.progress?.(`Processing candidates... ${++done}/${candidates.length}`);
    return finding;
  });

  // Suppressed sites are never sent to the LLM, but they stay visible in every report.
  for (const site of scanState?.suppressed || []) {
    findings.push({
      ...baseFinding(site),
      vulnerabilityDescription: `Suppressed by a vibeshield-ignore comment: ${site.suppression?.reason || 'no reason given'}`,
      recommendedFix: '',
      status: 'SUPPRESSED',
      suppressionReason: site.suppression?.reason,
    });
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
  concurrency: number,
  hooks: StageHooks = {},
): Promise<TriageResult> {
  const { projectDir } = projectDirFor(targetPath);
  const findings = readStateFile<Finding[]>(projectDir, 'findings.json') || [];
  const suspects = findings.filter((f) => f.status === 'SUSPECT');
  let done = 0;

  await mapLimit(suspects, concurrency, async (finding) => {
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
    hooks.progress?.(`Triaged ${++done}/${suspects.length} - ${finding.filePath}`);
  });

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
  /** Confirmed findings that are already in the baseline. */
  baselined: number;
  projectId: string;
}

export interface RevalidateOptions {
  concurrency?: number;
  /** Baseline file; defaults to `.vibeshield-baseline.json` in the target directory. */
  baseline?: string;
}

/** `ai` may be omitted when the caller already knows there is nothing to revalidate. */
export async function revalidateStage(
  targetPath: string,
  ai: AiGateway | undefined,
  hooks: StageHooks = {},
  options: RevalidateOptions = {},
): Promise<RevalidateResult> {
  const { config, projectDir } = projectDirFor(targetPath);
  const findings = readStateFile<Finding[]>(projectDir, 'findings.json') || [];
  const candidates = readStateFile<ScanState>(projectDir, 'files.json')?.candidates || [];
  const contextById = new Map(candidates.map((c) => [c.id, c.context]));

  const suspects = findings.filter((f) => f.status === 'SUSPECT');
  if (suspects.length > 0 && !ai) {
    throw new StageError('An LLM provider is required to revalidate suspect findings.');
  }
  let done = 0;
  const profile = loadProfile(targetPath);

  await mapLimit(suspects, options.concurrency || 1, async (finding) => {
    if (finding.needsHumanReview) {
      // A second model opinion could be steered by the same planted text: do not ask for one.
      finding.status = 'CONFIRMED';
      hooks.progress?.(`Revalidated ${++done}/${suspects.length} - ${finding.filePath}`);
      return;
    }
    try {
      const result = await ai!.revalidate(
        finding.ruleId,
        finding.filePath,
        finding.vulnerabilityDescription,
        finding.recommendedFix,
        finding.snippet,
        contextById.get(finding.id) || '',
        profile ? profileExcerpt(profile, finding.filePath) : undefined,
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
    hooks.progress?.(`Revalidated ${++done}/${suspects.length} - ${finding.filePath}`);
  });

  const known = readBaseline(baselinePath(targetPath, options.baseline));

  // Always written, so 'report' reflects this run instead of a stale one.
  const report = findings.map((f): Finding => {
    const entry: Finding = { ...f, severity: f.severity || 'P2' };
    if (entry.status === 'CONFIRMED' && known.has(entry.id)) entry.baselined = true;
    return entry;
  });
  writeStateFile(projectDir, 'report.json', report);

  return {
    report,
    revalidated: suspects.length,
    confirmed: report.filter((f) => f.status === 'CONFIRMED').length,
    falsePositives: report.filter((f) => f.status === 'FALSE_POSITIVE').length,
    baselined: report.filter((f) => f.baselined).length,
    projectId: config.projectId,
  };
}

// ---------------------------------------------------------------------------------------------
// baseline
// ---------------------------------------------------------------------------------------------

export const DEFAULT_BASELINE_FILE = '.vibeshield-baseline.json';

interface BaselineFile {
  version: 1;
  generatedAt: string;
  findings: { id: string; ruleId: string; filePath: string; severity: Severity }[];
}

export function baselinePath(targetPath: string, file?: string): string {
  return file ? resolve(file) : join(targetPath, DEFAULT_BASELINE_FILE);
}

function readBaseline(path: string): Set<string> {
  if (!existsSync(path)) return new Set();
  try {
    const data = JSON.parse(readFileSync(path, 'utf-8')) as BaselineFile;
    return new Set(data.findings.map((f) => f.id));
  } catch (err) {
    // A baseline that cannot be read must not silently hide or reveal findings.
    throw new StageError(`Could not read the baseline file ${path}: ${(err as Error).message}`);
  }
}

/** Record the confirmed findings of the last run as known. */
export function baselineStage(targetPath: string, file?: string): { path: string; count: number } {
  const { projectDir } = projectDirFor(targetPath);
  const report = readStateFile<Finding[]>(projectDir, 'report.json');
  if (!report) {
    throw new StageError("No report found. Run 'vibeshield run' first.");
  }
  const data: BaselineFile = {
    version: 1,
    generatedAt: new Date().toISOString(),
    findings: report
      .filter((f) => f.status === 'CONFIRMED')
      .map((f) => ({
        id: f.id,
        ruleId: f.ruleId,
        filePath: f.filePath,
        severity: f.severity || 'P2',
      })),
  };
  const path = baselinePath(targetPath, file);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(data, null, 2)}\n`);
  return { path, count: data.findings.length };
}

// ---------------------------------------------------------------------------------------------
// policy
// ---------------------------------------------------------------------------------------------

export function parseSeverity(value: string): Severity {
  const upper = value.toUpperCase();
  if ((SEVERITY_ORDER as readonly string[]).includes(upper)) return upper as Severity;
  throw new StageError(`Unknown severity '${value}'. Use one of: ${SEVERITY_ORDER.join(', ')}.`);
}

export interface PolicyResult {
  failed: boolean;
  /** New confirmed findings at or above the threshold. */
  blocking: Finding[];
  /** Candidates nobody reviewed. They fail the run too: an unreviewed site is not a clean one. */
  unreviewed: Finding[];
}

/** Decide whether a report breaks a `--fail-on` threshold. Baselined findings never count. */
export function evaluatePolicy(report: Finding[], failOn: Severity): PolicyResult {
  const limit = SEVERITY_ORDER.indexOf(failOn);
  const blocking = report.filter(
    (f) =>
      f.status === 'CONFIRMED' &&
      !f.baselined &&
      SEVERITY_ORDER.indexOf(f.severity || 'P2') <= limit,
  );
  const unreviewed = report.filter((f) => f.status === 'UNREVIEWED');
  return { failed: blocking.length > 0 || unreviewed.length > 0, blocking, unreviewed };
}

/** Exit code for a run that completed but broke the `--fail-on` threshold. */
export const POLICY_EXIT_CODE = 2;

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
