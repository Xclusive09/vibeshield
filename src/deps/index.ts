import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import simpleGit from 'simple-git';
import { getProjectDir, getVibeshieldDir, loadConfig, writeStateFile } from '../config.js';
import { mapLimit, type StageHooks } from '../pipeline.js';
import type { AiGateway } from '../services/ai-gateway-v2.js';
import type { Severity } from '../types/index.js';
import {
  discoverLockfiles,
  parseLockfile,
  parseLockfileContent,
  type ParsedLockfile,
} from './lockfiles.js';
import { dependencyKey, queryOsv, type OsvOptions } from './osv.js';
import {
  fetchPackage,
  fetchPackument,
  registrySignals,
  type Packument,
  type RegistryOptions,
} from './registry.js';
import { depsMarkdown, depsSarif } from './report.js';
import {
  analyzePackage,
  FINDING_SCORE,
  HIGH_SCORE,
  readInstalledPackage,
  scoreSignals,
  type PackageInput,
} from './signals.js';
import type { Dependency, DepFinding, DepsReport, Signal } from './types.js';

export interface DepsOptions {
  /** No network at all: skip OSV, registry metadata and tarball downloads. */
  offline?: boolean;
  /** Review packages whose versions changed since this git ref, from their registry tarballs. */
  diff?: string;
  /** LLM used to review suspicious packages. Without it, heuristics decide alone. */
  ai?: AiGateway;
  format?: string;
  output?: string;
  osv?: OsvOptions;
  registry?: RegistryOptions;
}

/** Upper bounds, so one huge lockfile cannot turn a run into thousands of downloads. */
const MAX_REGISTRY_LOOKUPS = 150;
const MAX_DIFF_PACKAGES = 40;
const MAX_EVIDENCE_CHARS = 7000;

function findingId(parts: string[]): string {
  return createHash('sha256').update(parts.join('\0')).digest('hex').slice(0, 16);
}

function evidenceFor(signals: Signal[]): string {
  const lines: string[] = [];
  for (const signal of signals) {
    lines.push(`Signal: ${signal.reason}${signal.file ? ` [${signal.file}]` : ''}`);
    if (signal.excerpt) lines.push(`  Code: ${signal.excerpt}`);
  }
  return lines.join('\n').slice(0, MAX_EVIDENCE_CHARS);
}

function mergeSignals(...groups: Signal[][]): Signal[] {
  const merged = new Map<string, Signal>();
  for (const signal of groups.flat()) if (!merged.has(signal.id)) merged.set(signal.id, signal);
  return [...merged.values()];
}

/** Packages that are new, or whose version changed, compared with the lockfile at `ref`. */
async function changedSince(
  root: string,
  lockfile: ParsedLockfile,
  ref: string,
): Promise<{ dep: Dependency; previous?: string }[]> {
  let old: Dependency[] = [];
  try {
    const content = await simpleGit(root).raw(['show', `${ref}:./${lockfile.path}`]);
    old = parseLockfileContent(root, lockfile.path, content).dependencies;
  } catch {
    // The lockfile did not exist at that ref: every package in it is new.
  }
  const oldVersions = new Map<string, string[]>();
  for (const dep of old)
    oldVersions.set(dep.name, [...(oldVersions.get(dep.name) || []), dep.version]);

  return lockfile.dependencies
    .filter((dep) => !(oldVersions.get(dep.name) || []).includes(dep.version))
    .map((dep) => ({ dep, previous: oldVersions.get(dep.name)?.[0] }));
}

export async function depsStage(
  targetPath: string,
  options: DepsOptions = {},
  hooks: StageHooks = {},
): Promise<{ report: DepsReport; written: { format: string; path: string }[] }> {
  const root = resolve(targetPath);
  const incomplete: string[] = [];
  const notes: string[] = [];
  const findings: DepFinding[] = [];

  // 1. Inventory.
  const lockfiles: ParsedLockfile[] = [];
  for (const path of discoverLockfiles(root)) {
    try {
      lockfiles.push(parseLockfile(root, path));
    } catch (err) {
      incomplete.push(`Could not parse ${path}: ${(err as Error).message}`);
    }
  }
  const deps = lockfiles.flatMap((l) => l.dependencies);
  if (lockfiles.some((l) => l.path.endsWith('pom.xml'))) {
    notes.push(
      'pom.xml: only dependencies with a literal version are checked; transitive ones are not resolved.',
    );
  }

  // 2. Known vulnerabilities and known-malicious packages.
  const knownMalicious = new Set<string>();
  if (options.offline) {
    notes.push('Offline: known-vulnerability and registry checks were skipped.');
  } else if (deps.length > 0) {
    hooks.progress?.(`Checking ${deps.length} package(s) against OSV...`);
    try {
      const advisories = await queryOsv(deps, {
        cacheFile: join(getVibeshieldDir(root), 'cache', 'osv.json'),
        ...options.osv,
      });
      const seen = new Set<string>();
      for (const dep of deps) {
        for (const advisory of advisories.get(dependencyKey(dep)) || []) {
          const id = findingId([advisory.id, dep.ecosystem, dep.name, dep.version]);
          if (seen.has(id)) continue;
          seen.add(id);
          if (advisory.malicious) knownMalicious.add(dependencyKey(dep));
          findings.push({
            id,
            kind: advisory.malicious ? 'malicious' : 'vulnerability',
            ecosystem: dep.ecosystem,
            name: dep.name,
            version: dep.version,
            lockfile: dep.lockfile,
            severity: advisory.severity,
            title: advisory.summary,
            details: advisory.malicious
              ? 'This exact version is reported as malicious. Remove it, and treat any machine that installed it as compromised: rotate the credentials it could reach.'
              : advisory.summary,
            advisories: [advisory.id, ...advisory.aliases],
            fixedVersion: advisory.fixedVersion,
            signals: [],
          });
        }
      }
    } catch (err) {
      incomplete.push(`Known-vulnerability lookup failed (${(err as Error).message}).`);
    }
  }

  // 3. Behaviour of installed npm packages.
  const npmDeps = deps.filter((dep) => dep.ecosystem === 'npm');
  const signalsByDep = new Map<string, Signal[]>();
  const notInstalled = npmDeps.filter((dep) => !dep.installPath || !existsSync(dep.installPath));
  for (const dep of npmDeps) {
    if (!dep.installPath || signalsByDep.has(dependencyKey(dep))) continue;
    const pkg = readInstalledPackage(dep.installPath, dep.name);
    if (pkg) signalsByDep.set(dependencyKey(dep), analyzePackage(pkg));
  }
  if (npmDeps.length > 0 && notInstalled.length === npmDeps.length && !options.diff) {
    notes.push(
      'node_modules is not installed (or the lockfile is not package-lock.json), so package contents were not inspected. Use --diff <ref> to review changed packages from the registry.',
    );
  }

  // 4. Changed packages, read from the registry instead of from disk.
  const packuments = new Map<string, Promise<Packument>>();
  const packument = (name: string) => {
    if (!packuments.has(name)) packuments.set(name, fetchPackument(name, options.registry));
    return packuments.get(name)!;
  };
  let registryFailed = false;

  if (options.diff && !options.offline) {
    const changed: { dep: Dependency; previous?: string }[] = [];
    for (const lockfile of lockfiles.filter((l) => l.ecosystem === 'npm')) {
      changed.push(...(await changedSince(root, lockfile, options.diff)));
    }
    const uniqueChanged = [...new Map(changed.map((c) => [dependencyKey(c.dep), c])).values()];
    if (uniqueChanged.length > MAX_DIFF_PACKAGES) {
      incomplete.push(
        `${uniqueChanged.length} packages changed since ${options.diff}; only the first ${MAX_DIFF_PACKAGES} were reviewed from the registry.`,
      );
    }
    notes.push(`${uniqueChanged.length} npm package(s) are new or changed since ${options.diff}.`);

    let done = 0;
    await mapLimit(uniqueChanged.slice(0, MAX_DIFF_PACKAGES), 6, async ({ dep, previous }) => {
      try {
        const meta = await packument(dep.name);
        const current = analyzePackage(
          await fetchPackage(dep.name, dep.version, meta, options.registry),
        );
        let introduced: Signal[] = [];
        if (previous) {
          let before: PackageInput | undefined;
          try {
            before = await fetchPackage(dep.name, previous, meta, options.registry);
          } catch {
            // The old version is gone from the registry: judge the new one on its own.
          }
          if (before) {
            const had = new Set(analyzePackage(before).map((s) => s.id));
            const fresh = current.filter((s) => !had.has(s.id) && s.id !== 'typosquat');
            if (fresh.some((s) => s.id === 'install-script')) {
              introduced.push({
                id: 'new-install-script',
                weight: 4,
                reason: `Version ${dep.version} adds an install script that ${previous} did not have`,
              });
            }
            if (fresh.some((s) => s.id !== 'install-script')) {
              introduced.push({
                id: 'new-behaviour',
                weight: 2,
                reason: `New in ${dep.version} compared with ${previous}: ${fresh.map((s) => s.id).join(', ')}`,
              });
            }
          }
        } else {
          introduced = [];
        }
        signalsByDep.set(
          dependencyKey(dep),
          mergeSignals(signalsByDep.get(dependencyKey(dep)) || [], current, introduced),
        );
      } catch (err) {
        registryFailed = true;
        incomplete.push(
          `Could not review ${dep.name}@${dep.version} from the registry (${(err as Error).message}).`,
        );
      }
      hooks.progress?.(
        `Reviewing changed packages... ${++done}/${Math.min(uniqueChanged.length, MAX_DIFF_PACKAGES)}`,
      );
    });
  } else if (options.diff && options.offline) {
    incomplete.push(
      '--diff needs the registry, but --offline was given: changed packages were not reviewed.',
    );
  }

  // 5. Publication metadata for packages that already look odd.
  if (!options.offline) {
    const interesting = npmDeps
      .filter((dep) => scoreSignals(signalsByDep.get(dependencyKey(dep)) || []).score >= 2)
      .slice(0, MAX_REGISTRY_LOOKUPS);
    let failures = 0;
    await mapLimit(interesting, 8, async (dep) => {
      try {
        const extra = registrySignals(
          dep.version,
          await packument(dep.name),
          (options.registry?.now || Date.now)(),
        );
        signalsByDep.set(
          dependencyKey(dep),
          mergeSignals(signalsByDep.get(dependencyKey(dep)) || [], extra),
        );
      } catch {
        failures++;
      }
    });
    if (failures > 0 && !registryFailed) {
      incomplete.push(`Registry metadata could not be fetched for ${failures} package(s).`);
    }
  }

  // 6. Turn scores into findings, with an LLM second opinion where one is available.
  let weak = 0;
  const suspicious: { dep: Dependency; signals: Signal[]; score: number; hard: boolean }[] = [];
  for (const dep of npmDeps) {
    const signals = signalsByDep.get(dependencyKey(dep));
    if (!signals || signals.length === 0 || knownMalicious.has(dependencyKey(dep))) continue;
    const { score, hard } = scoreSignals(signals);
    if (score >= FINDING_SCORE || hard) {
      if (!suspicious.some((s) => dependencyKey(s.dep) === dependencyKey(dep))) {
        suspicious.push({ dep, signals, score, hard });
      }
    } else {
      weak++;
    }
  }
  if (weak > 0) notes.push(`${weak} package(s) showed weak signals below the reporting threshold.`);

  let reviewed = 0;
  const reviewedFindings = await mapLimit(suspicious, 4, async ({ dep, signals, score, hard }) => {
    let severity: Severity = hard || score >= HIGH_SCORE ? 'P1' : 'P2';
    const finding: DepFinding = {
      id: findingId(['behaviour', dep.ecosystem, dep.name, dep.version]),
      kind: 'suspicious',
      ecosystem: dep.ecosystem,
      name: dep.name,
      version: dep.version,
      lockfile: dep.lockfile,
      severity,
      title: signals.slice().sort((a, b) => b.weight - a.weight)[0].reason,
      details: signals.map((s) => s.reason).join('; '),
      advisories: [],
      signals,
      score,
    };
    if (options.ai) {
      try {
        finding.review = await options.ai.reviewPackage(
          dep.name,
          dep.version,
          evidenceFor(signals),
        );
        if (finding.review.verdict === 'malicious') {
          severity = 'P0';
        } else if (finding.review.verdict === 'benign') {
          if (hard) {
            // A model verdict alone never clears a hard signal.
            finding.details +=
              ' (The LLM judged it benign, but a hard signal keeps this finding open.)';
          } else {
            finding.dismissed = true;
          }
        }
        finding.severity = severity;
      } catch (err) {
        incomplete.push(
          `LLM review of ${dep.name}@${dep.version} failed (${(err as Error).message}).`,
        );
      }
    }
    hooks.progress?.(`Reviewing suspicious packages... ${++reviewed}/${suspicious.length}`);
    return finding;
  });
  findings.push(...reviewedFindings);
  if (suspicious.length > 0 && !options.ai) {
    notes.push('No LLM was used: suspicious packages are rated by heuristics alone.');
  }

  const report: DepsReport = {
    generatedAt: new Date().toISOString(),
    lockfiles: lockfiles.map((l) => ({
      path: l.path,
      ecosystem: l.ecosystem,
      packages: l.dependencies.length,
    })),
    packages: new Set(deps.map(dependencyKey)).size,
    findings,
    incomplete,
    notes,
  };

  // 7. Reports.
  const config = loadConfig({ targetPath: root });
  const projectDir = getProjectDir(config.targetPath, config.projectId);
  writeStateFile(projectDir, 'deps-report.json', report);

  const requested =
    !options.format || options.format === 'all' ? 'markdown,json,sarif' : options.format;
  const targets: Record<string, { extension: string; content: () => string }> = {
    markdown: { extension: '.md', content: () => depsMarkdown(report) },
    json: { extension: '.json', content: () => JSON.stringify(report, null, 2) },
    sarif: { extension: '.sarif.json', content: () => JSON.stringify(depsSarif(report), null, 2) },
  };
  const written: { format: string; path: string }[] = [];
  for (const format of requested.split(',').map((f) => f.trim())) {
    const target = targets[format];
    if (!target) continue;
    const path = options.output
      ? resolve(options.output.replace(/\.[^./\\]+$/, '') + target.extension)
      : join(projectDir, `deps-report${target.extension}`);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, target.content());
    written.push({ format, path });
  }

  return { report, written };
}
