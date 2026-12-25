import type { Severity } from '../types/index.js';

/** Ecosystem names as OSV.dev spells them. */
export type Ecosystem = 'npm' | 'PyPI' | 'Go' | 'crates.io' | 'RubyGems' | 'Packagist' | 'Maven';

export interface Dependency {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** Lockfile or manifest it came from, relative to the scan root. */
  lockfile: string;
  /** Listed in the project's own manifest, where the lockfile format tells us. */
  direct?: boolean;
  /** Where the package is installed on disk, when known (npm only). */
  installPath?: string;
}

export interface Signal {
  /** Stable identifier, for example `install-script` or `credential-access`. */
  id: string;
  /** How much it adds to the risk score. */
  weight: number;
  /** Plain-language reason shown to the user. */
  reason: string;
  /** A hard signal is never cleared by a model verdict alone. */
  hard?: boolean;
  /** File inside the package where it was seen. */
  file?: string;
  /** A short piece of the matching code, for the report and for LLM review. */
  excerpt?: string;
}

export type DepFindingKind = 'malicious' | 'vulnerability' | 'suspicious';

export interface DepFinding {
  id: string;
  kind: DepFindingKind;
  ecosystem: Ecosystem;
  name: string;
  version: string;
  lockfile: string;
  severity: Severity;
  title: string;
  details: string;
  /** Advisory identifiers (GHSA, CVE, MAL). */
  advisories: string[];
  fixedVersion?: string;
  /** Behaviour signals behind a suspicious finding. */
  signals: Signal[];
  score?: number;
  /** What the LLM said, when it was asked. */
  review?: { verdict: 'malicious' | 'suspicious' | 'benign'; explanation: string };
  /** True when a model called it benign and no hard signal kept it open. */
  dismissed?: boolean;
}

export interface DepsReport {
  generatedAt: string;
  lockfiles: { path: string; ecosystem: Ecosystem; packages: number }[];
  packages: number;
  findings: DepFinding[];
  /** Checks that could not run. A report with entries here is not a clean result. */
  incomplete: string[];
  notes: string[];
}
