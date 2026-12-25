export type Severity = 'P0' | 'P1' | 'P2' | 'LOW';

// UNREVIEWED: the AST flagged the site but the LLM call failed, so nobody has judged it yet.
// SUPPRESSED: silenced by a `vibeshield-ignore` comment in the code; never sent to the LLM.
export type FindingStatus =
  | 'SUSPECT'
  | 'CONFIRMED'
  | 'FALSE_POSITIVE'
  | 'UNREVIEWED'
  | 'SUPPRESSED';

export type LlmProvider = 'openai' | 'anthropic' | 'gemini' | 'ollama';

export interface CandidateSite {
  /**
   * Stable fingerprint: a hash of the rule, the file path relative to the scan root and the
   * flagged code. It does not include the line number, so it survives unrelated edits.
   */
  id: string;
  filePath: string;
  ruleId: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  context: string;
  /** Set when a `vibeshield-ignore` comment covers this site. */
  suppression?: { reason: string };
}

export interface Finding {
  id: string;
  ruleId: string;
  filePath: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  vulnerabilityDescription: string;
  recommendedFix: string;
  severity?: Severity;
  status: FindingStatus;
  gitAuthor?: string;
  /** Present in the baseline file: known, so it is not reported as new and never fails a run. */
  baselined?: boolean;
  /** The reason given in the `vibeshield-ignore` comment, for SUPPRESSED findings. */
  suppressionReason?: string;
}

export interface ScanState {
  projectId: string;
  scannedAt: string;
  candidates: CandidateSite[];
  /** Sites silenced by a `vibeshield-ignore` comment. Reported, but not reviewed. */
  suppressed?: CandidateSite[];
  /** Set when only files changed since a git ref were scanned. */
  diffBase?: string;
}

export interface VibeshieldConfig {
  projectId: string;
  targetPath: string;
  rules: string[];
  ai: {
    provider: LlmProvider;
    model: string;
    triageModel?: string;
    apiKey?: string;
    baseUrl?: string;
  };
  concurrency: number;
}

export interface AstRule {
  id: string;
  name: string;
  description: string;
  check: (node: import('@typescript-eslint/types').TSESTree.Node) => boolean;
}

export interface AiInvestigateResult {
  isVulnerable: boolean;
  explanation: string;
  remediation: string;
}

export interface TriageResult {
  severity: Severity;
  reasoning: string;
}

export interface RevalidateResult {
  agreeWithFinding: boolean;
  reasoning: string;
}
