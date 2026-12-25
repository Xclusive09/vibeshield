export type Severity = 'P0' | 'P1' | 'P2' | 'LOW';

// UNREVIEWED: the AST flagged the site but the LLM call failed, so nobody has judged it yet.
export type FindingStatus = 'SUSPECT' | 'CONFIRMED' | 'FALSE_POSITIVE' | 'UNREVIEWED';

export type LlmProvider = 'openai' | 'anthropic' | 'gemini' | 'ollama';

export interface CandidateSite {
  filePath: string;
  ruleId: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  context: string;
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
}

export interface ScanState {
  projectId: string;
  scannedAt: string;
  candidates: CandidateSite[];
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
