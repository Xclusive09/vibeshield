import { generateObject } from "ai";
import { createOpenAI } from "@ai-sdk/openai";
import { createAnthropic } from "@ai-sdk/anthropic";
import { createGoogleGenerativeAI } from "@ai-sdk/google";
import type { LanguageModelV1 } from "@ai-sdk/provider";
import { z } from "zod";
import { ConfigManager, type LlmProvider } from "./config-manager.js";
import type { AiInvestigateResult, TriageResult, RevalidateResult } from "../types/index.js";

const INVESTIGATE_PROMPT = `You are a senior Application Security Engineer auditing a potential codebase vulnerability discovered by our AST engine.

Verify if the target code context actually poses a security threat or if sufficient mitigations (e.g. sanitization, input schemas) are implemented.

Rules:
1. Trace parameters and values in the surrounding code context.
2. Determine if this constitutes a true security issue.
3. If it is a real vulnerability, provide a code rewrite patch correcting the issue.

Target Snippet:
Path: {{filePath}}
Rule Triggered: {{ruleId}}
Code:
\`\`\`
{{snippet}}
\`\`\`

Surrounding Context:
\`\`\`
{{context}}
\`\`\`

Return JSON matching this schema exactly.`;

const TRIAGE_PROMPT = `You are a security triage assistant. Classify the severity of this confirmed vulnerability.

Severity levels:
- P0: Critical - Immediate exploitation possible, data breach risk
- P1: High - Significant security issue, should be fixed urgently
- P2: Medium - Security concern but lower risk or harder to exploit
- LOW: Informational - Minor concern, best practice violation

Finding:
- Rule: {{ruleId}}
- Path: {{filePath}}
- Description: {{vulnerabilityDescription}}
- Code:
\`\`\`
{{snippet}}
\`\`\`

Return JSON matching this schema exactly.`;

const REVALIDATE_PROMPT = `You are an independent AppSec auditor. A peer identified this vulnerability. Challenge their assumption.

Look for hidden sanitizers, framework-level abstractions, or context that renders this exploit impossible.

Finding to audit:
- Rule: {{ruleId}}
- Path: {{filePath}}
- Original description: {{vulnerabilityDescription}}
- Original fix: {{recommendedFix}}
- Code:
\`\`\`
{{snippet}}
\`\`\`

Surrounding Context:
\`\`\`
{{context}}
\`\`\`

Return JSON matching this schema exactly.`;

function fillPrompt(template: string, vars: Record<string, string>): string {
  let result = template;
  for (const [key, value] of Object.entries(vars)) {
    result = result.replaceAll(`{{${key}}}`, value);
  }
  return result;
}

export interface AiGatewayOptions {
  provider?: LlmProvider;
  apiKey?: string;
  model?: string;
  triageModel?: string;
  baseUrl?: string;
  concurrency?: number;
}

export class AiGateway {
  private provider: LlmProvider;
  private apiKey?: string;
  private model: string;
  private triageModel: string;
  private baseUrl?: string;
  private concurrency: number;

  constructor(options?: AiGatewayOptions) {
    // Get provider from options, config, or default
    this.provider = options?.provider || ConfigManager.loadConfig()?.provider || "gemini";

    // Get API key with fallback chain
    this.apiKey = options?.apiKey || ConfigManager.getApiKey(this.provider);

    // Get model
    this.model = options?.model || ConfigManager.getModel(this.provider);
    this.triageModel = options?.triageModel || this.getDefaultTriageModel();

    // Get base URL (for Ollama)
    this.baseUrl = options?.baseUrl || ConfigManager.getBaseUrl(this.provider);

    // Get concurrency
    this.concurrency = options?.concurrency || ConfigManager.getConcurrency();

    // Validate configuration
    const validation = ConfigManager.validateConfig(this.provider);
    if (!validation.valid) {
      throw new Error(validation.error);
    }
  }

  private getDefaultTriageModel(): string {
    const triageModels: Record<LlmProvider, string> = {
      openai: "gpt-4o-mini",
      anthropic: "claude-3-haiku-20240307",
      gemini: "gemini-2.0-flash-lite",
      ollama: "deepseek-coder",
    };
    return triageModels[this.provider];
  }

  private getLanguageModel(): LanguageModelV1 {
    switch (this.provider) {
      case "openai":
        return createOpenAI({ apiKey: this.apiKey })(this.model) as unknown as LanguageModelV1;
      case "anthropic":
        return createAnthropic({ apiKey: this.apiKey })(this.model) as unknown as LanguageModelV1;
      case "gemini":
        return createGoogleGenerativeAI({ apiKey: this.apiKey })(this.model) as unknown as LanguageModelV1;
      case "ollama":
        return createOpenAI({ apiKey: "ollama", baseURL: this.baseUrl || "http://localhost:11434/v1" })(this.model) as unknown as LanguageModelV1;
      default:
        throw new Error(`Unsupported provider: ${this.provider}`);
    }
  }

  private getLanguageModelForTriage(): LanguageModelV1 {
    switch (this.provider) {
      case "openai":
        return createOpenAI({ apiKey: this.apiKey })(this.triageModel) as unknown as LanguageModelV1;
      case "anthropic":
        return createAnthropic({ apiKey: this.apiKey })(this.triageModel) as unknown as LanguageModelV1;
      case "gemini":
        return createGoogleGenerativeAI({ apiKey: this.apiKey })(this.triageModel) as unknown as LanguageModelV1;
      case "ollama":
        return createOpenAI({ apiKey: "ollama", baseURL: this.baseUrl || "http://localhost:11434/v1" })(this.triageModel) as unknown as LanguageModelV1;
      default:
        throw new Error(`Unsupported provider: ${this.provider}`);
    }
  }

  async investigate(filePath: string, ruleId: string, snippet: string, context: string): Promise<AiInvestigateResult> {
    const prompt = fillPrompt(INVESTIGATE_PROMPT, { filePath, ruleId, snippet, context });

    const schema = z.object({
      isVulnerable: z.boolean(),
      explanation: z.string(),
      remediation: z.string(),
    });

    const { object } = await generateObject({
      model: this.getLanguageModel(),
      prompt,
      schema,
    });

    return object;
  }

  async triage(ruleId: string, filePath: string, vulnerabilityDescription: string, snippet: string): Promise<TriageResult> {
    const prompt = fillPrompt(TRIAGE_PROMPT, { ruleId, filePath, vulnerabilityDescription, snippet });

    const schema = z.object({
      severity: z.enum(["P0", "P1", "P2", "LOW"]),
      reasoning: z.string(),
    });

    const { object } = await generateObject({
      model: this.getLanguageModelForTriage(),
      prompt,
      schema,
    });

    return object;
  }

  async revalidate(
    ruleId: string,
    filePath: string,
    vulnerabilityDescription: string,
    recommendedFix: string,
    snippet: string,
    context: string
  ): Promise<RevalidateResult> {
    const prompt = fillPrompt(REVALIDATE_PROMPT, {
      ruleId,
      filePath,
      vulnerabilityDescription,
      recommendedFix,
      snippet,
      context,
    });

    const schema = z.object({
      agreeWithFinding: z.boolean(),
      reasoning: z.string(),
    });

    const { object } = await generateObject({
      model: this.getLanguageModel(),
      prompt,
      schema,
    });

    return object;
  }

  /**
   * Get provider info for logging/debugging
   */
  getProviderInfo(): string {
    return `${this.provider}::${this.model} (triage: ${this.triageModel}, concurrency: ${this.concurrency})`;
  }
}
