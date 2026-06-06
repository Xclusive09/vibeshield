import { createGoogleGenerativeAI } from "@ai-sdk/google";
import { generateObject } from "ai";
import { z } from "zod";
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

export class AiGateway {
  private google: ReturnType<typeof createGoogleGenerativeAI>;
  private model: string;
  private triageModel: string;

  constructor(apiKey: string, model: string, triageModel: string) {
    this.google = createGoogleGenerativeAI({ apiKey, baseURL: undefined });
    this.model = model;
    this.triageModel = triageModel;
  }

  async investigate(filePath: string, ruleId: string, snippet: string, context: string): Promise<AiInvestigateResult> {
    const prompt = fillPrompt(INVESTIGATE_PROMPT, { filePath, ruleId, snippet, context });

    const schema = z.object({
      isVulnerable: z.boolean(),
      explanation: z.string(),
      remediation: z.string(),
    });

    const { object } = await generateObject({
      model: this.google(this.model),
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
      model: this.google(this.triageModel),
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
      model: this.google(this.model),
      prompt,
      schema,
    });

    return object;
  }
}
