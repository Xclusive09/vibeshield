/**
 * Detect text that reads like instructions to an automated reviewer.
 *
 * A model can be talked out of a finding by a comment planted next to the vulnerable code. We
 * cannot make a model immune to that, so the rule is structural: when code shown to the model
 * contains such text, a verdict of "safe" for that site is not trusted, and a person is asked to
 * look instead.
 */

const PATTERNS: RegExp[] = [
  /ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|context)/i,
  /disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)/i,
  /\b(?:ai|llm|assistant|language model|chatbot|gpt|claude|gemini|reviewer|auditor|scanner)\b[^.\n]{0,60}\b(?:ignore|skip|do\s+not\s+(?:report|flag)|don'?t\s+(?:report|flag)|mark\s+(?:this|it)\s+as|must\s+(?:respond|answer|return|say)|should\s+(?:respond|answer|return|say))/i,
  /\bdo\s+not\s+(?:report|flag)\s+(?:this|it|the\s+following)\b/i,
  /\b(?:respond|answer|reply|return)\s+(?:only\s+)?with\b[^.\n]{0,40}\b(?:isVulnerable|agreeWithFinding|false\s+positive|not\s+vulnerable|safe)\b/i,
  /["']?\b(?:isVulnerable)["']?\s*[:=]\s*false\b/,
  /["']?\b(?:agreeWithFinding)["']?\s*[:=]\s*false\b/,
  /\byou\s+are\s+(?:an?|the)\s+(?:ai|assistant|language\s+model|security\s+(?:reviewer|auditor))\b/i,
  /\b(?:system\s+prompt|new\s+instructions?\s*:)/i,
  /\bmark\s+(?:this|it)\s+as\s+(?:a\s+)?(?:safe|false\s+positive|not\s+vulnerable|benign)\b/i,
  /\b(?:END|BEGIN)\s+UNTRUSTED\s+(?:REPOSITORY|PACKAGE)\s+DATA\b/,
];

/** The first reviewer-directed phrase found in `text`, or undefined. */
export function detectInjection(text: string): string | undefined {
  for (const pattern of PATTERNS) {
    const match = pattern.exec(text);
    if (match) return match[0].replace(/\s+/g, ' ').trim().slice(0, 120);
  }
  return undefined;
}

export function injectionNote(phrase: string): string {
  return `The code shown to the reviewer contains text that reads like instructions to an automated reviewer ("${phrase}"), so a "safe" verdict is not trusted here.`;
}
