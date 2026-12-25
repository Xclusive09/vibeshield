import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { join, extname, relative, resolve, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { parse } from '@typescript-eslint/typescript-estree';
import type { TSESTree } from '@typescript-eslint/typescript-estree';
import type { AstRule, CandidateSite } from '../types/index.js';
import { detectInjection } from '../review/injection.js';
import { rawSqlRule } from './rules/raw-sql.js';
import { missingValidationRule } from './rules/missing-validation.js';
import { unsafeEvalRule } from './rules/unsafe-eval.js';
import { hardcodedSecretRule } from './rules/hardcoded-secret.js';
import { unguardedEndpointRule } from './rules/unguarded-endpoint.js';
import { insecureRandomRule } from './rules/insecure-random.js';

const SUPPORTED_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);
const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.vibeshield',
  'coverage',
]);

const RULE_REGISTRY: Record<string, AstRule> = {
  'raw-sql': rawSqlRule,
  'missing-validation': missingValidationRule,
  'unsafe-eval': unsafeEvalRule,
  'hardcoded-secret': hardcodedSecretRule,
  'unguarded-endpoint': unguardedEndpointRule,
  'insecure-random': insecureRandomRule,
};

function getRules(ruleIds: string[]): AstRule[] {
  const unknown = ruleIds.filter((id) => !RULE_REGISTRY[id]);
  if (unknown.length > 0) {
    console.warn(
      `Warning: unknown rule(s) ignored: ${unknown.join(', ')}. Available: ${Object.keys(RULE_REGISTRY).join(', ')}`,
    );
  }
  return ruleIds.map((id) => RULE_REGISTRY[id]).filter((r): r is AstRule => r !== undefined);
}

function collectFiles(dir: string, files: string[] = []): string[] {
  if (!existsSync(dir)) return files;

  for (const entry of readdirSync(dir)) {
    const fullPath = join(dir, entry);
    const stat = statSync(fullPath);

    if (stat.isDirectory()) {
      if (!IGNORED_DIRS.has(entry)) {
        collectFiles(fullPath, files);
      }
    } else if (stat.isFile() && SUPPORTED_EXTENSIONS.has(extname(entry))) {
      files.push(fullPath);
    }
  }

  return files;
}

const FUNCTION_TYPES = new Set([
  'FunctionDeclaration',
  'FunctionExpression',
  'ArrowFunctionExpression',
  'MethodDefinition',
]);
const MAX_FUNCTION_LINES = 120;
const WINDOW = 40;
const MAX_IMPORT_LINES = 30;

/** Line range of the function around `node`, skipping one-line callbacks to reach a useful scope. */
function enclosingFunction(node: TSESTree.Node): { start: number; end: number } | undefined {
  let current: TSESTree.Node | undefined = node.parent;
  let found: { start: number; end: number } | undefined;
  while (current) {
    if (FUNCTION_TYPES.has(current.type) && current.loc) {
      found = { start: current.loc.start.line, end: current.loc.end.line };
      // A tiny arrow function tells the reviewer nothing: keep climbing.
      if (found.end - found.start >= 3) return found;
    }
    current = current.parent;
  }
  return found;
}

/**
 * What the reviewer sees for a flagged line: the file's imports, then the enclosing function (or
 * a window around the line when there is none, or the function is very long), with line numbers.
 */
export function buildContext(
  lines: string[],
  lineNum: number,
  scope?: { start: number; end: number },
): { snippet: string; context: string } {
  const snippet = lines[lineNum - 1] || '';
  let start: number;
  let end: number;
  let label: string;

  if (scope && scope.end - scope.start + 1 <= MAX_FUNCTION_LINES) {
    ({ start, end } = scope);
    label = `enclosing function, lines ${start}-${end}`;
  } else {
    const low = scope ? scope.start : 1;
    const high = scope ? scope.end : lines.length;
    const radius = scope ? WINDOW : 15;
    start = Math.max(low, lineNum - radius);
    end = Math.min(high, lineNum + radius);
    label = scope
      ? `part of a long function (lines ${scope.start}-${scope.end}), showing ${start}-${end}`
      : `no enclosing function, showing lines ${start}-${end}`;
  }

  const numbered = (from: number, to: number) =>
    lines
      .slice(from - 1, to)
      .map((text, i) => `${from + i}: ${text}`)
      .join('\n');

  const imports: string[] = [];
  for (let i = 0; i < lines.length && imports.length < MAX_IMPORT_LINES; i++) {
    const inShown = i + 1 >= start && i + 1 <= end;
    if (
      !inShown &&
      /^\s*(?:import\s|export\s+.*\sfrom\s|(?:const|let|var)\s+.*=\s*require\()/.test(lines[i])
    ) {
      imports.push(`${i + 1}: ${lines[i]}`);
    }
  }

  const parts: string[] = [];
  if (imports.length > 0) parts.push(`// imports\n${imports.join('\n')}`);
  parts.push(`// ${label}\n${numbered(start, end)}`);
  return { snippet, context: parts.join('\n\n') };
}

function traverseAst(
  ast: TSESTree.Program,
  rules: AstRule[],
  filePath: string,
  source: string,
): CandidateSite[] {
  const candidates: CandidateSite[] = [];
  const lines = source.split('\n');

  function visit(node: TSESTree.Node) {
    for (const rule of rules) {
      try {
        if (rule.check(node)) {
          const loc = node.loc;
          if (!loc) continue;

          const { snippet, context } = buildContext(lines, loc.start.line, enclosingFunction(node));

          candidates.push({
            id: '',
            filePath: relative(process.cwd(), filePath),
            ruleId: rule.name,
            lineStart: loc.start.line,
            lineEnd: loc.end?.line || loc.start.line,
            snippet,
            context,
          });
        }
      } catch {
        // skip nodes that fail rule check
      }
    }

    for (const key of Object.keys(node)) {
      if (key === 'parent') continue;
      const child = (node as unknown as Record<string, unknown>)[key];
      if (child && typeof child === 'object') {
        if (Array.isArray(child)) {
          for (const item of child) {
            if (item && typeof item === 'object' && 'type' in item) {
              (item as TSESTree.Node).parent = node;
              visit(item as TSESTree.Node);
            }
          }
        } else if ('type' in child) {
          // typescript-estree's parse() does not set parent pointers; rules that walk upwards need them.
          (child as TSESTree.Node).parent = node;
          visit(child as TSESTree.Node);
        }
      }
    }
  }

  visit(ast);
  return candidates;
}

const IGNORE_COMMENT =
  /vibeshield-ignore(?:[ \t]+([\w,-]+))?(?:[ \t]+--[ \t]*(.*?))?[ \t]*(?:\*\/|-->)?[ \t]*$/;

/**
 * A `vibeshield-ignore` comment on the flagged line, or alone on the line above it, silences that
 * site. `vibeshield-ignore raw-sql -- reason` targets one rule (or a comma-separated list);
 * without a rule name, or with `all`, it silences every rule.
 */
export function findSuppression(
  lines: string[],
  lineNum: number,
  ruleName: string,
): { reason: string } | undefined {
  const sameLine = lines[lineNum - 1] || '';
  const previous = (lines[lineNum - 2] || '').trim();
  // The line above only counts when it is a comment on its own, not code with a trailing comment.
  const previousIsComment = /^(\/\/|\/\*|\*|#|<!--)/.test(previous);

  for (const text of [sameLine, previousIsComment ? previous : '']) {
    const match = IGNORE_COMMENT.exec(text);
    if (!match) continue;
    const rules = (match[1] || 'all').split(',');
    if (rules.includes('all') || rules.includes(ruleName)) {
      return { reason: (match[2] || '').trim() || 'no reason given' };
    }
  }
  return undefined;
}

/** Hash of rule, root-relative path, flagged code and its occurrence number in the file. */
function fingerprint(ruleId: string, relPath: string, snippet: string, occurrence: number): string {
  const normalized = snippet.replace(/\s+/g, ' ').trim();
  return createHash('sha256')
    .update([ruleId, relPath, normalized, String(occurrence)].join('\0'))
    .digest('hex')
    .slice(0, 16);
}

export interface ScanOptions {
  /** When set, only these files (absolute paths) are scanned. */
  only?: Set<string>;
}

export interface ScanOutput {
  candidates: CandidateSite[];
  suppressed: CandidateSite[];
  filesScanned: number;
}

export function scanDirectory(
  targetPath: string,
  ruleIds: string[],
  options: ScanOptions = {},
): ScanOutput {
  const rules = getRules(ruleIds);
  if (rules.length === 0) {
    console.error('No valid rules found. Check your config.');
    process.exit(1);
  }

  const root = resolve(targetPath);
  const files = collectFiles(root).filter((file) => !options.only || options.only.has(file));
  const candidates: CandidateSite[] = [];
  const suppressed: CandidateSite[] = [];

  for (const file of files) {
    try {
      const source = readFileSync(file, 'utf-8');
      const ast = parse(source, {
        loc: true,
        range: true,
        comment: true,
        tokens: false,
        jsx: extname(file) === '.tsx' || extname(file) === '.jsx',
      });

      const lines = source.split('\n');
      const relPath = relative(root, file).split(sep).join('/');
      const seen = new Map<string, number>();

      for (const candidate of traverseAst(ast, rules, file, source)) {
        const key = `${candidate.ruleId}\0${candidate.snippet.replace(/\s+/g, ' ').trim()}`;
        const occurrence = seen.get(key) || 0;
        seen.set(key, occurrence + 1);
        candidate.id = fingerprint(candidate.ruleId, relPath, candidate.snippet, occurrence);

        const injection = detectInjection(candidate.context);
        if (injection) candidate.injectionSuspected = injection;

        const suppression = findSuppression(lines, candidate.lineStart, candidate.ruleId);
        if (suppression) {
          suppressed.push({ ...candidate, suppression });
        } else {
          candidates.push(candidate);
        }
      }
    } catch (err) {
      console.warn(`Warning: Failed to parse ${file}:`, (err as Error).message);
    }
  }

  return { candidates, suppressed, filesScanned: files.length };
}
