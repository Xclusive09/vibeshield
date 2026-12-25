import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { join, extname, relative } from 'node:path';
import { parse } from '@typescript-eslint/typescript-estree';
import type { TSESTree } from '@typescript-eslint/typescript-estree';
import type { AstRule, CandidateSite } from '../types/index.js';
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

function getLines(
  source: string,
  lineNum: number,
  context: number = 10,
): { snippet: string; context: string } {
  const lines = source.split('\n');
  const start = Math.max(0, lineNum - 1 - context);
  const end = Math.min(lines.length, lineNum - 1 + context);

  const snippet = lines[lineNum - 1] || '';
  const contextLines = lines
    .slice(start, end)
    .map((l, i) => `${start + i + 1}: ${l}`)
    .join('\n');

  return { snippet, context: contextLines };
}

function traverseAst(
  ast: TSESTree.Program,
  rules: AstRule[],
  filePath: string,
  source: string,
): CandidateSite[] {
  const candidates: CandidateSite[] = [];

  function visit(node: TSESTree.Node) {
    for (const rule of rules) {
      try {
        if (rule.check(node)) {
          const loc = node.loc;
          if (!loc) continue;

          const { snippet, context } = getLines(source, loc.start.line);

          candidates.push({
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

export function scanDirectory(targetPath: string, ruleIds: string[]): CandidateSite[] {
  const rules = getRules(ruleIds);
  if (rules.length === 0) {
    console.error('No valid rules found. Check your config.');
    process.exit(1);
  }

  const files = collectFiles(targetPath);
  const allCandidates: CandidateSite[] = [];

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

      const candidates = traverseAst(ast, rules, file, source);
      allCandidates.push(...candidates);
    } catch (err) {
      console.warn(`Warning: Failed to parse ${file}:`, (err as Error).message);
    }
  }

  return allCandidates;
}
