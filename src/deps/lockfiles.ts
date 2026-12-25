import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, join, relative, sep } from 'node:path';
import type { Dependency, Ecosystem } from './types.js';

/**
 * Lockfile and manifest parsers. Each one is a pure function from file text to a list of pinned
 * packages; nothing here touches the network or runs any code from the project.
 */

type Parsed = Omit<Dependency, 'lockfile'>;
type Parser = (content: string, dir: string) => Parsed[];

function unique(deps: Parsed[]): Parsed[] {
  const seen = new Map<string, Parsed>();
  for (const dep of deps) {
    const key = `${dep.ecosystem}\0${dep.name}\0${dep.version}`;
    const existing = seen.get(key);
    if (!existing) seen.set(key, dep);
    else if (dep.direct) existing.direct = true;
  }
  return [...seen.values()];
}

// --- npm -------------------------------------------------------------------------------------

interface NpmLock {
  packages?: Record<
    string,
    {
      version?: string;
      link?: boolean;
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
      optionalDependencies?: Record<string, string>;
    }
  >;
  dependencies?: Record<string, { version?: string; dependencies?: NpmLock['dependencies'] }>;
}

export const parsePackageLock: Parser = (content, dir) => {
  const lock = JSON.parse(content) as NpmLock;
  const deps: Parsed[] = [];

  if (lock.packages) {
    const root = lock.packages[''] || {};
    const direct = new Set([
      ...Object.keys(root.dependencies || {}),
      ...Object.keys(root.devDependencies || {}),
      ...Object.keys(root.optionalDependencies || {}),
    ]);
    for (const [key, entry] of Object.entries(lock.packages)) {
      const marker = key.lastIndexOf('node_modules/');
      if (marker === -1 || entry.link || !entry.version) continue;
      const name = key.slice(marker + 'node_modules/'.length);
      deps.push({
        ecosystem: 'npm',
        name,
        version: entry.version,
        direct: key === `node_modules/${name}` && direct.has(name),
        installPath: join(dir, key),
      });
    }
    return unique(deps);
  }

  // lockfileVersion 1: a nested tree.
  const walk = (tree: NpmLock['dependencies'], depth: number) => {
    for (const [name, entry] of Object.entries(tree || {})) {
      if (entry.version)
        deps.push({ ecosystem: 'npm', name, version: entry.version, direct: depth === 0 });
      walk(entry.dependencies, depth + 1);
    }
  };
  walk(lock.dependencies, 0);
  return unique(deps);
};

/** `name@version` with an optional leading slash and trailing peer suffix, in any pnpm format. */
function splitPnpmKey(raw: string): { name: string; version: string } | undefined {
  let key = raw
    .trim()
    .replace(/^['"]|['"]$/g, '')
    .replace(/^\//, '');
  key = key.replace(/\(.*$/, ''); // peer dependency suffix (v6 and later)
  const at = key.lastIndexOf('@');
  if (at > 0) {
    const version = key.slice(at + 1).replace(/_.*$/, ''); // peer suffix in v5
    return /^\d/.test(version) ? { name: key.slice(0, at), version } : undefined;
  }
  // pnpm v5: /name/1.2.3 or /@scope/name/1.2.3
  const slash = key.lastIndexOf('/');
  if (slash > 0) {
    const version = key.slice(slash + 1).replace(/_.*$/, '');
    return /^\d/.test(version) ? { name: key.slice(0, slash), version } : undefined;
  }
  return undefined;
}

export const parsePnpmLock: Parser = (content) => {
  const deps: Parsed[] = [];
  let inPackages = false;
  for (const line of content.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      inPackages = /^(packages|snapshots):\s*$/.test(line);
      continue;
    }
    if (!inPackages) continue;
    const match = /^ {2}(\S.*?):\s*$/.exec(line);
    if (!match) continue;
    const parsed = splitPnpmKey(match[1]);
    if (parsed) deps.push({ ecosystem: 'npm', ...parsed });
  }
  return unique(deps);
};

export const parseYarnLock: Parser = (content) => {
  const deps: Parsed[] = [];
  let name: string | undefined;
  for (const line of content.split(/\r?\n/)) {
    if (/^\S.*:\s*$/.test(line) && !line.startsWith('#')) {
      // "name@range", "name@other-range":   (classic)   or   "name@npm:range":   (berry)
      const first = line.replace(/:\s*$/, '').split(',')[0].trim().replace(/^"|"$/g, '');
      const at = first.lastIndexOf(
        '@',
        first.indexOf('@npm:') > 0 ? first.indexOf('@npm:') : undefined,
      );
      name = at > 0 && !first.startsWith('__metadata') ? first.slice(0, at) : undefined;
      continue;
    }
    const version = /^\s+version:?\s+"?([^"\s]+)"?/.exec(line);
    if (version && name) {
      // Workspace packages in berry lockfiles are not published packages.
      if (!version[1].includes('use.local'))
        deps.push({ ecosystem: 'npm', name, version: version[1] });
      name = undefined;
    }
  }
  return unique(deps);
};

// --- Python ----------------------------------------------------------------------------------

/** PEP 503 name normalisation. */
function pypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

export const parseRequirementsTxt: Parser = (content) => {
  const deps: Parsed[] = [];
  for (const raw of content.replace(/\\\r?\n/g, ' ').split(/\r?\n/)) {
    const line = raw.replace(/(^|\s)#.*$/, '').trim();
    if (!line || line.startsWith('-')) continue;
    const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s;,]+)/.exec(line);
    if (match && !match[2].includes('*')) {
      deps.push({ ecosystem: 'PyPI', name: pypiName(match[1]), version: match[2], direct: true });
    }
  }
  return unique(deps);
};

/** Every `[[package]]` table of a TOML lockfile, as its raw text. */
function tomlPackages(content: string): string[] {
  return content
    .split(/^\[\[package\]\]\s*$/m)
    .slice(1)
    .map((block) => block.split(/^\[\[?(?!package\.)[^\]]+\]\]?\s*$/m)[0]);
}

function tomlString(block: string, key: string): string | undefined {
  return new RegExp(`^${key}\\s*=\\s*"([^"]*)"`, 'm').exec(block)?.[1];
}

function parseTomlLock(ecosystem: Ecosystem, skip: (block: string) => boolean): Parser {
  return (content) => {
    const deps: Parsed[] = [];
    for (const block of tomlPackages(content)) {
      const name = tomlString(block, 'name');
      const version = tomlString(block, 'version');
      if (!name || !version || skip(block)) continue;
      deps.push({ ecosystem, name: ecosystem === 'PyPI' ? pypiName(name) : name, version });
    }
    return unique(deps);
  };
}

export const parsePoetryLock = parseTomlLock('PyPI', () => false);
// Workspace members and editable installs are the project's own code, not registry packages.
export const parseUvLock = parseTomlLock('PyPI', (block) =>
  /^source\s*=\s*\{\s*(virtual|editable)/m.test(block),
);
// Crates without a source are workspace members.
export const parseCargoLock = parseTomlLock('crates.io', (block) => !/^source\s*=/m.test(block));

// --- Go, Ruby, PHP, Java ---------------------------------------------------------------------

export const parseGoSum: Parser = (content) => {
  const deps: Parsed[] = [];
  for (const line of content.split(/\r?\n/)) {
    const match = /^(\S+)\s+v([^\s/]+)(?:\/go\.mod)?\s+h1:/.exec(line);
    // OSV expects Go versions without the leading "v".
    if (match)
      deps.push({
        ecosystem: 'Go',
        name: match[1],
        version: match[2].replace(/\+incompatible$/, ''),
      });
  }
  return unique(deps);
};

export const parseGemfileLock: Parser = (content) => {
  const deps: Parsed[] = [];
  let inSpecs = false;
  for (const line of content.split(/\r?\n/)) {
    if (/^\S/.test(line)) inSpecs = false;
    if (/^ {2}specs:\s*$/.test(line)) {
      inSpecs = true;
      continue;
    }
    // Exactly four spaces: a resolved gem. Six spaces are that gem's own requirements.
    const match = inSpecs ? /^ {4}(\S+) \(([^)\s]+)\)\s*$/.exec(line) : null;
    if (match) deps.push({ ecosystem: 'RubyGems', name: match[1], version: match[2] });
  }
  return unique(deps);
};

export const parseComposerLock: Parser = (content) => {
  const lock = JSON.parse(content) as Record<
    string,
    { name?: string; version?: string }[] | undefined
  >;
  const deps: Parsed[] = [];
  for (const section of ['packages', 'packages-dev']) {
    for (const pkg of lock[section] || []) {
      if (pkg.name && pkg.version && !pkg.version.startsWith('dev-')) {
        deps.push({
          ecosystem: 'Packagist',
          name: pkg.name,
          version: pkg.version.replace(/^v/, ''),
        });
      }
    }
  }
  return unique(deps);
};

export const parseGradleLockfile: Parser = (content) => {
  const deps: Parsed[] = [];
  for (const line of content.split(/\r?\n/)) {
    const match = /^([^#:\s]+):([^:\s]+):([^=\s]+)=/.exec(line);
    if (match)
      deps.push({ ecosystem: 'Maven', name: `${match[1]}:${match[2]}`, version: match[3] });
  }
  return unique(deps);
};

/**
 * Maven has no lockfile. This reads the dependencies declared in a pom.xml with a literal
 * version; versions set through properties or a parent POM, and transitive dependencies, are not
 * resolved.
 */
export const parsePomXml: Parser = (content) => {
  const deps: Parsed[] = [];
  const body = content.replace(/<!--[\s\S]*?-->/g, '');
  for (const block of body.match(/<dependency>[\s\S]*?<\/dependency>/g) || []) {
    const field = (tag: string) =>
      new RegExp(`<${tag}>\\s*([^<\\s]+)\\s*</${tag}>`).exec(block)?.[1];
    const group = field('groupId');
    const artifact = field('artifactId');
    const version = field('version');
    if (group && artifact && version && !version.includes('${')) {
      deps.push({ ecosystem: 'Maven', name: `${group}:${artifact}`, version, direct: true });
    }
  }
  return unique(deps);
};

// --- discovery -------------------------------------------------------------------------------

const PARSERS: { match: (name: string) => boolean; ecosystem: Ecosystem; parse: Parser }[] = [
  {
    match: (n) => n === 'package-lock.json' || n === 'npm-shrinkwrap.json',
    ecosystem: 'npm',
    parse: parsePackageLock,
  },
  { match: (n) => n === 'pnpm-lock.yaml', ecosystem: 'npm', parse: parsePnpmLock },
  { match: (n) => n === 'yarn.lock', ecosystem: 'npm', parse: parseYarnLock },
  { match: (n) => /^requirements.*\.txt$/.test(n), ecosystem: 'PyPI', parse: parseRequirementsTxt },
  { match: (n) => n === 'poetry.lock', ecosystem: 'PyPI', parse: parsePoetryLock },
  { match: (n) => n === 'uv.lock', ecosystem: 'PyPI', parse: parseUvLock },
  { match: (n) => n === 'go.sum', ecosystem: 'Go', parse: parseGoSum },
  { match: (n) => n === 'Cargo.lock', ecosystem: 'crates.io', parse: parseCargoLock },
  { match: (n) => n === 'Gemfile.lock', ecosystem: 'RubyGems', parse: parseGemfileLock },
  { match: (n) => n === 'composer.lock', ecosystem: 'Packagist', parse: parseComposerLock },
  { match: (n) => n === 'gradle.lockfile', ecosystem: 'Maven', parse: parseGradleLockfile },
  { match: (n) => n === 'pom.xml', ecosystem: 'Maven', parse: parsePomXml },
];

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.vibeshield',
  'coverage',
  'vendor',
  'target',
  '.venv',
  'venv',
  '__pycache__',
  '.tox',
  '.gradle',
]);

export function parserFor(fileName: string) {
  return PARSERS.find((p) => p.match(basename(fileName)));
}

/** Lockfiles and manifests under `root`, as paths relative to it. */
export function discoverLockfiles(root: string, maxDepth = 6): string[] {
  const found: string[] = [];
  const walk = (dir: string, depth: number) => {
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries.sort()) {
      const full = join(dir, entry);
      let stat;
      try {
        stat = statSync(full);
      } catch {
        continue;
      }
      if (stat.isDirectory()) {
        if (depth < maxDepth && !SKIP_DIRS.has(entry)) walk(full, depth + 1);
      } else if (parserFor(entry)) {
        found.push(relative(root, full).split(sep).join('/'));
      }
    }
  };
  walk(root, 0);
  return found;
}

export interface ParsedLockfile {
  path: string;
  ecosystem: Ecosystem;
  dependencies: Dependency[];
}

/** Parse one lockfile's text. `path` is relative to `root`. */
export function parseLockfileContent(root: string, path: string, content: string): ParsedLockfile {
  const parser = parserFor(path);
  if (!parser) throw new Error(`No parser for ${path}`);
  const dependencies = parser
    .parse(content, dirname(join(root, path)))
    .map((dep) => ({ ...dep, lockfile: path }));
  return { path, ecosystem: parser.ecosystem, dependencies };
}

export function parseLockfile(root: string, path: string): ParsedLockfile {
  const full = join(root, path);
  if (!existsSync(full)) throw new Error(`${path} does not exist`);
  return parseLockfileContent(root, path, readFileSync(full, 'utf-8'));
}
