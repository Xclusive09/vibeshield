import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { POPULAR_NPM } from './popular.js';
import type { Signal } from './types.js';

/**
 * Behaviour signals for an npm package, from its files as text. Nothing is ever executed.
 *
 * Single capabilities (network access, spawning a process) are normal and score nothing on their
 * own; what scores is a combination that a library rarely needs, such as an install script that
 * reads credential files.
 */

export interface PackageFile {
  /** Path inside the package, with forward slashes. */
  path: string;
  content: string;
}

export interface PackageInput {
  name: string;
  manifest: {
    scripts?: Record<string, string>;
    main?: string;
    bin?: string | Record<string, string>;
  };
  files: PackageFile[];
}

const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'];
/** Install commands that build native code or set up tooling, and do nothing else. */
const ROUTINE_INSTALL =
  /^(node-gyp(-build)?( rebuild)?|prebuild-install|husky( install)?|patch-package|ngcc|opencollective(-postinstall)?|is-ci \|\| husky( install)?)(\s*\|\|.*)?$/;

const PATTERNS = {
  // `fetch(` only counts as a call, not as a method that happens to be named fetch.
  network:
    /\brequire\(\s*['"](?:node:)?(?:https?|net|dgram|tls|dns)['"]\s*\)|\bfrom\s+['"](?:node:)?(?:https?|net|dgram|tls|dns)['"]|(?:\bawait|\breturn|=>|[=(,;!&|?:])\s*fetch\s*\(|XMLHttpRequest|\brequire\(\s*['"](?:axios|node-fetch|got|request|superagent)['"]\s*\)/,
  shell: /\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(|\bexecFileSync\s*\(/,
  // A bare mention of .npmrc is only a config file name; reading it or its token is the signal.
  credential:
    /\.ssh\/|\bid_rsa\b|\bid_ed25519\b|\.aws\/credentials|readFile(?:Sync)?\([^)\n]*\.npmrc|\b_authToken\b|\.netrc|\.docker\/config\.json|\.kube\/config|\.git-credentials|\.gnupg|Login Data|wallet\.dat|\.config\/solana|\/Keychains\//,
  exfilEndpoint:
    /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|pastebin\.com|transfer\.sh|webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|burpcollaborator|\boast\.(?:fun|pro|live|site)|https?:\/\/(?!127\.|10\.|192\.168\.|0\.0\.0\.0)\d{1,3}(?:\.\d{1,3}){3}/i,
  downloadAndExecute:
    /(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b|powershell[^\n]{0,80}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|IEX\s*\(?\s*\(?\s*New-Object\s+Net\.WebClient|(?:ba)?sh\s+-c\s+["']\$\((?:curl|wget)/i,
  evalOfDecoded:
    /\b(?:eval|Function)\s*\(\s*(?:atob\s*\(|Buffer\.from\s*\(|unescape\s*\(|decodeURIComponent\s*\(|String\.fromCharCode)|new\s+Function\s*\([^)]{0,200}(?:atob|Buffer\.from)\s*\(/,
  envDump: /JSON\.stringify\(\s*process\.env\s*\)/,
  longEncodedLiteral: /['"`][A-Za-z0-9+/]{600,}={0,2}['"`]/,
};

function excerptAt(content: string, index: number): string {
  const start = content.lastIndexOf('\n', index) + 1;
  let end = content.indexOf('\n', index);
  if (end === -1) end = content.length;
  const line = content.slice(start, end).trim();
  if (line.length <= 220) return line;
  // Minified files are one long line: show the area around the match instead.
  const from = Math.max(start, index - 80);
  return `…${content.slice(from, Math.min(end, index + 140)).trim()}…`;
}

interface FileTraits {
  path: string;
  hits: Partial<Record<keyof typeof PATTERNS | 'obfuscatedNames' | 'hexEscapes', string>>;
}

function inspect(file: PackageFile): FileTraits {
  const hits: FileTraits['hits'] = {};
  for (const [name, pattern] of Object.entries(PATTERNS) as [keyof typeof PATTERNS, RegExp][]) {
    const match = pattern.exec(file.content);
    if (match) hits[name] = excerptAt(file.content, match.index);
  }
  const obfuscated = file.content.match(/\b_0x[a-f0-9]{4,}\b/g);
  if (obfuscated && obfuscated.length >= 15)
    hits.obfuscatedNames = `${obfuscated.length} identifiers like ${obfuscated[0]}`;
  const escapes = file.content.match(/\\x[0-9a-fA-F]{2}/g);
  if (escapes && escapes.length >= 60) hits.hexEscapes = `${escapes.length} hex-escaped characters`;
  return { path: file.path, hits };
}

/** Files a `node x.js` style install command runs. */
function scriptTargets(command: string): string[] {
  const targets: string[] = [];
  for (const match of command.matchAll(/\bnode\s+(?:--?[\w-]+(?:=\S+)?\s+)*["']?([\w@./-]+)/g)) {
    targets.push(match[1].replace(/^\.\//, ''));
  }
  return targets;
}

function sameFile(a: string, b: string): boolean {
  const strip = (p: string) => p.replace(/^\.\//, '').replace(/\.(c|m)?js$/, '');
  return strip(a) === strip(b) || strip(a) === `${strip(b)}/index`;
}

export function analyzePackage(input: PackageInput): Signal[] {
  const signals = new Map<string, Signal>();
  const add = (signal: Signal) => {
    if (!signals.has(signal.id)) signals.set(signal.id, signal);
  };

  const hooks = INSTALL_HOOKS.filter((hook) => input.manifest.scripts?.[hook]);
  const installFiles: FileTraits[] = [];

  for (const hook of hooks) {
    const command = input.manifest.scripts![hook].trim();
    add({
      id: 'install-script',
      weight: ROUTINE_INSTALL.test(command) ? 1 : 2,
      reason: `Runs a command when installed (${hook}: ${command.slice(0, 120)})`,
      file: 'package.json',
      excerpt: command.slice(0, 220),
    });
    // The command line itself can carry the payload.
    installFiles.push(inspect({ path: `package.json (${hook})`, content: command }));
    for (const target of scriptTargets(command)) {
      const file = input.files.find((f) => sameFile(f.path, target));
      if (file) installFiles.push(inspect(file));
    }
  }

  const installPaths = new Set(installFiles.map((f) => f.path));
  const all = [
    ...installFiles,
    ...input.files.filter((f) => !installPaths.has(f.path)).map(inspect),
  ];

  for (const file of all) {
    const atInstall = installPaths.has(file.path);
    const { hits } = file;

    if (hits.downloadAndExecute) {
      add({
        id: 'download-and-execute',
        weight: 5,
        hard: true,
        reason: 'Downloads code and pipes it straight into a shell',
        file: file.path,
        excerpt: hits.downloadAndExecute,
      });
    }
    if (hits.evalOfDecoded) {
      add({
        id: 'eval-of-decoded',
        weight: 4,
        hard: atInstall,
        reason: 'Decodes a hidden payload and executes it',
        file: file.path,
        excerpt: hits.evalOfDecoded,
      });
    }
    if (hits.obfuscatedNames || hits.hexEscapes || hits.longEncodedLiteral) {
      add({
        id: 'obfuscation',
        weight: 3,
        reason: `Contains obfuscated or encoded code (${hits.obfuscatedNames || hits.hexEscapes || 'a very long encoded string'})`,
        file: file.path,
        excerpt: hits.longEncodedLiteral ? `${hits.longEncodedLiteral.slice(0, 120)}…` : undefined,
      });
    }
    if (hits.credential) {
      if (atInstall) {
        add({
          id: 'install-script-credentials',
          weight: 5,
          hard: true,
          reason:
            'Its install script reads credential files (SSH keys, cloud or registry tokens, browser data)',
          file: file.path,
          excerpt: hits.credential,
        });
      } else {
        add({
          id: 'credential-access',
          weight: 3,
          reason: 'References credential files (SSH keys, cloud or registry tokens, browser data)',
          file: file.path,
          excerpt: hits.credential,
        });
      }
      if (hits.exfilEndpoint) {
        add({
          id: 'credential-exfiltration',
          weight: 4,
          hard: true,
          reason:
            'Reads credential files and contacts a webhook, paste site or raw IP address in the same file',
          file: file.path,
          excerpt: hits.exfilEndpoint,
        });
      } else if (hits.network && !atInstall) {
        add({
          id: 'credential-and-network',
          weight: 3,
          reason: 'Reads credential files and uses the network in the same file',
          file: file.path,
          excerpt: hits.network,
        });
      }
    }
    if (hits.exfilEndpoint) {
      add({
        id: 'exfil-endpoint',
        weight: 3,
        reason: 'Contacts a webhook, paste site, tunnel or raw IP address',
        file: file.path,
        excerpt: hits.exfilEndpoint,
      });
    }
    if (hits.envDump) {
      add({
        id: 'env-dump',
        weight: 3,
        reason: 'Serialises every environment variable, which is where CI secrets live',
        file: file.path,
        excerpt: hits.envDump,
      });
    }
    if (atInstall && hits.network) {
      add({
        id: 'install-script-network',
        weight: 2,
        reason: 'Its install script uses the network',
        file: file.path,
        excerpt: hits.network,
      });
    }
    if (atInstall && hits.shell) {
      add({
        id: 'install-script-shell',
        weight: 1,
        reason: 'Its install script starts other programs',
        file: file.path,
        excerpt: hits.shell,
      });
    }
  }

  const target = typosquatTarget(input.name);
  if (target) {
    add({
      id: 'typosquat',
      weight: 3,
      reason: `Its name is one typo away from the popular package "${target}"`,
    });
  }

  return [...signals.values()];
}

export function scoreSignals(signals: Signal[]): { score: number; hard: boolean } {
  return {
    score: signals.reduce((sum, s) => sum + s.weight, 0),
    hard: signals.some((s) => s.hard),
  };
}

/** A score at or above this becomes a finding; below it, the package is only noted. */
export const FINDING_SCORE = 6;
/** A score at or above this is rated high. */
export const HIGH_SCORE = 9;

// --- typosquatting ---------------------------------------------------------------------------

const POPULAR = new Set(POPULAR_NPM);
/** Real, established packages that happen to sit one edit away from a popular name. */
const LEGITIMATE_NEIGHBOURS = new Set([
  'preact',
  'color',
  'colors',
  'requests',
  'globs',
  'expresso',
  'reactn',
  'redis',
  'redux',
  'mocha',
  'mochi',
  'chalk',
  'chai',
  'debug',
  'async',
  'asynk',
  'joi',
  'koa',
  'coa',
  'mime',
  'semver',
  'server',
  'sharp',
  'share',
  'three',
  'tree',
  'canvas',
  'karma',
  'sinon',
  'ramda',
  'lambda',
  'immer',
  'timer',
  'faker',
  'baker',
  'maker',
  'sass',
  'less',
  'next',
  'nest',
  'vite',
  'lite',
  'pino',
  'ping',
  'glob',
  'blob',
  'yargs',
  'cors',
  'core',
]);

/** Optimal string alignment distance, stopping early once it exceeds `max`. */
export function editDistance(a: string, b: string, max = 2): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev2: number[] = [];
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    let best = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let value = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        value = Math.min(value, prev2[j - 2] + 1);
      }
      row.push(value);
      best = Math.min(best, value);
    }
    if (best > max) return max + 1;
    prev2 = prev;
    prev = row;
  }
  return prev[b.length];
}

/** The popular package this name imitates, if any. Scoped names are not checked. */
export function typosquatTarget(name: string): string | undefined {
  if (name.startsWith('@') || POPULAR.has(name) || LEGITIMATE_NEIGHBOURS.has(name))
    return undefined;
  if (name.length < 5) return undefined;
  const squashed = name.replace(/[-_.]/g, '');
  for (const popular of POPULAR_NPM) {
    if (popular.length < 5) continue;
    // Same letters with separators moved or dropped (react-dom / reactdom / react_dom).
    if (squashed === popular.replace(/[-_.]/g, '') && name !== popular) return popular;
    const allowed = popular.length >= 9 ? 2 : 1;
    if (editDistance(name, popular, allowed) <= allowed) return popular;
  }
  return undefined;
}

// --- reading an installed package ------------------------------------------------------------

const MAX_FILES = 40;
const MAX_FILE_BYTES = 400_000;
const MAX_TOTAL_BYTES = 3_000_000;
const CODE_FILE = /\.(c|m)?js$/;
const SKIP = new Set([
  'node_modules',
  'test',
  'tests',
  '__tests__',
  'docs',
  'example',
  'examples',
  '.git',
]);

export function isCodeFile(path: string): boolean {
  return CODE_FILE.test(path) && !path.endsWith('.d.ts');
}

/** Read a package from `node_modules`, bounded in files and bytes. Undefined if not installed. */
export function readInstalledPackage(installPath: string, name: string): PackageInput | undefined {
  const manifestPath = join(installPath, 'package.json');
  if (!existsSync(manifestPath)) return undefined;
  let manifest: PackageInput['manifest'];
  try {
    manifest = JSON.parse(readFileSync(manifestPath, 'utf-8')) as PackageInput['manifest'];
  } catch {
    return undefined;
  }

  const files: PackageFile[] = [];
  let total = 0;
  const take = (full: string) => {
    const path = relative(installPath, full).split(sep).join('/');
    if (files.length >= MAX_FILES || total >= MAX_TOTAL_BYTES || files.some((f) => f.path === path))
      return;
    try {
      if (!statSync(full).isFile()) return;
      const content = readFileSync(full, 'utf-8').slice(0, MAX_FILE_BYTES);
      total += content.length;
      files.push({ path, content });
    } catch {
      // Unreadable file: skip it.
    }
  };

  // The files most likely to matter first: install script targets, then entry points.
  const priority = [
    ...INSTALL_HOOKS.flatMap((hook) => scriptTargets(manifest.scripts?.[hook] || '')),
    manifest.main || 'index.js',
    ...(typeof manifest.bin === 'string' ? [manifest.bin] : Object.values(manifest.bin || {})),
  ];
  for (const entry of priority) {
    for (const candidate of [entry, `${entry}.js`, join(entry, 'index.js')])
      take(join(installPath, candidate));
  }

  const walk = (dir: string, depth: number) => {
    if (files.length >= MAX_FILES || depth > 4) return;
    let entries: string[];
    try {
      entries = readdirSync(dir).sort();
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = join(dir, entry);
      let stat;
      try {
        stat = statSync(full);
      } catch {
        continue;
      }
      if (stat.isDirectory()) {
        if (!SKIP.has(entry)) walk(full, depth + 1);
      } else if (isCodeFile(entry)) {
        take(full);
      }
    }
  };
  walk(installPath, 0);

  return { name, manifest, files };
}
