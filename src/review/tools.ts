import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { basename, join, relative, resolve, sep } from 'node:path';

/**
 * Read-only access to the repository for the deep reviewer. Everything is confined to the scan
 * root, bounded in size, and never touches files that usually hold secrets: whatever these tools
 * return is sent to the LLM provider.
 */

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
]);
const SECRET_FILE =
  /^(\.env(\..*)?|\.npmrc|\.netrc|\.pypirc|id_rsa.*|id_ed25519.*|.*\.(pem|key|p12|pfx|keystore|jks)|credentials(\.json)?|secrets?\.(json|ya?ml|toml)|.*\.tfstate)$/i;
const TEXT_FILE =
  /\.(c|m)?[jt]sx?$|\.(py|rb|go|rs|java|kt|php|cs|swift|scala|sql|graphql|json|ya?ml|toml|md|html|vue|svelte|sh)$/i;

const MAX_FILE_BYTES = 1_000_000;
const READ_LINES = 200;
const MAX_MATCHES = 30;
const MAX_FILES_SEARCHED = 3000;
const MAX_OBSERVATION_CHARS = 7000;

export class RepoTools {
  private readonly root: string;
  /** Files whose contents were shown, as root-relative paths with forward slashes. */
  readonly filesRead = new Set<string>();
  private fileList?: string[];

  constructor(root: string) {
    this.root = realpathSync(resolve(root));
  }

  private rel(full: string): string {
    return relative(this.root, full).split(sep).join('/');
  }

  /** Resolve a model-supplied path, or explain why it cannot be read. */
  private locate(path: string): { full: string } | { error: string } {
    const cleaned = path
      .trim()
      .replace(/^(?:\.[/\\])+/, '')
      .replace(/^[/\\]+/, '');
    const full = resolve(this.root, cleaned);
    if (!existsSync(full)) return { error: `"${path}" does not exist.` };
    let real: string;
    try {
      real = realpathSync(full);
    } catch {
      return { error: `"${path}" cannot be resolved.` };
    }
    if (real !== this.root && !real.startsWith(this.root + sep)) {
      return { error: `"${path}" is outside the repository.` };
    }
    if (!statSync(real).isFile()) return { error: `"${path}" is not a file.` };
    if (SECRET_FILE.test(basename(real))) {
      return { error: `"${path}" may hold secrets and is never sent to the reviewer.` };
    }
    if (statSync(real).size > MAX_FILE_BYTES) return { error: `"${path}" is too large to read.` };
    return { full: real };
  }

  /** Up to 200 numbered lines of a file, starting at `startLine`. */
  readFile(path: string, startLine = 1): string {
    const located = this.locate(path);
    if ('error' in located) return `Error: ${located.error}`;
    const content = readFileSync(located.full, 'utf-8');
    if (content.includes('\0')) return `Error: "${path}" is a binary file.`;

    const lines = content.split('\n');
    const from = Math.min(Math.max(1, Math.floor(startLine) || 1), Math.max(1, lines.length));
    const to = Math.min(lines.length, from + READ_LINES - 1);
    const rel = this.rel(located.full);
    this.filesRead.add(rel);
    const body = lines
      .slice(from - 1, to)
      .map((text, i) => `${from + i}: ${text}`)
      .join('\n');
    const more =
      to < lines.length
        ? `\n(${lines.length - to} more lines; read again with a later startLine)`
        : '';
    return `${rel} (lines ${from}-${to} of ${lines.length})\n${body}${more}`.slice(
      0,
      MAX_OBSERVATION_CHARS,
    );
  }

  private files(): string[] {
    if (this.fileList) return this.fileList;
    const found: string[] = [];
    const walk = (dir: string) => {
      if (found.length >= MAX_FILES_SEARCHED) return;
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
          if (!SKIP_DIRS.has(entry)) walk(full);
        } else if (
          TEXT_FILE.test(entry) &&
          !SECRET_FILE.test(entry) &&
          stat.size <= MAX_FILE_BYTES
        ) {
          found.push(full);
        }
      }
    };
    walk(this.root);
    this.fileList = found;
    return found;
  }

  private grep(test: (line: string) => boolean, label: string): string {
    const matches: string[] = [];
    let total = 0;
    for (const file of this.files()) {
      let content: string;
      try {
        content = readFileSync(file, 'utf-8');
      } catch {
        continue;
      }
      const lines = content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        if (!test(lines[i])) continue;
        total++;
        if (matches.length < MAX_MATCHES) {
          matches.push(`${this.rel(file)}:${i + 1}: ${lines[i].trim().slice(0, 200)}`);
        }
      }
    }
    if (total === 0) return `No matches for ${label}.`;
    const more =
      total > matches.length ? `\n(${total - matches.length} more matches not shown)` : '';
    return `${total} match(es) for ${label}:\n${matches.join('\n')}${more}`.slice(
      0,
      MAX_OBSERVATION_CHARS,
    );
  }

  /** Literal, case-insensitive text search across source files. */
  searchText(query: string): string {
    const needle = query.trim().toLowerCase();
    if (needle.length < 2) return 'Error: the search text must be at least 2 characters.';
    return this.grep((line) => line.toLowerCase().includes(needle), `"${query.trim()}"`);
  }

  /** Whole-word occurrences of an identifier: its definition and every use. */
  listReferences(symbol: string): string {
    const name = symbol.trim();
    if (!/^[A-Za-z_$][\w$]*$/.test(name))
      return 'Error: give a single identifier, such as getUserById.';
    const pattern = new RegExp(`(?<![\\w$])${name.replace(/\$/g, '\\$')}(?![\\w$])`);
    return this.grep((line) => pattern.test(line), `identifier ${name}`);
  }
}
