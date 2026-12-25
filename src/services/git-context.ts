import { resolve as pathResolve } from 'node:path';
import simpleGit, { type SimpleGit } from 'simple-git';

let git: SimpleGit | null = null;

function getGit(): SimpleGit {
  if (!git) {
    git = simpleGit();
  }
  return git;
}

export async function getGitAuthorForFile(
  filePath: string,
  line: number,
): Promise<string | undefined> {
  try {
    const git = getGit();
    const log = await git.log({
      file: filePath,
      '-L': `${line},${line}`,
    });

    if (log.latest) {
      return `${log.latest.author_name} <${log.latest.author_email}>`;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export async function isGitRepo(): Promise<boolean> {
  try {
    const git = getGit();
    await git.revparse(['--is-inside-work-tree']);
    return true;
  } catch {
    return false;
  }
}

/**
 * Absolute paths of files that differ from `ref`: committed changes since the merge base, plus
 * uncommitted and untracked files. Deleted files are left out.
 */
export async function changedFilesSince(targetPath: string, ref: string): Promise<Set<string>> {
  const repo = simpleGit(targetPath);
  const root = (await repo.revparse(['--show-toplevel'])).trim();
  // Three dots semantics: compare against the point where this branch left `ref`.
  let base = ref;
  try {
    base = (await repo.raw(['merge-base', ref, 'HEAD'])).trim() || ref;
  } catch {
    // No common ancestor (or a shallow clone): fall back to a plain comparison with the ref.
  }
  const diff = await repo.raw(['diff', '--name-only', '--diff-filter=ACMR', base]);
  const toplevelUntracked = await simpleGit(root).raw([
    'ls-files',
    '--others',
    '--exclude-standard',
  ]);
  const names = `${diff}\n${toplevelUntracked}`
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
  return new Set(names.map((name) => pathResolve(root, name)));
}
