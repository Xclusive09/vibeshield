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
