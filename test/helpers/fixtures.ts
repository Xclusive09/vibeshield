import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

/** Create a throwaway project directory holding the given files. */
export function makeProject(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'vibeshield-test-'));
  for (const [name, content] of Object.entries(files)) {
    const path = join(dir, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
  }
  return dir;
}

export function removeDir(dir: string): void {
  rmSync(dir, { recursive: true, force: true });
}

export interface StubLlm {
  url: string;
  paths: string[];
  close: () => Promise<void>;
}

/**
 * A minimal OpenAI-compatible chat-completions server (the dialect Ollama speaks).
 * With `fail` set, every request returns HTTP 500.
 */
export async function startStubLlm(options: { fail?: boolean } = {}): Promise<StubLlm> {
  const paths: string[] = [];
  const server: Server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      paths.push(req.url || '');
      res.setHeader('content-type', 'application/json');
      if (options.fail || !req.url?.endsWith('/v1/chat/completions')) {
        res.statusCode = 500;
        res.end(JSON.stringify({ error: { message: 'stub failure' } }));
        return;
      }
      let answer: Record<string, unknown> = {
        isVulnerable: true,
        explanation: 'stub explanation',
        remediation: 'stub fix',
      };
      if (body.includes('agreeWithFinding')) answer = { agreeWithFinding: true, reasoning: 'stub' };
      else if (body.includes('severity')) answer = { severity: 'P1', reasoning: 'stub' };
      res.end(
        JSON.stringify({
          id: 'stub',
          object: 'chat.completion',
          created: 1,
          model: 'stub',
          choices: [
            {
              index: 0,
              message: { role: 'assistant', content: JSON.stringify(answer) },
              finish_reason: 'stop',
            },
          ],
          usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
        }),
      );
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    paths,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
