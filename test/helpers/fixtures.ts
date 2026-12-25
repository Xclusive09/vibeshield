import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { gzipSync } from 'node:zlib';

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
  /** The prompt text of every request, in order. */
  prompts: string[];
  close: () => Promise<void>;
}

export interface StubLlmOptions {
  /** Answer every request with HTTP 500. */
  fail?: boolean;
  packageVerdict?: 'malicious' | 'suspicious' | 'benign';
  /** What the first-pass reviewer says. Default: vulnerable. */
  investigate?: 'vulnerable' | 'safe';
  /** Evidence the first-pass reviewer cites. */
  evidence?: { file: string; line: number; note: string }[];
  /** What the second-opinion reviewer says. Default: agree. */
  revalidate?: 'agree' | 'disagree';
  /** Deep review: the reply for each step, chosen by how many observations the prompt holds. */
  agentScript?: Record<string, unknown>[];
  /** Repo profile summary. */
  summary?: Record<string, unknown>;
}

const AGENT_DEFAULTS = {
  path: '',
  startLine: 1,
  query: '',
  isVulnerable: false,
  explanation: '',
  remediation: '',
  evidence: [],
};

/**
 * A minimal OpenAI-compatible chat-completions server (the dialect Ollama speaks). It tells the
 * request kinds apart by the property names in the JSON schema each one sends.
 */
export async function startStubLlm(options: StubLlmOptions = {}): Promise<StubLlm> {
  const paths: string[] = [];
  const prompts: string[] = [];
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
      const request = JSON.parse(body) as { messages: { content: unknown }[] };
      const prompt = request.messages
        .map((m) => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content)))
        .join('\n');
      prompts.push(prompt);
      const asks = (property: string) => new RegExp(`"${property}":\\s*\\{`).test(body);

      let answer: Record<string, unknown>;
      if (asks('trustBoundaries')) {
        answer = options.summary || {
          purpose: 'stub purpose: a small web service',
          architecture: 'stub architecture',
          authApproach: 'stub auth: session cookies',
          trustBoundaries: ['HTTP handlers'],
          sensitiveAreas: ['src/db.ts'],
        };
      } else if (asks('action')) {
        const step = (prompt.match(/STEP \d+ OBSERVATION:/g) || []).length;
        const script = options.agentScript || [];
        answer = {
          ...AGENT_DEFAULTS,
          ...(script[step] || {
            action: 'final',
            isVulnerable: true,
            explanation: 'stub deep explanation',
            remediation: 'stub fix',
          }),
        };
      } else if (asks('verdict')) {
        answer = {
          verdict: options.packageVerdict || 'malicious',
          explanation: 'stub package review',
        };
      } else if (asks('agreeWithFinding')) {
        answer = { agreeWithFinding: options.revalidate !== 'disagree', reasoning: 'stub' };
      } else if (asks('severity')) {
        answer = { severity: 'P1', reasoning: 'stub' };
      } else {
        answer = {
          isVulnerable: options.investigate !== 'safe',
          explanation: 'stub explanation',
          remediation: 'stub fix',
          evidence: options.evidence || [],
        };
      }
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
    prompts,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

/** Build an uncompressed tar archive in memory. Long names use a GNU long-name entry. */
export function makeTar(files: Record<string, string>): Buffer {
  const blocks: Buffer[] = [];
  const entry = (name: string, body: Buffer, type: string) => {
    const header = Buffer.alloc(512);
    header.write(name.slice(0, 100), 0, 'utf-8');
    header.write('0000644\0', 100);
    header.write('0000000\0', 108);
    header.write('0000000\0', 116);
    header.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124);
    header.write('00000000000\0', 136);
    header.write('        ', 148);
    header.write(type, 156);
    header.write('ustar\0' + '00', 257);
    let sum = 0;
    for (const byte of header) sum += byte;
    header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
    blocks.push(header, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  };
  for (const [name, content] of Object.entries(files)) {
    if (Buffer.byteLength(name) > 100) entry('././@LongLink', Buffer.from(`${name}\0`), 'L');
    entry(name, Buffer.from(content), '0');
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}

export interface StubRegistryOptions {
  /** OSV advisories by `name@version`. An id starting with MAL- is a malicious-package report. */
  advisories?: Record<string, { id: string; summary: string; severity?: string; fixed?: string }[]>;
  /** npm packages by name, then version, as file maps (paths without the `package/` prefix). */
  packages?: Record<
    string,
    Record<string, { files: Record<string, string>; publisher?: string; publishedAt?: string }>
  >;
  /** Answer every OSV request with HTTP 500. */
  osvDown?: boolean;
}

/** One local server that plays both OSV.dev and the npm registry. */
export async function startStubRegistry(
  options: StubRegistryOptions = {},
): Promise<{ url: string; paths: string[]; close: () => Promise<void> }> {
  const paths: string[] = [];
  const advisoryById = new Map(
    Object.values(options.advisories || {})
      .flat()
      .map((a) => [a.id, a]),
  );
  let base = '';

  const server: Server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const url = decodeURIComponent(req.url || '');
      paths.push(url);
      const json = (data: unknown, status = 200) => {
        res.statusCode = status;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(data));
      };

      if (url.startsWith('/v1/')) {
        if (options.osvDown) return json({ error: 'down' }, 500);
        if (url === '/v1/querybatch') {
          const queries = (
            JSON.parse(body) as { queries: { package: { name: string }; version: string }[] }
          ).queries;
          return json({
            results: queries.map((q) => {
              const hits = options.advisories?.[`${q.package.name}@${q.version}`];
              return hits
                ? { vulns: hits.map((h) => ({ id: h.id, modified: '2026-01-01T00:00:00Z' })) }
                : {};
            }),
          });
        }
        const advisory = advisoryById.get(url.replace('/v1/vulns/', ''));
        if (!advisory) return json({ error: 'not found' }, 404);
        return json({
          id: advisory.id,
          summary: advisory.summary,
          database_specific: { severity: advisory.severity },
          affected: [
            {
              ranges: [
                {
                  events: [
                    { introduced: '0' },
                    ...(advisory.fixed ? [{ fixed: advisory.fixed }] : []),
                  ],
                },
              ],
            },
          ],
        });
      }

      const tarball = /^\/tarballs\/(.+)@([^@]+)\.tgz$/.exec(url);
      if (tarball) {
        const version = options.packages?.[tarball[1]]?.[tarball[2]];
        if (!version) return json({ error: 'not found' }, 404);
        const files: Record<string, string> = {};
        for (const [path, content] of Object.entries(version.files))
          files[`package/${path}`] = content;
        res.setHeader('content-type', 'application/octet-stream');
        return res.end(gzipSync(makeTar(files)));
      }

      const versions = options.packages?.[url.slice(1)];
      if (!versions) return json({ error: 'not found' }, 404);
      const name = url.slice(1);
      return json({
        name,
        repository: { url: 'https://example.invalid/repo.git' },
        time: Object.fromEntries(
          Object.entries(versions).map(([v, info], i) => [
            v,
            info.publishedAt || `202${i}-01-01T00:00:00Z`,
          ]),
        ),
        versions: Object.fromEntries(
          Object.entries(versions).map(([v, info]) => [
            v,
            {
              dist: { tarball: `${base}/tarballs/${name}@${v}.tgz` },
              _npmUser: { name: info.publisher || 'maintainer' },
            },
          ]),
        ),
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    url: base,
    paths,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
