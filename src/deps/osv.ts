import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { Severity } from '../types/index.js';
import type { Dependency } from './types.js';

/**
 * Known vulnerabilities and known-malicious packages, from OSV.dev.
 *
 * What leaves the machine: package names and versions from the lockfiles, nothing else.
 */

const DEFAULT_URL = 'https://api.osv.dev';
const BATCH_SIZE = 500;
const QUERY_TTL_MS = 12 * 60 * 60 * 1000;

export interface Advisory {
  id: string;
  aliases: string[];
  summary: string;
  severity: Severity;
  /** Reported as malicious code, not as a vulnerability. */
  malicious: boolean;
  fixedVersion?: string;
}

interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
  affected?: {
    package?: { name?: string; ecosystem?: string };
    ranges?: { events?: { introduced?: string; fixed?: string }[] }[];
  }[];
}

interface CacheFile {
  queries: Record<string, { at: number; ids: string[] }>;
  vulns: Record<string, Advisory>;
}

export interface OsvOptions {
  cacheFile?: string;
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

function osvSeverity(vuln: OsvVuln): Severity {
  switch ((vuln.database_specific?.severity || '').toUpperCase()) {
    case 'CRITICAL':
      return 'P0';
    case 'HIGH':
      return 'P1';
    case 'LOW':
      return 'LOW';
    default:
      return 'P2';
  }
}

export function toAdvisory(vuln: OsvVuln, dep?: Pick<Dependency, 'name' | 'ecosystem'>): Advisory {
  const malicious = vuln.id.startsWith('MAL-');
  const affected =
    vuln.affected?.find(
      (a) => dep && a.package?.name === dep.name && a.package?.ecosystem === dep.ecosystem,
    ) || vuln.affected?.[0];
  const fixedVersion = affected?.ranges
    ?.flatMap((range) => range.events || [])
    .map((event) => event.fixed)
    .filter(Boolean)
    .pop();
  return {
    id: vuln.id,
    aliases: vuln.aliases || [],
    summary: (vuln.summary || vuln.details || vuln.id).split('\n')[0].trim().slice(0, 300),
    severity: malicious ? 'P0' : osvSeverity(vuln),
    malicious,
    fixedVersion,
  };
}

function key(dep: Dependency): string {
  return `${dep.ecosystem}\0${dep.name}\0${dep.version}`;
}

/**
 * Advisories for each dependency, keyed by `ecosystem\0name\0version`. Throws when OSV cannot be
 * reached and the answer is not in the cache: the caller must report that, not assume "clean".
 */
export async function queryOsv(
  deps: Dependency[],
  options: OsvOptions = {},
): Promise<Map<string, Advisory[]>> {
  const baseUrl = (options.baseUrl || process.env.VIBESHIELD_OSV_URL || DEFAULT_URL).replace(
    /\/+$/,
    '',
  );
  const doFetch = options.fetchImpl || fetch;
  const now = (options.now || Date.now)();

  let cache: CacheFile = { queries: {}, vulns: {} };
  if (options.cacheFile) {
    try {
      cache = JSON.parse(readFileSync(options.cacheFile, 'utf-8')) as CacheFile;
      cache.queries ||= {};
      cache.vulns ||= {};
    } catch {
      // No cache yet.
    }
  }

  const uniqueDeps = [...new Map(deps.map((dep) => [key(dep), dep])).values()];
  const pending = uniqueDeps.filter((dep) => {
    const hit = cache.queries[key(dep)];
    return !hit || now - hit.at > QUERY_TTL_MS;
  });

  for (let i = 0; i < pending.length; i += BATCH_SIZE) {
    const batch = pending.slice(i, i + BATCH_SIZE);
    const response = await doFetch(`${baseUrl}/v1/querybatch`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        queries: batch.map((dep) => ({
          package: { name: dep.name, ecosystem: dep.ecosystem },
          version: dep.version,
        })),
      }),
    });
    if (!response.ok) throw new Error(`OSV query failed with HTTP ${response.status}`);
    const data = (await response.json()) as { results?: { vulns?: { id: string }[] }[] };
    batch.forEach((dep, index) => {
      cache.queries[key(dep)] = {
        at: now,
        ids: (data.results?.[index]?.vulns || []).map((v) => v.id),
      };
    });
  }

  // The batch endpoint only returns ids; fetch each advisory once and keep it.
  const depForId = new Map<string, Dependency>();
  for (const dep of uniqueDeps) {
    for (const id of cache.queries[key(dep)]?.ids || []) {
      if (!cache.vulns[id] && !depForId.has(id)) depForId.set(id, dep);
    }
  }
  const missing = [...depForId.keys()];
  for (let i = 0; i < missing.length; i += 10) {
    await Promise.all(
      missing.slice(i, i + 10).map(async (id) => {
        const response = await doFetch(`${baseUrl}/v1/vulns/${encodeURIComponent(id)}`);
        if (!response.ok) throw new Error(`OSV advisory ${id} failed with HTTP ${response.status}`);
        cache.vulns[id] = toAdvisory((await response.json()) as OsvVuln, depForId.get(id));
      }),
    );
  }

  if (options.cacheFile) {
    mkdirSync(dirname(options.cacheFile), { recursive: true });
    writeFileSync(options.cacheFile, JSON.stringify(cache));
  }

  const result = new Map<string, Advisory[]>();
  for (const dep of uniqueDeps) {
    const advisories = (cache.queries[key(dep)]?.ids || [])
      .map((id) => cache.vulns[id])
      .filter(Boolean);
    if (advisories.length > 0) result.set(key(dep), advisories);
  }
  return result;
}

export { key as dependencyKey };
