import { gunzipSync } from 'node:zlib';
import { isCodeFile, type PackageFile, type PackageInput } from './signals.js';
import type { Signal } from './types.js';

/**
 * npm registry lookups: publication metadata and package tarballs. Tarballs are unpacked in
 * memory and read as text; nothing from them is written to disk or executed.
 */

const DEFAULT_REGISTRY = 'https://registry.npmjs.org';
const MAX_TARBALL_BYTES = 25 * 1024 * 1024;
const MAX_FILE_BYTES = 400_000;
const RECENT_DAYS = 14;

export interface Packument {
  time?: Record<string, string>;
  repository?: unknown;
  versions?: Record<
    string,
    { dist?: { tarball?: string }; _npmUser?: { name?: string }; repository?: unknown }
  >;
}

export interface RegistryOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

function registryUrl(options: RegistryOptions): string {
  return (options.baseUrl || process.env.VIBESHIELD_NPM_REGISTRY || DEFAULT_REGISTRY).replace(
    /\/+$/,
    '',
  );
}

export async function fetchPackument(
  name: string,
  options: RegistryOptions = {},
): Promise<Packument> {
  const url = `${registryUrl(options)}/${name.replace('/', '%2F')}`;
  const response = await (options.fetchImpl || fetch)(url, {
    headers: { accept: 'application/json' },
  });
  if (!response.ok) throw new Error(`registry returned HTTP ${response.status} for ${name}`);
  return (await response.json()) as Packument;
}

/** Signals from how and when this exact version was published. */
export function registrySignals(
  version: string,
  packument: Packument,
  now: number = Date.now(),
): Signal[] {
  const signals: Signal[] = [];
  const published = packument.time?.[version];

  if (published) {
    const days = Math.floor((now - Date.parse(published)) / 86_400_000);
    if (days >= 0 && days < RECENT_DAYS) {
      signals.push({
        id: 'recently-published',
        weight: 2,
        reason: `This version was published ${days} day(s) ago`,
      });
    }
  }

  // The version published just before this one, by date.
  const earlier = Object.entries(packument.time || {})
    .filter(([v, at]) => packument.versions?.[v] && v !== version && published && at < published)
    .sort((a, b) => a[1].localeCompare(b[1]))
    .pop();
  const publisher = packument.versions?.[version]?._npmUser?.name;
  const previousPublisher = earlier && packument.versions?.[earlier[0]]?._npmUser?.name;
  if (publisher && previousPublisher && publisher !== previousPublisher) {
    signals.push({
      id: 'publisher-changed',
      weight: 2,
      reason: `Published by "${publisher}"; the previous version (${earlier![0]}) was published by "${previousPublisher}"`,
    });
  }

  if (!packument.versions?.[version]?.repository && !packument.repository) {
    signals.push({
      id: 'no-repository',
      weight: 1,
      reason: 'Does not link to a source repository',
    });
  }
  return signals;
}

// --- tarballs --------------------------------------------------------------------------------

function tarString(block: Buffer, start: number, length: number): string {
  const slice = block.subarray(start, start + length);
  const end = slice.indexOf(0);
  return slice.subarray(0, end === -1 ? length : end).toString('utf-8');
}

/** Read regular files out of an uncompressed tar archive. */
export function readTar(archive: Buffer): { path: string; data: Buffer }[] {
  const files: { path: string; data: Buffer }[] = [];
  let offset = 0;
  let longName: string | undefined;

  while (offset + 512 <= archive.length) {
    const header = archive.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;

    const size = parseInt(tarString(header, 124, 12).trim() || '0', 8) || 0;
    const type = String.fromCharCode(header[156] || 48);
    const prefix = tarString(header, 345, 155);
    const name = longName || (prefix ? `${prefix}/` : '') + tarString(header, 0, 100);
    const body = archive.subarray(offset + 512, offset + 512 + size);
    longName = undefined;

    if (type === 'L') {
      // GNU long name: the body is the name of the next entry.
      longName = body.toString('utf-8').replace(/\0+$/, '');
    } else if (type === 'x') {
      // pax header: "<length> path=<name>\n" records for the next entry.
      const match = /\d+ path=([^\n]*)\n/.exec(body.toString('utf-8'));
      if (match) longName = match[1];
    } else if (type === '0' || type === '\0') {
      files.push({ path: name, data: body });
    }
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

/** Turn an npm tarball (gzip) into the same shape as an installed package. */
export function unpackTarball(name: string, tarball: Buffer): PackageInput {
  const entries = readTar(gunzipSync(tarball, { maxOutputLength: MAX_TARBALL_BYTES * 4 }));
  let manifest: PackageInput['manifest'] = {};
  const files: PackageFile[] = [];

  for (const entry of entries) {
    // Everything in an npm tarball sits under one top-level folder, normally "package/".
    const path = entry.path.replace(/^[^/]+\//, '');
    if (path === 'package.json') {
      try {
        manifest = JSON.parse(entry.data.toString('utf-8')) as PackageInput['manifest'];
      } catch {
        // A manifest that does not parse is left empty.
      }
    } else if (isCodeFile(path) && !path.includes('node_modules/')) {
      files.push({ path, content: entry.data.subarray(0, MAX_FILE_BYTES).toString('utf-8') });
    }
  }
  return { name, manifest, files };
}

export async function fetchPackage(
  name: string,
  version: string,
  packument: Packument,
  options: RegistryOptions = {},
): Promise<PackageInput> {
  const tarball = packument.versions?.[version]?.dist?.tarball;
  if (!tarball) throw new Error(`${name}@${version} has no tarball in the registry`);

  // Only ever download from the registry we asked, whatever the metadata says.
  const base = new URL(registryUrl(options));
  const url = new URL(tarball);
  if (url.host !== base.host) throw new Error(`refusing tarball from unexpected host ${url.host}`);

  const response = await (options.fetchImpl || fetch)(url.toString());
  if (!response.ok) throw new Error(`tarball download returned HTTP ${response.status}`);
  const data = Buffer.from(await response.arrayBuffer());
  if (data.length > MAX_TARBALL_BYTES)
    throw new Error(`tarball is larger than ${MAX_TARBALL_BYTES} bytes`);
  return unpackTarball(name, data);
}
