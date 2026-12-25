import { afterEach, describe, expect, it } from 'vitest';
import {
  discoverLockfiles,
  parseCargoLock,
  parseComposerLock,
  parseGemfileLock,
  parseGoSum,
  parseGradleLockfile,
  parsePackageLock,
  parsePnpmLock,
  parsePoetryLock,
  parsePomXml,
  parseRequirementsTxt,
  parseUvLock,
  parseYarnLock,
} from '../src/deps/lockfiles.js';
import { makeProject, removeDir } from './helpers/fixtures.js';

const pairs = (deps: { name: string; version: string }[]) =>
  deps.map((d) => `${d.name}@${d.version}`).sort();

describe('npm lockfiles', () => {
  it('reads package-lock.json v3, including nested, scoped and direct packages', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { dependencies: { express: '^4.0.0' }, devDependencies: { '@types/node': '^22.0.0' } },
        'node_modules/express': { version: '4.18.2' },
        'node_modules/@types/node': { version: '22.1.0', dev: true },
        'node_modules/express/node_modules/debug': { version: '2.6.9' },
        'node_modules/debug': { version: '4.3.4' },
        'node_modules/local-link': { link: true, resolved: 'packages/local' },
      },
    });
    const deps = parsePackageLock(lock, '/proj');
    expect(pairs(deps)).toEqual([
      '@types/node@22.1.0',
      'debug@2.6.9',
      'debug@4.3.4',
      'express@4.18.2',
    ]);
    expect(
      deps
        .filter((d) => d.direct)
        .map((d) => d.name)
        .sort(),
    ).toEqual(['@types/node', 'express']);
    expect(deps.find((d) => d.version === '2.6.9')?.installPath).toMatch(
      /express[\\/]node_modules[\\/]debug$/,
    );
  });

  it('reads package-lock.json v1', () => {
    const lock = JSON.stringify({
      lockfileVersion: 1,
      dependencies: { a: { version: '1.0.0', dependencies: { b: { version: '2.0.0' } } } },
    });
    expect(pairs(parsePackageLock(lock, '/proj'))).toEqual(['a@1.0.0', 'b@2.0.0']);
  });

  it('reads pnpm-lock.yaml in the v6 and v9 key styles', () => {
    const v6 =
      "lockfileVersion: '6.0'\n\npackages:\n\n  /lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n\n  /@babel/core@7.24.0(supports-color@8.1.1):\n    resolution: {integrity: sha512-y}\n";
    const v9 =
      "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.21\n        version: 4.17.21\n\npackages:\n\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n\n  '@babel/core@7.24.0':\n    resolution: {integrity: sha512-y}\n";
    expect(pairs(parsePnpmLock(v6, '/p'))).toEqual(['@babel/core@7.24.0', 'lodash@4.17.21']);
    expect(pairs(parsePnpmLock(v9, '/p'))).toEqual(['@babel/core@7.24.0', 'lodash@4.17.21']);
  });

  it('reads yarn.lock in the classic and berry formats', () => {
    const classic =
      '# yarn lockfile v1\n\n"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.24.0"\n  resolved "https://example.invalid/x.tgz"\n\nlodash@^4.17.21:\n  version "4.17.21"\n';
    const berry =
      '__metadata:\n  version: 8\n\n"lodash@npm:^4.17.21":\n  version: 4.17.21\n  resolution: "lodash@npm:4.17.21"\n\n"@babel/core@npm:^7.0.0":\n  version: 7.24.0\n\n"my-app@workspace:.":\n  version: 0.0.0-use.local\n';
    expect(pairs(parseYarnLock(classic, '/p'))).toEqual(['@babel/core@7.24.0', 'lodash@4.17.21']);
    expect(pairs(parseYarnLock(berry, '/p'))).toEqual(['@babel/core@7.24.0', 'lodash@4.17.21']);
  });
});

describe('Python', () => {
  it('reads pinned requirements and skips options, ranges and comments', () => {
    const text = [
      '# comment',
      '-r base.txt',
      '--index-url https://example.invalid/simple',
      'Django==4.2.1',
      'requests[security]==2.31.0 ; python_version >= "3.8"',
      'typing_extensions==4.9.0 \\',
      '    --hash=sha256:abc',
      'flask>=2.0',
      'numpy==1.*',
      'uvicorn  # unpinned',
    ].join('\n');
    expect(pairs(parseRequirementsTxt(text, '/p'))).toEqual([
      'django@4.2.1',
      'requests@2.31.0',
      'typing-extensions@4.9.0',
    ]);
  });

  it('reads poetry.lock', () => {
    const text =
      '[[package]]\nname = "Flask"\nversion = "2.3.2"\ndescription = "x"\n\n[package.dependencies]\nclick = ">=8"\n\n[[package]]\nname = "click"\nversion = "8.1.7"\n\n[metadata]\nlock-version = "2.0"\n';
    expect(pairs(parsePoetryLock(text, '/p'))).toEqual(['click@8.1.7', 'flask@2.3.2']);
  });

  it('reads uv.lock and skips the project itself', () => {
    const text =
      'version = 1\n\n[[package]]\nname = "my-app"\nversion = "0.1.0"\nsource = { virtual = "." }\n\n[[package]]\nname = "httpx"\nversion = "0.27.0"\nsource = { registry = "https://example.invalid/simple" }\n';
    expect(pairs(parseUvLock(text, '/p'))).toEqual(['httpx@0.27.0']);
  });
});

describe('other ecosystems', () => {
  it('reads go.sum without duplicates or the leading v', () => {
    const text =
      'golang.org/x/text v0.3.5 h1:abc=\ngolang.org/x/text v0.3.5/go.mod h1:def=\ngithub.com/pkg/errors v0.9.1+incompatible h1:ghi=\n';
    const deps = parseGoSum(text, '/p');
    expect(pairs(deps)).toEqual(['github.com/pkg/errors@0.9.1', 'golang.org/x/text@0.3.5']);
    expect(deps[0].ecosystem).toBe('Go');
  });

  it('reads Cargo.lock and skips workspace members', () => {
    const text =
      'version = 3\n\n[[package]]\nname = "my-crate"\nversion = "0.1.0"\ndependencies = [\n "serde",\n]\n\n[[package]]\nname = "serde"\nversion = "1.0.197"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n';
    expect(pairs(parseCargoLock(text, '/p'))).toEqual(['serde@1.0.197']);
  });

  it('reads Gemfile.lock specs but not their requirement lines', () => {
    const text =
      'GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n    rails (7.1.3)\n      rack (>= 2.2.4)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (~> 7.1)\n';
    expect(pairs(parseGemfileLock(text, '/p'))).toEqual(['rack@2.2.8', 'rails@7.1.3']);
  });

  it('reads composer.lock, including dev packages, without the v prefix', () => {
    const text = JSON.stringify({
      packages: [{ name: 'symfony/http-kernel', version: 'v6.4.0' }],
      'packages-dev': [
        { name: 'phpunit/phpunit', version: '10.5.0' },
        { name: 'acme/dev', version: 'dev-main' },
      ],
    });
    expect(pairs(parseComposerLock(text, '/p'))).toEqual([
      'phpunit/phpunit@10.5.0',
      'symfony/http-kernel@6.4.0',
    ]);
  });

  it('reads gradle.lockfile', () => {
    const text =
      '# comment\ncom.google.guava:guava:32.1.3-jre=compileClasspath,runtimeClasspath\nempty=annotationProcessor\n';
    expect(pairs(parseGradleLockfile(text, '/p'))).toEqual(['com.google.guava:guava@32.1.3-jre']);
  });

  it('reads literal versions from pom.xml and skips property versions', () => {
    const text =
      '<project><dependencies>\n<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>\n<dependency><groupId>a</groupId><artifactId>b</artifactId><version>${b.version}</version></dependency>\n<!-- <dependency><groupId>x</groupId><artifactId>y</artifactId><version>1</version></dependency> -->\n</dependencies></project>';
    expect(pairs(parsePomXml(text, '/p'))).toEqual(['org.apache.logging.log4j:log4j-core@2.14.1']);
  });
});

describe('discoverLockfiles', () => {
  let dir: string | undefined;
  afterEach(() => {
    if (dir) removeDir(dir);
    dir = undefined;
  });

  it('finds lockfiles in the project and skips dependency folders', () => {
    dir = makeProject({
      'package-lock.json': '{}',
      'services/api/requirements-dev.txt': '',
      'services/worker/go.sum': '',
      'node_modules/dep/package-lock.json': '{}',
      'vendor/thing/composer.lock': '{}',
      'README.md': '',
    });
    expect(discoverLockfiles(dir)).toEqual([
      'package-lock.json',
      'services/api/requirements-dev.txt',
      'services/worker/go.sum',
    ]);
  });
});
