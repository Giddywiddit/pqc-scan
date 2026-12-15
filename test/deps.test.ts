import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { loadRules } from '../src/core/rules.ts';
import { loadLanguages, rulesByAdapter, scan } from '../src/core/scan.ts';
import { deps, readDependencies } from '../src/languages/deps/adapter.ts';
import { purl, toCbom } from '../src/output/cbom.ts';

const root = fileURLToPath(new URL('..', import.meta.url));
const cli = (...args: string[]) => spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { cwd: root, encoding: 'utf8' });
const rules = rulesByAdapter(loadRules()).get(deps)!;
const findings = (file: string, text: string) => deps.scanSource(text, file, rules);
beforeAll(() => loadLanguages());

const npmLock = JSON.stringify({
  name: 'app',
  lockfileVersion: 3,
  packages: {
    '': { name: 'app', dependencies: { jsonwebtoken: '^9.0.0' }, devDependencies: { 'webpack-dev-server': '^5.0.0' } },
    'node_modules/jsonwebtoken': { version: '9.0.2' },
    'node_modules/jws': { version: '3.2.2' },
    'node_modules/node-forge': { version: '1.3.1', dev: true },
    'node_modules/webpack-dev-server': { version: '5.0.4', dev: true },
    'node_modules/webpack-dev-server/node_modules/node-forge': { version: '1.2.0', dev: true },
    'packages/lib': { version: '1.0.0' },
    'node_modules/lib': { resolved: 'packages/lib', link: true },
  },
}, null, 2);

describe('package-lock.json', () => {
  it('lists each crypto library once, with every version, and says how it is pulled in', () => {
    const found = findings('package-lock.json', npmLock);
    expect(found.map((item) => `${item.package!.name} ${item.package!.versions.join('+')} ${item.status}`)).toEqual([
      'jsonwebtoken 9.0.2 needs-review',
      'jws 3.2.2 needs-review',
      'node-forge 1.3.1+1.2.0 vulnerable',
    ]);
    expect(found[0].note).toMatch(/^A direct dependency \(jsonwebtoken 9\.0\.2\)\./);
    expect(found[1].note).toMatch(/^Pulled in by another dependency \(jws 3\.2\.2\)\./);
    expect(found[2].note).toMatch(/^Pulled in by another dependency, for development only \(node-forge 1\.3\.1, 1\.2\.0\)\./);
    expect(found.every((item) => item.scope === 'dependency' && item.package!.ecosystem === 'npm')).toBe(true);
  });

  it('gives each library the line of its first entry', () => {
    const lines = npmLock.split('\n');
    const [, , forge] = findings('package-lock.json', npmLock);
    expect(lines[forge.line - 1]).toContain('"node_modules/node-forge"');
  });

  it('reads lockfile version 1', () => {
    const text = JSON.stringify({ lockfileVersion: 1, dependencies: { elliptic: { version: '6.5.4', dependencies: { 'bn.js': { version: '4.12.0' } } }, 'node-rsa': { version: '1.1.1', dev: true } } }, null, 2);
    const found = findings('npm-shrinkwrap.json', text);
    expect(found.map((item) => `${item.package!.name} ${item.package!.versions}`)).toEqual(['elliptic 6.5.4', 'node-rsa 1.1.1']);
    expect(text.split('\n')[found[1].line - 1]).toContain('"node-rsa": {');
    expect(found[1].note).toContain('for development only');
  });

  it('reports a lockfile it cannot parse, rather than skipping it', () => {
    const [only] = findings('package-lock.json', '{ "packages": ');
    expect(`${only.ruleId} ${only.status} ${only.scope}`).toBe('dependency-file-unreadable unresolved dependency');
  });

  it('finds nothing in a lockfile without crypto libraries, or in an empty one', () => {
    expect(findings('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/left-pad': { version: '1.3.0' } } }))).toEqual([]);
    expect(findings('yarn.lock', '')).toEqual([]);
    expect(findings('requirements.txt', '\n# nothing\n')).toEqual([]);
  });
});

describe('other dependency files', () => {
  it('reads Pipfile.lock, with develop packages marked', () => {
    const text = JSON.stringify({ _meta: {}, default: { cryptography: { version: '==43.0.1' } }, develop: { pyjwt: { version: '==2.9.0' } } }, null, 2);
    expect(findings('Pipfile.lock', text).map((item) => `${item.package!.name} ${item.package!.versions} ${item.note!.split(' (')[0]}`)).toEqual([
      'cryptography 43.0.1 A dependency',
      'pyjwt 2.9.0 A dependency, for development only',
    ]);
  });

  it('reads Yarn Berry entries', () => {
    const text = '__metadata:\n  version: 8\n\n"tweetnacl@npm:^1.0.3":\n  version: 1.0.3\n  resolution: "tweetnacl@npm:1.0.3"\n';
    expect(readDependencies(text, 'yarn.lock')!.entries).toEqual([{ name: 'tweetnacl', version: '1.0.3', line: 4 }]);
  });

  it('knows direct and indirect Go modules, and ignores the major-version suffix', () => {
    const entries = readDependencies('module m\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n\tgolang.org/x/crypto v0.31.0 // indirect\n)\n', 'go.mod')!.entries;
    expect(entries.map((entry) => `${entry.name} ${entry.direct}`)).toEqual(['github.com/golang-jwt/jwt/v5 true', 'golang.org/x/crypto false']);
    expect(findings('go.mod', 'module m\nrequire github.com/golang-jwt/jwt/v4 v4.5.0\n')[0].ruleId).toBe('gomod-jose');
  });

  it('knows which crates and Python packages the project itself depends on', () => {
    const cargo = findings('Cargo.lock', '[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["rsa"]\n\n[[package]]\nname = "rsa"\nversion = "0.9.6"\nsource = "registry+x"\n\n[[package]]\nname = "p256"\nversion = "0.13.2"\nsource = "registry+x"\n');
    expect(cargo.map((item) => item.note!.split(' (')[0])).toEqual(['A direct dependency', 'Pulled in by another dependency']);
    const uv = findings('uv.lock', '[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\ndependencies = [{ name = "PyNaCl" }]\n\n[[package]]\nname = "pynacl"\nversion = "1.5.0"\nsource = { registry = "x" }\n');
    expect(uv[0].note).toMatch(/^A direct dependency/);
  });

  it('compares names as each registry does', () => {
    expect(findings('requirements.txt', 'PyCryptodome==3.20\npy_jwt==1\nPyJWT==2\n').map((item) => item.package!.name)).toEqual(['PyCryptodome', 'PyJWT']);
    expect(findings('Cargo.lock', '[[package]]\nname = "ed25519_dalek"\nversion = "2"\nsource = "registry+x"\n')[0].ruleId).toBe('cargo-elliptic-curves');
  });
});

describe('Cargo crates without a registry source', () => {
  const registry = 'source = "registry+https://github.com/rust-lang/crates.io-index"';
  const lock = [
    '[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["ring", "rsa", "p256"]',
    '[[package]]\nname = "ring"\nversion = "0.17.8"',
    '[[package]]\nname = "rsa"\nversion = "0.9.6"',
    '[[package]]\nname = "p256"\nversion = "0.13.2"',
    `[[package]]\nname = "sha2"\nversion = "0.10.8"\n${registry}`,
  ].join('\n\n');
  const project = (files: Record<string, string>) => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-cargo-'));
    for (const [file, text] of Object.entries({ 'Cargo.lock': lock, ...files })) {
      mkdirSync(join(dir, file, '..'), { recursive: true });
      writeFileSync(join(dir, file), text);
    }
    return scan(dir, loadRules()).filter((item) => item.file === 'Cargo.lock').map((item) => `${item.package!.name}: ${item.note!.split(' (')[0]}`);
  };

  it('leaves out the workspace\'s own crates, and lists vendored and outside path dependencies', () => {
    expect(project({
      'Cargo.toml': '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nring = { path = "crates/ring" }\n',
      // The project's own crate that happens to be called ring (as in ring's own repository).
      'crates/ring/Cargo.toml': '[package]\nname = "ring"\nversion = "0.17.8"\n',
      'vendor/rsa/Cargo.toml': '[package]\r\nname = "rsa"\r\nversion = "0.9.6"\r\n',
      // p256 comes from a path outside the scanned folder: no Cargo.toml for it here.
    })).toEqual([
      'rsa: A crate vendored in vendor/rsa, used as a path dependency',
      'p256: A path dependency from outside the scanned folder, so its source is not scanned',
    ]);
  });

  it('finds the workspace\'s crates from a nested lockfile, and keeps a published version apart from the local one', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-cargo-'));
    const files: Record<string, string> = {
      'Cargo.lock': `[[package]]\nname = "rustls"\nversion = "0.24.0-dev"\n\n[[package]]\nname = "rustls"\nversion = "0.23.0"\n${registry}\n`,
      'rustls/Cargo.toml': '[package]\nname = "rustls"\nversion = "0.24.0-dev"\n',
      'fuzz/Cargo.lock': '[[package]]\nname = "fuzz"\nversion = "0.0.0"\ndependencies = ["rustls"]\n\n[[package]]\nname = "rustls"\nversion = "0.24.0-dev"\n',
      'vendor/rustls/Cargo.toml': '[package]\nname = "rustls"\n',
    };
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(join(dir, file, '..'), { recursive: true });
      writeFileSync(join(dir, file), text);
    }
    const found = scan(dir, loadRules()).filter((item) => item.scope === 'dependency');
    expect(found.map((item) => `${item.file} ${item.package!.versions.join(',')}`)).toEqual(['Cargo.lock 0.23.0']);
  });

  it('does not take a crate in build output for the project\'s own', () => {
    expect(project({ 'target/package/ring/Cargo.toml': '[package]\nname = "ring"\n', 'crates/rsa/Cargo.toml': '[package]\nname = "rsa"\n', 'crates/p/Cargo.toml': '[package]\nname = "p256"\n' }))
      .toEqual(['ring: A path dependency from outside the scanned folder, so its source is not scanned']);
  });
});

describe('dependencies in a scan', () => {
  const project = () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-deps-'));
    writeFileSync(join(dir, 'package-lock.json'), npmLock);
    writeFileSync(join(dir, 'keys.ts'), "import { generateKeyPairSync } from 'crypto';\ngenerateKeyPairSync('rsa');\n");
    mkdirSync(join(dir, 'node_modules', 'x'), { recursive: true });
    writeFileSync(join(dir, 'node_modules', 'x', 'package-lock.json'), npmLock);
    mkdirSync(join(dir, 'test', 'fixtures'), { recursive: true });
    writeFileSync(join(dir, 'test', 'fixtures', 'requirements.txt'), 'rsa==4.9\n');
    return dir;
  };

  it('scans lockfiles anywhere but node_modules; one under a test folder is test', () => {
    const found = scan(project(), loadRules());
    expect(found.map((item) => `${item.file} ${item.scope}`)).toEqual([
      'keys.ts source',
      'package-lock.json dependency',
      'package-lock.json dependency',
      'package-lock.json dependency',
      'test/fixtures/requirements.txt test',
    ]);
  });

  it('shows the package in the text output, and --exclude dependency leaves them out', { timeout: 60_000 }, () => {
    const dir = project();
    const text = cli(dir, '--quiet').stdout;
    expect(text).toMatch(/VULNERABLE\s+package-lock\.json:\d+\s+node-forge\n/);
    expect(text).toContain('Of these, 1 in tests and 3 in dependencies.');
    const report = JSON.parse(cli(dir, '--json', '--exclude', 'dependency').stdout);
    expect(report.findings.map((item: { file: string }) => item.file)).toEqual(['keys.ts', 'test/fixtures/requirements.txt']);
    expect(report.excluded).toEqual({ dependency: 3 });
  });

  it('lists each library version in the CBOM as a library component with a package URL', () => {
    const dir = project();
    const cbom = toCbom(scan(dir, loadRules()), dir) as { components: { type: string; name: string; purl?: string; version?: string; properties: { name: string; value: string }[] }[] };
    const libraries = cbom.components.filter((item) => item.type === 'library');
    expect(libraries.map((item) => item.purl)).toEqual(['pkg:npm/jsonwebtoken@9.0.2', 'pkg:npm/jws@3.2.2', 'pkg:npm/node-forge@1.2.0', 'pkg:npm/node-forge@1.3.1', 'pkg:pypi/rsa@4.9']);
    expect(libraries[4].properties).toContainEqual({ name: 'pqc-scan:scope', value: 'test' });
    expect(libraries[2].properties).toContainEqual({ name: 'pqc-scan:status', value: 'vulnerable' });
    expect(cbom.components.filter((item) => item.type !== 'library').map((item) => item.name)).toEqual(['RSA']);
  });

  it.each([
    ['npm', '@noble/curves', '1.4.2', 'pkg:npm/%40noble/curves@1.4.2'],
    ['pypi', 'PyJWT', '2.9.0', 'pkg:pypi/pyjwt@2.9.0'],
    ['go', 'golang.org/x/crypto', 'v0.31.0', 'pkg:golang/golang.org/x/crypto@v0.31.0'],
    ['cargo', 'rsa', '', 'pkg:cargo/rsa'],
  ])('package URL for %s %s', (ecosystem, name, version, expected) => {
    expect(purl(ecosystem, name, version)).toBe(expected);
  });
});
