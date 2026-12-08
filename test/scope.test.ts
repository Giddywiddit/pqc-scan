import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { loadRules } from '../src/core/rules.ts';
import { loadLanguages, scan } from '../src/core/scan.ts';
import { scopeOf } from '../src/core/scope.ts';
import { toCbom } from '../src/output/cbom.ts';

const root = fileURLToPath(new URL('..', import.meta.url));
const cli = (...args: string[]) => spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { cwd: root, encoding: 'utf8' });
beforeAll(() => loadLanguages());

describe('scopeOf', () => {
  it.each([
    ['src/keys.ts', 'source'],
    ['keys.ts', 'source'],
    ['src/latest.ts', 'source'],
    ['src/contest.py', 'source'],
    ['src/testing_utils.go', 'source'],
    ['test/keys.ts', 'test'],
    ['pkg/tests/keys.rs', 'test'],
    ['src/__tests__/keys.js', 'test'],
    ['src/__mocks__/keys.js', 'test'],
    ['spec/keys.rb.ts', 'test'],
    ['pkg/testdata/keys.go', 'test'],
    ['src/keys.test.ts', 'test'],
    ['src/keys.spec.mjs', 'test'],
    ['src/keys.test.tsx', 'test'],
    ['pkg/keys_test.go', 'test'],
    ['app/keys_test.py', 'test'],
    ['app/test_keys.py', 'test'],
    ['conftest.py', 'test'],
    ['lib/keys_test.cpp', 'test'],
    ['src/keys_tests.rs', 'test'],
    ['vendor/openssl/rsa.c', 'vendored'],
    ['third_party/boringssl/rsa.c', 'vendored'],
    ['libs/third-party/x.c', 'vendored'],
    ['external/mbedtls/rsa.c', 'vendored'],
    ['vendor/lib/test/rsa_test.c', 'vendored'],
    ['test/vendor/x.ts', 'vendored'],
  ])('%s is %s', (file, scope) => {
    expect(scopeOf(file)).toBe(scope);
  });
});

describe('scope in a scan', () => {
  const code = "import { generateKeyPairSync } from 'crypto';\ngenerateKeyPairSync('rsa');\n";
  const project = () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-scope-'));
    for (const file of ['src/keys.ts', 'src/keys.test.ts', 'third_party/lib/keys.js']) {
      mkdirSync(join(dir, file, '..'), { recursive: true });
      writeFileSync(join(dir, file), code);
    }
    return dir;
  };

  it('labels every finding, judged from its path relative to the scanned folder', () => {
    const scopes = Object.fromEntries(scan(project(), loadRules()).map((item) => [item.file, item.scope]));
    expect(scopes).toEqual({ 'src/keys.ts': 'source', 'src/keys.test.ts': 'test', 'third_party/lib/keys.js': 'vendored' });
  });

  it('scanning a test folder directly judges paths inside it, so its files count as source', () => {
    const dir = project();
    expect(scan(join(dir, 'src'), loadRules()).map((item) => [item.file, item.scope])).toEqual([['keys.test.ts', 'test'], ['keys.ts', 'source']]);
  });

  it('shows the scope in the text output and summary', { timeout: 60_000 }, () => {
    const result = cli(project(), '--quiet');
    expect(result.stdout).toMatch(/src\/keys\.test\.ts:2\s+RSA \[test\]/);
    expect(result.stdout).toMatch(/third_party\/lib\/keys\.js:2\s+RSA \[vendored\]/);
    expect(result.stdout).not.toMatch(/src\/keys\.ts:2\s+RSA \[/);
    expect(result.stdout).toContain('Of these, 1 in tests and 1 in vendored code.');
  });

  it('--exclude leaves those scopes out of the output and the exit status', { timeout: 60_000 }, () => {
    const dir = project();
    const all = JSON.parse(cli(dir, '--json', '--exclude', 'test').stdout);
    expect(all.findings.map((item: { file: string }) => item.file).sort()).toEqual(['src/keys.ts', 'third_party/lib/keys.js']);
    expect(all.summary.total).toBe(2);

    const onlyTests = mkdtempSync(join(tmpdir(), 'pqc-scope-'));
    mkdirSync(join(onlyTests, 'test'));
    writeFileSync(join(onlyTests, 'test', 'keys.ts'), code);
    expect(cli(onlyTests, '--quiet').status).toBe(1);
    const excluded = cli(onlyTests, '--quiet', '--exclude', 'test, vendored');
    expect(excluded.status).toBe(0);
    expect(excluded.stdout).toContain('No recognised cryptography found');
  });

  it('--exclude rejects anything but test and vendored', { timeout: 60_000 }, () => {
    for (const value of ['source', 'tests', '', ',']) {
      const result = cli(project(), '--exclude', value);
      expect(result.status).toBe(2);
      expect(result.stderr).toContain('--exclude takes test, vendored or both');
    }
  });

  it('lists the scopes of each algorithm in the CBOM', () => {
    const dir = project();
    const cbom = toCbom(scan(dir, loadRules()), dir) as { components: { name: string; properties: { name: string; value: string }[] }[] };
    const rsa = cbom.components.find((item) => item.name === 'RSA')!;
    expect(rsa.properties.filter((item) => item.name === 'pqc-scan:scope').map((item) => item.value)).toEqual(['source', 'test', 'vendored']);
  });
});
