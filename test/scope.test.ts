import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { loadRules } from '../src/core/rules.ts';
import { loadLanguages, scan } from '../src/core/scan.ts';
import { patternToRegExp, scopeContext, scopeOf } from '../src/core/scope.ts';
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
    ['src/fixtures/keys.ts', 'test'],
    ['regress/unittests/crypto/test_ed25519.c', 'test'],
    ['src/test/regress/keys.c', 'test'],
    ['pkg/testutil/keys.go', 'test'],
    ['src/test-utils/keys.ts', 'test'],
    ['e2e/login.ts', 'test'],
    ['Tests/Keys.cs', 'test'],
    ['src/keys.mock.ts', 'test'],
    ['pkg/keys_mock.go', 'test'],
    ['pkg/mock_keys.go', 'test'],
    ['src/test-utils.ts', 'test'],
    ['src/testUtils.ts', 'test'],
    ['pkg/testutil.go', 'test'],
    ['app/test_helpers.py', 'test'],
    ['src/mockingbird.ts', 'source'],
    ['src/utils.ts', 'source'],
    ['vendor/openssl/rsa.c', 'vendored'],
    ['third_party/boringssl/rsa.c', 'vendored'],
    ['libs/third-party/x.c', 'vendored'],
    ['vendor/lib/test/rsa_test.c', 'vendored'],
    ['test/vendor/x.ts', 'vendored'],
    // Without a licence below it, external/ is not evidence of a copied library.
    ['external/mbedtls/rsa.c', 'source'],
    ['src/external/payments.ts', 'source'],
  ])('%s is %s', (file, scope) => {
    expect(scopeOf(file)).toBe(scope);
  });
});

describe('evidence beyond the folder name', () => {
  const tree = (files: Record<string, string>) => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-scope-'));
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(join(dir, file, '..'), { recursive: true });
      writeFileSync(join(dir, file), text);
    }
    return dir;
  };

  it('external/, extern/ and deps/ are vendored only where the folder below has its own licence', () => {
    const context = scopeContext(tree({ 'external/mbedtls/LICENSE': '', 'deps/openssl/COPYING.txt': '', 'external/mine/x.c': '', 'src/external/payments.ts': '' }));
    expect(scopeOf('external/mbedtls/library/rsa.c', context)).toBe('vendored');
    expect(scopeOf('deps/openssl/crypto/rsa.c', context)).toBe('vendored');
    expect(scopeOf('external/mine/x.c', context)).toBe('source');
    expect(scopeOf('src/external/payments.ts', context)).toBe('source');
    expect(scopeOf('external/rsa.c', context)).toBe('source');
  });

  it('git submodules are vendored', () => {
    const context = scopeContext(tree({ '.gitmodules': '[submodule "boringssl"]\n\tpath = libs/boringssl\n\turl = https://example.com/boringssl.git\n' }));
    expect(scopeOf('libs/boringssl/crypto/rsa.c', context)).toBe('vendored');
    expect(scopeOf('libs/boringssl-wrapper/rsa.c', context)).toBe('source');
  });

  it('.pqc-scan.json overrides the path rules, source first', () => {
    const context = scopeContext(tree({ '.pqc-scan.json': JSON.stringify({ scope: { source: ['vendor/ours/'], vendored: ['libs/sqlite'], test: ['src/testing-support/**', '*.stub.ts'] } }) }));
    expect(scopeOf('vendor/ours/keys.ts', context)).toBe('source');
    expect(scopeOf('vendor/theirs/keys.ts', context)).toBe('vendored');
    expect(scopeOf('libs/sqlite/sqlite3.c', context)).toBe('vendored');
    expect(scopeOf('src/libs/sqlite/sqlite3.c', context)).toBe('source');
    expect(scopeOf('src/testing-support/a/b.ts', context)).toBe('test');
    expect(scopeOf('src/deep/keys.stub.ts', context)).toBe('test');
  });

  it.each([
    // Each pattern is tested against the file and each of its folders, so `vendor` covers everything inside one.
    ['vendor', 'vendor', true],
    ['vendor', 'src/vendor', true],
    ['vendor', 'src/vendored', false],
    ['/vendor', 'src/vendor', false],
    ['src/*.ts', 'src/a.ts', true],
    ['src/*.ts', 'src/a/b.ts', false],
    ['src/**/*.ts', 'src/a/b.ts', true],
    ['src/**/*.ts', 'src/a.ts', true],
    ['**/gen', 'a/b/gen', true],
    ['a?.c', 'ab.c', true],
    ['a.c', 'abc', false],
  ])('pattern %s on %s is %s', (pattern, path, expected) => {
    expect(patternToRegExp(pattern).test(path)).toBe(expected);
  });

  it('rejects a .pqc-scan.json it cannot use', { timeout: 60_000 }, () => {
    for (const text of ['{', '[]', '{"scopes": {}}', '{"scope": {"tests": ["x"]}}', '{"scope": {"test": "x"}}', '{"scope": {"test": [""]}}']) {
      const result = cli(tree({ '.pqc-scan.json': text }), '--quiet');
      expect(result.status, text).toBe(2);
      expect(result.stderr, text).toContain('.pqc-scan.json');
    }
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

  it('--exclude rejects anything but test, vendored and dependency', { timeout: 60_000 }, () => {
    for (const value of ['source', 'tests', '', ',']) {
      const result = cli(project(), '--exclude', value);
      expect(result.status).toBe(2);
      expect(result.stderr).toContain('--exclude takes test, vendored, dependency or a list of them');
    }
  });

  it('counts what --exclude leaves out, in the text and the JSON', { timeout: 60_000 }, () => {
    const dir = project();
    expect(cli(dir, '--quiet', '--exclude', 'test,vendored').stdout).toContain('Not shown (--exclude): 1 in test code, 1 in vendored code.');
    expect(JSON.parse(cli(dir, '--json', '--exclude', 'vendored').stdout).excluded).toEqual({ vendored: 1 });
    expect(JSON.parse(cli(dir, '--json').stdout).excluded).toBeUndefined();
  });

  it('counts test-looking code that production code imports as source', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-scope-'));
    mkdirSync(join(dir, 'src'));
    mkdirSync(join(dir, 'test', 'helpers'), { recursive: true });
    writeFileSync(join(dir, 'src', 'index.ts'), "import { sign } from '../test/helpers/keys';\nexport { sign };\n");
    writeFileSync(join(dir, 'test', 'helpers', 'keys.ts'), "import { make } from './inner';\nexport const sign = make;\n");
    writeFileSync(join(dir, 'test', 'helpers', 'inner.ts'), code.replace('generateKeyPairSync(', 'export const make = () => generateKeyPairSync('));
    writeFileSync(join(dir, 'test', 'only.test.ts'), code);
    const found = scan(dir, loadRules());
    expect(Object.fromEntries(found.map((item) => [item.file, item.scope]))).toEqual({ 'test/helpers/inner.ts': 'source', 'test/only.test.ts': 'test' });
    expect(found.find((item) => item.file === 'test/helpers/inner.ts')!.trace.at(-1)!.note).toContain('imported by production code');
  });

  it('does the same for Python and Go, following imports to the files they name', () => {
    const write = (dir: string, files: Record<string, string>) => {
      for (const [file, text] of Object.entries(files)) {
        mkdirSync(join(dir, file, '..'), { recursive: true });
        writeFileSync(join(dir, file), text);
      }
      return dir;
    };
    const rsaPy = 'from cryptography.hazmat.primitives.asymmetric import rsa\ndef key():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n';
    const python = write(mkdtempSync(join(tmpdir(), 'pqc-scope-')), {
      'src/myapp/main.py': 'from myapp.testing.keys import key\nfrom .fixtures import signer\n',
      'src/myapp/testing/keys.py': rsaPy,
      'src/myapp/fixtures/signer.py': rsaPy,
      'src/myapp/fixtures/__init__.py': '',
      'tests/test_keys.py': `import keys\n${rsaPy}`,
      'tests/fixtures/keys.py': rsaPy,
    });
    expect(Object.fromEntries(scan(python, loadRules()).map((item) => [item.file, item.scope]))).toEqual({
      'src/myapp/testing/keys.py': 'source', 'src/myapp/fixtures/signer.py': 'source', 'tests/test_keys.py': 'test', 'tests/fixtures/keys.py': 'test',
    });

    const rsaGo = 'package testing\nimport ("crypto/rand"; "crypto/rsa")\nfunc Key() { rsa.GenerateKey(rand.Reader, 2048) }\n';
    const go = write(mkdtempSync(join(tmpdir(), 'pqc-scope-')), {
      'go.mod': 'module example.com/app\n\ngo 1.24\n',
      'main.go': 'package main\n\nimport (\n\tt "example.com/app/internal/testing"\n)\n\nfunc main() { t.Key() }\n',
      'internal/testing/keys.go': rsaGo,
      'internal/testutil/keys.go': rsaGo,
    });
    expect(Object.fromEntries(scan(go, loadRules()).filter((item) => item.algorithm === 'RSA').map((item) => [item.file, item.scope]))).toEqual({
      'internal/testing/keys.go': 'source', 'internal/testutil/keys.go': 'test',
    });
  });

  it('does the same for Rust modules declared outside #[cfg(test)], and for C and C++ includes', () => {
    const write = (files: Record<string, string>) => {
      const dir = mkdtempSync(join(tmpdir(), 'pqc-scope-'));
      for (const [file, text] of Object.entries(files)) {
        mkdirSync(join(dir, file, '..'), { recursive: true });
        writeFileSync(join(dir, file), text);
      }
      return Object.fromEntries(scan(dir, loadRules()).filter((item) => item.status === 'vulnerable').map((item) => [item.file, item.scope]));
    };
    const rsaRs = 'pub fn key() { let _ = rsa::RsaPrivateKey::new(); }\n';
    expect(write({
      'src/lib.rs': 'pub mod testing;\n#[path = "fixtures/keys.rs"]\nmod keys;\n#[cfg(test)]\nmod tests;\nmod net;\n',
      'src/testing/mod.rs': `mod support;\n${rsaRs}`,
      'src/testing/support.rs': rsaRs,
      'src/fixtures/keys.rs': rsaRs,
      'src/tests.rs': rsaRs,
      'src/net.rs': '#[cfg(test)] mod mocks;\n',
      'src/net/mocks.rs': rsaRs,
      'tests/integration.rs': rsaRs,
    })).toEqual({
      'src/fixtures/keys.rs': 'source', 'src/net/mocks.rs': 'test', 'src/testing/mod.rs': 'source', 'src/testing/support.rs': 'source', 'src/tests.rs': 'test', 'tests/integration.rs': 'test',
    });

    const rsaC = 'static void key(void) { RSA_generate_key_ex(k, 2048, e, 0); }\n';
    expect(write({
      'src/main.c': '#include "testing/keys.h"\n#include <test/system.h>\nint main(void) { return 0; }\n',
      'include/testing/keys.h': rsaC,
      'test/system.h': rsaC,
      'tests/helpers.h': rsaC,
      'src/app.cpp': '#include "mocks.hpp"\n',
      'src/mocks/mocks.hpp': rsaC,
    })).toEqual({ 'include/testing/keys.h': 'source', 'src/mocks/mocks.hpp': 'source', 'test/system.h': 'test', 'tests/helpers.h': 'test' });
  });

  it('never moves a file .pqc-scan.json sets to test', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-scope-'));
    mkdirSync(join(dir, 'test'));
    writeFileSync(join(dir, '.pqc-scan.json'), JSON.stringify({ scope: { test: ['test/'] } }));
    writeFileSync(join(dir, 'index.ts'), "import './test/keys';\n");
    writeFileSync(join(dir, 'test', 'keys.ts'), code);
    expect(scan(dir, loadRules()).map((item) => item.scope)).toEqual(['test']);
  });

  it('labels findings in Rust #[cfg(test)] modules and #[test] functions as test', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-scope-'));
    writeFileSync(join(dir, 'lib.rs'), [
      'pub fn key() { let _ = rsa::RsaPrivateKey::new(); }',
      '#[cfg(test)]',
      '// helpers',
      'mod tests {',
      '    fn helper() { let _ = rsa::RsaPrivateKey::new(); }',
      '}',
      '#[test]',
      '#[ignore]',
      'fn slow() { let _ = rsa::RsaPrivateKey::new(); }',
      'fn after() { let _ = rsa::RsaPrivateKey::new(); }',
      '#[cfg(not(test))]',
      'fn real() { let _ = rsa::RsaPrivateKey::new(); }',
    ].join('\n'));
    expect(scan(dir, loadRules()).map((item) => `${item.line} ${item.scope}`)).toEqual(['1 source', '5 test', '9 test', '10 source', '12 source']);
  });

  it('lists the scopes of each algorithm in the CBOM', () => {
    const dir = project();
    const cbom = toCbom(scan(dir, loadRules()), dir) as { components: { name: string; properties: { name: string; value: string }[] }[] };
    const rsa = cbom.components.find((item) => item.name === 'RSA')!;
    expect(rsa.properties.filter((item) => item.name === 'pqc-scan:scope').map((item) => item.value)).toEqual(['source', 'test', 'vendored']);
  });
});
