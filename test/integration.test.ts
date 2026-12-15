import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { loadRules } from '../src/core/rules.ts';
import { loadLanguages, scan } from '../src/core/scan.ts';

const root = fileURLToPath(new URL('..', import.meta.url));
const fixture = (name: string) => join(root, 'test/fixtures', name);
beforeAll(() => loadLanguages());
const cli = (...args: string[]) => spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { cwd: root, encoding: 'utf8' });

describe('filesystem scanning', () => {
  it('scans a multi-file directory and reports paths relative to it', () => {
    const expected = JSON.parse(readFileSync(join(fixture('mixed'), 'expected.json'), 'utf8'));
    const actual = scan(fixture('mixed'), loadRules())
      .map(({ file, line, algorithm, status }) => ({ file, line, algorithm, status }))
      .sort((a, b) => a.file.localeCompare(b.file));
    expect(actual).toEqual(expected);
  });

  it('skips node_modules, dist, .git and non-source files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-skip-'));
    const code = "import { generateKeyPairSync } from 'crypto';\ngenerateKeyPairSync('rsa');\n";
    for (const skipped of ['node_modules/pkg', 'dist', '.git']) {
      mkdirSync(join(dir, skipped), { recursive: true });
      writeFileSync(join(dir, skipped, 'a.js'), code);
    }
    writeFileSync(join(dir, 'notes.md'), code);
    writeFileSync(join(dir, 'real.ts'), code);
    expect(scan(dir, loadRules()).map((item) => item.file)).toEqual(['real.ts']);
  });

  it("skips a Rust project's target folder, but not a folder named target elsewhere", () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-target-'));
    const code = 'fn f() { let h = sha2::Sha256::new(); }\n';
    writeFileSync(join(dir, 'Cargo.toml'), '[package]\nname = "x"\n');
    for (const folder of ['target/debug/build/x/out', 'src', 'tools/target']) {
      mkdirSync(join(dir, folder), { recursive: true });
      writeFileSync(join(dir, folder, 'a.rs'), code);
    }
    expect(scan(dir, loadRules()).map((item) => item.file).sort()).toEqual(['src/a.rs', 'tools/target/a.rs']);
  });

  it("skips a Go module's vendor folder, but not a folder named vendor elsewhere", () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-vendor-'));
    const code = 'package p\n\nimport "crypto/md5"\n\nvar h = md5.New()\n';
    writeFileSync(join(dir, 'go.mod'), 'module example.com/x\n');
    for (const folder of ['vendor/golang.org/x/crypto', 'cmd', 'tools/vendor']) {
      mkdirSync(join(dir, folder), { recursive: true });
      writeFileSync(join(dir, folder, 'a.go'), code);
    }
    expect(scan(dir, loadRules()).map((item) => item.file).sort()).toEqual(['cmd/a.go', 'tools/vendor/a.go']);
  });

  it('flags importers of a wrapper whose algorithm is decided by its callers, across extensions and re-exports', () => {
    const expected = JSON.parse(readFileSync(join(fixture('wrapper'), 'expected.json'), 'utf8'));
    const actual = scan(fixture('wrapper'), loadRules())
      .map(({ file, line, ruleId, status }) => ({ file, line, ruleId, status }))
      .sort((a, b) => a.file.localeCompare(b.file));
    expect(actual).toEqual(expected);
  });

  it('does not flag importers of a module that only has fixed algorithms, nor a file importing itself', () => {
    const files = scan(fixture('wrapper'), loadRules()).filter((item) => item.ruleId === 'crypto-via-local-module').map((item) => item.file);
    expect(files).not.toContain('fixed-consumer.ts');
  });

  it('does not resolve local imports when scanning a single file', () => {
    expect(scan(join(fixture('wrapper'), 'consumer.ts'), loadRules())).toEqual([]);
  });

  it('scans a single file target', () => {
    const findings = scan(join(fixture('mixed'), 'keys.js'), loadRules());
    expect(findings).toHaveLength(1);
    expect(findings[0].file).toBe('keys.js');
  });

  it('reports unparseable files as unresolved instead of crashing', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-bad-'));
    writeFileSync(join(dir, 'broken.ts'), 'const = ;');
    const findings = scan(dir, loadRules());
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ ruleId: 'parse-error', status: 'unresolved' });
  });

  it('reports a file nested too deeply to parse, and still scans the rest', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-deep-'));
    writeFileSync(join(dir, 'bundle.min.js'), `var a = ${'['.repeat(5000)}${']'.repeat(5000)};\n`);
    writeFileSync(join(dir, 'generated.py'), `x = ${'('.repeat(20000)}${')'.repeat(20000)}\n`);
    writeFileSync(join(dir, 'keys.ts'), "import { generateKeyPairSync } from 'crypto';\ngenerateKeyPairSync('rsa');\n");
    expect(scan(dir, loadRules()).map((item) => `${item.file} ${item.ruleId} ${item.status}`)).toEqual([
      'bundle.min.js file-not-parsed unresolved',
      'generated.py file-not-parsed unresolved',
      'keys.ts node-keygen vulnerable',
    ]);
    const result = cli(dir, '--json');
    expect(result.status).toBe(1);
    expect(result.stderr).toBe('');
    expect(JSON.parse(result.stdout).findings.find((item: { file: string }) => item.file === 'bundle.min.js').note).toContain('nested too deeply');
  });
});

describe('rule loading', () => {
  const load = (yaml: string) => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-rules-'));
    mkdirSync(join(dir, 'javascript'));
    writeFileSync(join(dir, 'javascript', 'bad.yaml'), yaml);
    return () => loadRules(pathToFileURL(dir + '/'));
  };

  it('rejects a non-object rule file', () => expect(load('- just\n- a list\n')).toThrow(/module must be/));
  it('rejects a missing module list', () => expect(load('rules: []\n')).toThrow(/module must be a non-empty/));
  it('rejects a rule without a category', () =>
    expect(load('module: [x]\nrules:\n  - id: r\n    functions: [f]\n    algorithm: RSA\n    status: vulnerable\n')).toThrow(/requires a category/));
  it('rejects a fixed algorithm without status', () =>
    expect(load('module: [x]\nrules:\n  - id: r\n    functions: [f]\n    category: keygen\n    algorithm: RSA\n')).toThrow(/requires a status/));
  it('rejects algorithmFrom without values', () =>
    expect(load('module: [x]\nrules:\n  - id: r\n    functions: [f]\n    category: keygen\n    algorithmFrom: { arg: 0 }\n')).toThrow(/requires values/));
  it('rejects malformed YAML', () => expect(load('module: [unclosed\n')).toThrow());
  it('loads the bundled rules', () => expect(loadRules().length).toBeGreaterThan(0));
});

describe('CLI contract', () => {
  it('exits 2 with usage when no path is given', () => {
    const result = cli();
    expect(result.status).toBe(2);
    expect(result.stderr).toMatch(/Usage/);
  });

  it('exits 1 and emits JSON findings for vulnerable code', () => {
    const result = cli(fixture('cli-vulnerable'), '--json');
    expect(result.status).toBe(1);
    expect(JSON.parse(result.stdout).findings).toMatchObject([{ algorithm: 'RSA', status: 'vulnerable' }]);
  });

  it('exits 0 when only observed-resistant findings exist', () => {
    const result = cli(fixture('cli-observed'), '--json');
    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout).findings).toMatchObject([{ status: 'observed-resistant' }]);
  });

  it('prints the cat banner, a readable table and a verdict by default', () => {
    const result = cli(fixture('cli-vulnerable'));
    expect(result.status).toBe(1);
    expect(result.stdout).toMatch(/\/\\_\/\\/);
    expect(result.stdout).toMatch(/^VULNERABLE\s+index\.ts:2\s+RSA$/m);
    // Piped output (as here) has no colour codes, and no emoji anywhere.
    expect(result.stdout).not.toMatch(/\x1b\[|\p{Extended_Pictographic}/u);
    expect(result.stdout).toMatch(/1 finding\(s\): 1 vulnerable/);
    expect(result.stdout).toMatch(/Quantum risk found/);
  });

  it('keeps --json output free of the banner so it can be piped', () => {
    const result = cli(fixture('cli-vulnerable'), '--json');
    expect(result.stdout.trimStart().startsWith('{')).toBe(true);
    expect(result.stdout).not.toMatch(/pqc-scan •/);
  });

  it('hides the banner with --quiet', () => {
    const result = cli(fixture('cli-observed'), '--quiet');
    expect(result.status).toBe(0);
    expect(result.stdout).not.toMatch(/pqc-scan •/);
    expect(result.stdout).toMatch(/^RESISTANT\s/m);
  });

  it('says plainly that an empty scan is not a security conclusion', () => {
    const result = cli(fixture('empty'), '--quiet');
    expect(result.status).toBe(0);
    expect(result.stdout).toMatch(/not a security conclusion/);
  });

  it('writes the whole --json report to a pipe, even past 64 KB', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-large-'));
    writeFileSync(join(dir, 'many.c'), Array.from({ length: 400 }, (_, index) => `void f${index}(void) { RSA_generate_key_ex(k, 2048, e, 0); }`).join('\n'));
    const result = cli(dir, '--json');
    expect(result.stdout.length).toBeGreaterThan(65536);
    expect(JSON.parse(result.stdout).summary.total).toBe(400);
    expect(result.status).toBe(1);
  });

  it('scans C files end to end, loading the C parser before the scan', () => {
    const result = cli(fixture('c'), '--json');
    expect(result.status).toBe(1);
    const files = new Set(JSON.parse(result.stdout).findings.map((item: { file: string }) => item.file));
    // Every fixture that expects a finding is reported by the CLI, and no other file is.
    const expected = readdirSync(fixture('c')).filter((name) => readFileSync(join(fixture('c'), name), 'utf8').includes('expect: '));
    expect(expected.length).toBeGreaterThan(5);
    expect(files).toEqual(new Set(expected));
  });

  it.skipIf(process.platform === 'win32')('exits 2, not 1, when something goes wrong during the scan', () => {
    // The folder for --cbom exists, but the file cannot be written: a failure after the scan has started.
    const result = cli(fixture('mixed'), '--quiet', '--cbom', '/dev/null/cbom.json');
    expect(result.status).toBe(2);
    expect(result.stderr).toMatch(/^pqc-scan: ENOTDIR/);
  });

  it('refuses unknown options, values on switches and a second path, rather than ignoring them', () => {
    for (const [args, message] of [
      [['--sarfi', 'out.sarif'], 'unknown option --sarfi'],
      [['-z'], 'unknown option -z'],
      [['--json=yes'], '--json takes no value'],
      [['b'], `one path at a time, not 2 (${fixture('mixed')}, b)`],
    ] as const) {
      const result = cli(fixture('mixed'), ...args);
      expect(result.status, args.join(' ')).toBe(2);
      expect(result.stderr).toContain(message);
    }
  });

  it('fails clearly for a nonexistent path', () => {
    const result = cli(join(tmpdir(), 'pqc-does-not-exist'));
    expect(result.status).toBe(2);
    expect(result.stderr).toMatch(/pqc-scan: path not found/);
    expect(result.stderr).not.toMatch(/at .*\.ts/);
  });
});

describe('output files', () => {
  it('refuses to overwrite a file pqc-scan did not write, and leaves it untouched', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-overwrite-'));
    const victim = join(dir, 'index.ts');
    writeFileSync(victim, 'export const keep = 1;\n');
    for (const option of ['--sarif', '--cbom', '--write-baseline', '--cache']) {
      const result = cli(fixture('empty'), '--quiet', option, victim);
      expect(result.status).toBe(2);
      expect(result.stderr).toContain('would overwrite a file that pqc-scan did not write');
    }
    expect(readFileSync(victim, 'utf8')).toBe('export const keep = 1;\n');
  }, 30_000);

  it('replaces its own earlier output, so a second run works', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-rerun-'));
    for (const [option, name] of [['--sarif', 'a.sarif'], ['--cbom', 'b.json'], ['--write-baseline', 'c.json'], ['--cache', 'd.json']] as const) {
      const file = join(dir, name);
      expect(cli(fixture('cli-vulnerable'), '--quiet', option, file).stderr).not.toContain('would overwrite');
      expect(cli(fixture('cli-vulnerable'), '--quiet', option, file).stderr).not.toContain('would overwrite');
    }
  }, 30_000);
});

describe('files that cannot be read', () => {
  const canTest = process.platform !== 'win32' && process.getuid?.() !== 0; // permissions do not apply to root or on Windows
  it.skipIf(!canTest)('reports an unreadable file and folder as unresolved and still scans the rest', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-unreadable-'));
    const code = "import { generateKeyPairSync } from 'crypto';\ngenerateKeyPairSync('rsa');\n";
    mkdirSync(join(dir, 'locked'));
    writeFileSync(join(dir, 'locked', 'b.ts'), code);
    writeFileSync(join(dir, 'secret.ts'), code);
    writeFileSync(join(dir, 'ok.ts'), code);
    chmodSync(join(dir, 'locked'), 0o000);
    chmodSync(join(dir, 'secret.ts'), 0o000);
    try {
      const result = cli(dir, '--json');
      const found = JSON.parse(result.stdout).findings.map((item: { file: string; ruleId: string; status: string }) => `${item.file} ${item.status}`).sort();
      expect(found).toEqual(['locked unresolved', 'ok.ts vulnerable', 'secret.ts unresolved']);
      expect(result.status).toBe(1);
    } finally {
      chmodSync(join(dir, 'locked'), 0o755);
      chmodSync(join(dir, 'secret.ts'), 0o644);
    }
  }, 30_000);

  it('stops before scanning when the folder for an output file does not exist', () => {
    const result = cli(fixture('empty'), '--quiet', '--sarif', join(tmpdir(), 'pqc-no-such-folder', 'x.sarif'));
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('does not exist');
  });
});
