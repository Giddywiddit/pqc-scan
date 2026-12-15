import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { isTooLarge } from './finding.ts';
import type { LanguageAdapter } from './language.ts';
import type { Finding, Scope } from './types.ts';

/** A scanned file, as the import check needs it: `text` may be empty, and is then read from `path`. */
interface ImportingFile { name: string; path: string; adapter: LanguageAdapter; findings: Finding[]; text: string }

// Folder names that only ever hold copies of other people's code. A Go module's vendor folder and Cargo's target
// folder are not scanned at all (walk.ts); these are scanned and labelled, since a copied library is still shipped.
const VENDORED_FOLDERS = new Set(['vendor', 'vendored', 'third_party', 'third-party', 'thirdparty']);
// Names that often hold copied libraries (external/mbedtls/) but are also used for a project's own code
// (src/external/payments.ts). A file under one is vendored only when the folder just below the name has its own licence.
const MAYBE_VENDORED_FOLDERS = new Set(['external', 'extern', 'deps']);
const TEST_FOLDERS = new Set(['test', 'tests', '__tests__', '__mocks__', '__fixtures__', 'spec', 'specs', 'testdata', 'fixtures', 'mocks', 'e2e',
  'regress', 'unittests', 'unit_tests', 'unit-tests',
  'testing', 'testutil', 'testutils', 'test-utils', 'test_utils', 'test-helpers', 'test_helpers', 'testhelpers']);
// foo.test.ts, foo.spec.js, foo_test.go, foo_test.py, test_foo.py, conftest.py, foo_test.cpp, foo_tests.rs.
const TEST_FILE = /(\.(test|spec)\.[cm]?[jt]sx?$)|(_tests?\.(go|py|rs|c|cc|cpp|cxx)$)|(^test_.*\.py$)|(^conftest\.py$)/;
// Test support kept beside the code it supports: foo.mock.ts, foo_mock.go, mock_foo.go, test-utils.ts, testutil.go.
const TEST_SUPPORT_FILE = /(\.mocks?\.[cm]?[jt]sx?$)|(_mocks?\.go$)|(^mock_.+\.(go|py)$)|(^(test[-_]?(utils?|helpers?|support)|testutils?|testhelpers?)\.[a-z]+$)/i;
const LICENCE_FILE = /^(licen[cs]e|copying|unlicense)([.-]|$)/i;

/** The file, in the scanned folder, that sets scopes by path. */
export const CONFIG_FILE = '.pqc-scan.json';

/** Paths set to each scope in `.pqc-scan.json`, as gitignore-style patterns. */
export type ScopeConfig = Partial<Record<'source' | 'test' | 'vendored', string[]>>;

/** What a scope is judged from besides the path: the scanned folder (for licence files), `.pqc-scan.json` and `.gitmodules`. */
export interface ScopeContext {
  root?: string;
  config?: { scope: Scope; patterns: RegExp[] }[];
  submodules: string[];
  licensed: Map<string, boolean>;
}

/**
 * `.pqc-scan.json` in `root`, or undefined when there is none. Throws with a readable message when it is not valid:
 * `{ "scope": { "source": [...], "test": [...], "vendored": [...] } }`, each a list of paths or patterns.
 */
export function readScopeConfig(root: string): ScopeConfig | undefined {
  const path = join(root, CONFIG_FILE);
  if (!existsSync(path)) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(`${CONFIG_FILE} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  const shape = `${CONFIG_FILE} must look like { "scope": { "source": ["src/external/"], "test": ["src/testing/"], "vendored": ["libs/sqlite/"] } }`;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || Object.keys(parsed).some((key) => key !== 'scope')) throw new Error(shape);
  const scope = (parsed as { scope?: unknown }).scope;
  if (scope === undefined) return {};
  if (!scope || typeof scope !== 'object' || Array.isArray(scope)) throw new Error(shape);
  for (const [key, value] of Object.entries(scope)) {
    if (!['source', 'test', 'vendored'].includes(key)) throw new Error(`${CONFIG_FILE}: unknown scope "${key}"; use source, test or vendored.`);
    if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || !item.trim())) throw new Error(`${CONFIG_FILE}: "${key}" must be a list of paths, such as ["src/external/"].`);
  }
  return scope as ScopeConfig;
}

/**
 * A gitignore-style pattern as a regular expression over a `/`-separated path. A pattern with a `/` before its end is
 * matched from the scanned folder; one without matches at any depth. `*` stays within a folder name, `**` spans folders.
 */
export function patternToRegExp(pattern: string): RegExp {
  let text = pattern.trim().replace(/^\.\//, '').replace(/\/+$/, '');
  const anchored = text.includes('/');
  text = text.replace(/^\//, '');
  let source = '';
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (text.startsWith('**/', index)) {
      source += '(?:.*/)?';
      index += 2;
    } else if (text.startsWith('**', index)) {
      source += '.*';
      index += 1;
    } else if (char === '*') source += '[^/]*';
    else if (char === '?') source += '[^/]';
    else source += char.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${anchored ? '' : '(?:.*/)?'}${source}$`);
}

/** The scope context for a scan of `root` (undefined when a single file is scanned). Throws if `.pqc-scan.json` is invalid. */
export function scopeContext(root: string | undefined): ScopeContext {
  const context: ScopeContext = { root, submodules: [], licensed: new Map() };
  if (!root) return context;
  const config = readScopeConfig(root);
  // Source first, so a project can take back one folder inside a wider vendored or test pattern.
  if (config) context.config = (['source', 'vendored', 'test'] as const).map((scope) => ({ scope, patterns: (config[scope] ?? []).map(patternToRegExp) }));
  const modules = join(root, '.gitmodules');
  if (existsSync(modules)) {
    context.submodules = [...readFileSync(modules, 'utf8').matchAll(/^\s*path\s*=\s*(.+?)\s*$/gm)].map((match) => match[1].replace(/^\.\//, '').replace(/\/+$/, ''));
  }
  return context;
}

/** The scope `.pqc-scan.json` sets for a file, if any: the file or one of its folders matches a pattern. */
export function configuredScope(file: string, context: ScopeContext | undefined): Scope | undefined {
  if (!context?.config) return undefined;
  const parts = file.split('/');
  const paths = parts.map((_, index) => parts.slice(0, index + 1).join('/'));
  return context.config.find(({ patterns }) => patterns.some((pattern) => paths.some((path) => pattern.test(path))))?.scope;
}

function hasLicence(context: ScopeContext, folder: string): boolean {
  if (!context.root) return false;
  if (!context.licensed.has(folder)) {
    let found = false;
    try {
      found = readdirSync(join(context.root, folder), { withFileTypes: true }).some((entry) => entry.isFile() && LICENCE_FILE.test(entry.name));
    } catch {
      // Not a folder that can be read: no evidence it is a copied library.
    }
    context.licensed.set(folder, found);
  }
  return context.licensed.get(folder)!;
}

/**
 * Where a file sits, judged from its reported path (relative to the scanned folder, `/`-separated): copied third-party
 * code, test code, or the project's own source. In order: `.pqc-scan.json`, git submodules, folder names that always
 * mean vendored, folder names that mean vendored only with a licence below them, then test folders and file names.
 * Vendored wins over test, so a library's own tests count as the library.
 */
export function scopeOf(file: string, context?: ScopeContext): Scope {
  const configured = configuredScope(file, context);
  if (configured) return configured;
  const parts = file.split('/');
  const folders = parts.slice(0, -1);
  const name = parts.at(-1)!;
  if (context?.submodules.some((path) => file.startsWith(`${path}/`))) return 'vendored';
  if (folders.some((folder) => VENDORED_FOLDERS.has(folder.toLowerCase()))) return 'vendored';
  for (let index = 0; index < folders.length - 1; index++) {
    if (MAYBE_VENDORED_FOLDERS.has(folders[index].toLowerCase()) && context && hasLicence(context, folders.slice(0, index + 2).join('/'))) return 'vendored';
  }
  if (folders.some((folder) => TEST_FOLDERS.has(folder.toLowerCase())) || TEST_FILE.test(name) || TEST_SUPPORT_FILE.test(name)) return 'test';
  return 'source';
}

/**
 * Files that look like test code by their path but that production code imports, directly or through other such files:
 * they ship, so they count as source. Only for languages whose adapter resolves local imports (`importedFiles`, or
 * `localImports` with `resolveImport`), and never for a file that `.pqc-scan.json` sets to test.
 */
export function importedByProduction(files: ImportingFile[], scopes: Map<string, string>, context: ScopeContext): Set<string> {
  const promoted = new Set<string>();
  const candidate = (item: ImportingFile) => scopes.get(item.name) === 'test' && !configuredScope(item.name, context);
  // Only worth reading imports when some test-looking file has a finding.
  if (!files.some((item) => candidate(item) && item.findings.length > 0)) return promoted;
  const importsOf = (adapter: LanguageAdapter) => adapter.importedFiles ?? (adapter.localImports && adapter.resolveImport
    ? (text: string, path: string, name: string, known: ReadonlySet<string>) => adapter.localImports!(text, name).map(({ specifier }) => adapter.resolveImport!(path, specifier, known) ?? '')
    : undefined);
  // Across languages: a C file's #include names a header that the C++ reader reads (.h files can hold either).
  const byPath = new Map(files.map((item) => [item.path, item] as const));
  const known = new Set(byPath.keys());
  const queue = files.filter((item) => scopes.get(item.name) === 'source' && importsOf(item.adapter) && !isTooLarge(item.findings));
  while (queue.length > 0) {
    const item = queue.pop()!;
    const read = importsOf(item.adapter);
    if (!read) continue;
    for (const imported of read(item.text || readFileSync(item.path, 'utf8'), item.path, item.name, known)) {
      const target = byPath.get(imported);
      if (!target || !candidate(target) || promoted.has(target.name) || isTooLarge(target.findings)) continue;
      promoted.add(target.name);
      queue.push(target);
    }
  }
  return promoted;
}
