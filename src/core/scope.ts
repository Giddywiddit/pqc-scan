import type { Scope } from './types.ts';

// Folder names that hold copies of other people's code. A Go module's vendor folder and Cargo's target folder are not
// scanned at all (walk.ts); these are scanned and labelled, since a copied library is still shipped.
const VENDORED_FOLDERS = new Set(['vendor', 'vendored', 'third_party', 'third-party', 'thirdparty', 'external', 'extern']);
const TEST_FOLDERS = new Set(['test', 'tests', '__tests__', '__mocks__', 'spec', 'specs', 'testdata']);
// foo.test.ts, foo.spec.js, foo_test.go, foo_test.py, test_foo.py, conftest.py, foo_test.cpp, foo_tests.rs.
const TEST_FILE = /(\.(test|spec)\.[cm]?[jt]sx?$)|(_tests?\.(go|py|rs|c|cc|cpp|cxx)$)|(^test_.*\.py$)|(^conftest\.py$)/;

/**
 * Where a finding's file sits, judged from its reported path (relative to the scanned folder, `/`-separated): copied
 * third-party code, test code, or the project's own source. Vendored wins over test, so a library's own tests count as
 * the library. Only the path is read, so a test written inside a source file (Rust `#[cfg(test)]`) counts as source.
 */
export function scopeOf(file: string): Scope {
  const parts = file.split('/');
  const folders = parts.slice(0, -1);
  if (folders.some((folder) => VENDORED_FOLDERS.has(folder))) return 'vendored';
  if (folders.some((folder) => TEST_FOLDERS.has(folder)) || TEST_FILE.test(parts.at(-1)!)) return 'test';
  return 'source';
}
