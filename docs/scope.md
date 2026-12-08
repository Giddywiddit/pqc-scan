# Test, vendored and dependency code

Every finding in a file has a scope: `source`, `test` or `vendored` (and `dependency` for libraries in lockfiles, [rules/deps](../rules/deps/README.md)). It is judged in this order:

1. **`.pqc-scan.json`** in the scanned folder, if present. Paths are gitignore-style patterns; `source` is checked first, so it can take back a folder inside a wider pattern.

   ```json
   { "scope": { "source": ["src/external/"], "test": ["src/testing-support/"], "vendored": ["libs/sqlite/"] } }
   ```

2. **Git submodules** (from `.gitmodules`) are vendored.
3. **Folders that always hold copied code**: `vendor/`, `vendored/`, `third_party/`, `third-party/`, `thirdparty/`.
4. **Folders that only sometimes do**: `external/`, `extern/` and `deps/` count as vendored only where the folder just below has its own licence file (`external/mbedtls/LICENSE`). Your own `src/external/payments.ts` stays source.
5. **Test code**: under `test/`, `tests/`, `__tests__/`, `__mocks__/`, `__fixtures__/`, `spec/`, `specs/`, `testdata/`, `fixtures/`, `mocks/`, `e2e/`, `testing/` or a `testutil`/`test-utils`/`test-helpers` folder; files named like `*.test.ts`, `*.spec.js`, `*_test.go`, `*_test.py`, `test_*.py`, `conftest.py`, `*_test.cpp` or `*_tests.rs`; mocks and helpers such as `*.mock.ts`, `*_mock.go`, `mock_*.go`, `test-utils.ts` or `testutil.go`; and Rust items marked `#[cfg(test)]` or `#[test]`.
6. Everything else is source.

Two checks guard against hiding real code. In JavaScript and TypeScript, a file that looks like test code but is imported by production code, directly or through other such files, counts as source, and its finding says why. And `--exclude` prints how many findings it left out of each scope.

The text output marks `[test]` and `[vendored]` findings, and `--json`, SARIF and the CBOM carry the scope. `node_modules`, a Go module's `vendor/` and a Rust project's `target/` are not scanned at all. `.pqc-scan.json` is part of your code: with `--exclude`, a change to it can hide findings, so review it like code.
