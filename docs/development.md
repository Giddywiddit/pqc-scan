# Contributing

```sh
npm install
npm test            # run all tests
npm run typecheck   # check the TypeScript code for type errors
```

## How the code is organised

- `src/core/`: everything shared by all readers: walking folders and following config includes (`walk.ts`, `includes.ts`), loading and matching rules, the cross-file check, scopes (`scope.ts`), the classical half of a hybrid key exchange (`hybrid.ts`), key-exchange lists (`key-exchange.ts`), loading tree-sitter parsers, scanning on several threads (`parallel.ts`) and the `--cache` file (`cache.ts`). Nothing in it knows a particular language.
- `src/languages/<name>/`: one adapter per kind of file. An adapter does one job: read one file and list its cryptography findings. Most are programming languages; `tls` and `ssh` read configuration, and `deps` reads lockfiles. An adapter is chosen by extension, or by path (`paths`) for files such as `go.mod` or `sshd_config`.
- `rules/<name>/`: the rules for that adapter, one YAML file per library (or per registry, or per kind of setting), and a `README.md` describing what is covered.
- `src/live/`: checks of running systems, not files. `tls.ts` is `--tls`; `starttls.ts` asks plain-text servers (SMTP, IMAP, POP3, FTP, PostgreSQL, LDAP, XMPP) to switch to TLS first; `logs.ts` is `--tls-log`. They name groups with `rules/tls/`, through `core/key-exchange.ts`.
- `src/output/`: the text, `--json`, SARIF, CBOM and baseline output. The JSON format is described by `schema/report-v1.schema.json`.

## Adding a library

1. Add `rules/<language>/<library>.yaml`. Rule files are plain text and need no programming: each rule lists function names, and either a fixed algorithm and status or the argument that holds the algorithm and a table of its values. A rule can also list `names`, whose every use counts, called or not: C++ type names, written relative to the namespace given in `module`, Rust paths written from the crate (`sha2::Sha256`), or Go import paths with a member (`crypto/sha256.New`). In Go, `functions` also count where a struct is built (`tls.Config{...}`). Check every name against the library's own header files or documentation.
2. Add a short example file to `test/fixtures/<language>/` with an `expect:` comment on each line that should produce a finding.
3. Add the library to `rules/<language>/README.md`.

`test/rule-coverage.test.ts` then generates a test for every function and every value in the new file, and the tests fail if the library is missing from the language's README.

## Adding a language

1. Write an adapter in `src/languages/<name>/adapter.ts` that implements `LanguageAdapter` (`src/core/language.ts`), and register it in `src/languages/index.ts`. If the language calls another language's libraries, as C++ calls C's, list that language in `alsoUsesRulesOf`. A tree-sitter grammar is loaded with `createParser('<name>')` from `src/core/tree-sitter.ts`; add the official `tree-sitter-<name>` package, pinned to an exact version. To follow functions that choose the algorithm from a parameter (`docs/wrappers.md`), mark such findings with `markWrapper` and give the adapter a `callSites` function (`callSitesIn` from `src/core/wrappers.ts` does the work for tree-sitter grammars).

   The other optional parts of `LanguageAdapter`, each of which the core uses when it is there:
   - `importedFiles` (or `localImports` with `resolveImport`): the scanned files a file imports, so that test-looking code imported by production code counts as source (`docs/scope.md`). Put the reader in the language's own folder, as `src/languages/python/imports.ts` is.
   - `functionLines`: where each function starts and ends, so the classical half of a hybrid key exchange can be told to sit in the same function as its post-quantum half (`src/core/hybrid.ts`). `nodeLines` from `src/core/tree-sitter.ts` does the work for tree-sitter grammars.
   - `finish`: a last pass over all of the adapter's files, for findings that depend on other files (a TLS server whose groups another config file sets; Rust modules declared only under `#[cfg(test)]`).
   - `includes`: for config files, the files they include that the folder walk would not find.
   - `config: true`: for an adapter that reads settings or lockfiles rather than code, so code-only checks skip its files.
2. Add `rules/<name>/` with at least one rule file and a `README.md`.
3. Tell `test/rule-coverage.test.ts` how a call is written in the new language (one line in `callIn`, one in `valueIn` if values are written differently from a quoted string, and one in `declareIn` if its rules list `names`).
4. Add marked example files in `test/fixtures/<name>/`; the fixture test finds the folder on its own.
5. Add a command-line test like the C one in `test/integration.test.ts`.
6. Add one line for the language to the table in the main `README.md`.

The tests fail if a `rules/<name>/` folder has no adapter, an adapter has no rules, or a language has no README.

## Adding a config setting, lockfile or protocol

- **A TLS setting** (another server's key-exchange directive): add its pattern to `DIRECTIVES` in `src/languages/tls/adapter.ts`, or its key to `LIST_KEY` if its value is a list. Add any new spelling of a group to `rules/tls/groups.yaml`, a marked example to `test/fixtures/tls/`, and a row to `rules/tls/README.md`.
- **A lockfile**: write a reader in `src/languages/deps/adapter.ts` that returns each package with its line, and add it to `FILES`. Add the registry's libraries to `rules/deps/<registry>.yaml`, a marked example to `test/fixtures/deps/`, and a row to `rules/deps/README.md`.
- **A protocol that switches to TLS**: add a function to `src/live/starttls.ts` that talks the protocol up to the TLS handshake, its name to `STARTTLS_PROTOCOLS` and its default port to `STARTTLS_PORTS` in `src/live/tls.ts`, and a fake server to `test/starttls.test.ts`.

## How the tests are organised

- `test/fixtures/<folder>/`: short source files. A comment such as `// expect: RSA vulnerable` states what must be reported on that line. A line without one must produce no finding, so both missing and unexpected findings fail.
- `test/rule-coverage.test.ts`: generates a call for every recognised function and algorithm value.
- `test/no-duplicates.test.ts`: one call is never reported twice.
- `test/language-adapter.test.ts`: the shared core works with a made-up language that shares no code with the real adapters.
- `test/unsupported.test.ts`: pins each documented limit, so it cannot change unnoticed.
- `test/report-schema.test.ts`: the `--json` output matches the published schema.
- `test/scope.test.ts`: which code counts as test or vendored (paths, `.pqc-scan.json`, submodules, licences, imports, Rust test blocks), and `--exclude`.
- `test/config.test.ts`: config formats without comments (JSON), choosing a reader by path, and following includes.
- `test/deps.test.ts`: lockfile readers, direct and transitive dependencies, and libraries in the CBOM.
- `test/starttls.test.ts`: `--tls` against local plain-text servers of each protocol that switch to TLS when asked.
- `test/tls-log.test.ts`: `--tls-log` on nginx, JSON, key=value and gzip logs.
- `test/tls-probe.test.ts`: `--tls` against local TLS servers (certificates in `test/certs/`) with different key-exchange groups.
- `test/integration.test.ts`: runs the command-line tool on whole folders, checking exit codes, output and errors.
- `test/docs.test.ts`: every language and rule file is documented.
- `test/parallel.test.ts` and `test/cache.test.ts`: several threads, and results read from the cache, give exactly the result of a plain one-thread scan.

Every fixed bug becomes a permanent test in `test/fixtures/issues/`.

## Commits

Each commit is one complete, tested change with a message in the form `#N short description`.

## Building and releasing

The published package is plain JavaScript: `npm run build` compiles `src/` into `dist/` and copies the four tree-sitter
grammars (`.wasm` files, with their licences) into `grammars/`, so users do not install the grammar packages. `npm pack`
runs the build. `node scripts/check-package.mjs` packs the package, installs it into an empty folder and checks it gives
the same report as the source on every fixture folder; CI runs it on every change, and also runs the GitHub Action in
`action.yml` on the packed package.

To release: set the version in `package.json`, push, and publish a GitHub release tagged `v<version>`. The `Release`
workflow (`.github/workflows/release.yml`) runs the tests and publishes to npm through npm's trusted publishing, so no
npm token is stored.

