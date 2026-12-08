# pqc-scan

```
 /\_/\
( 0.1 )    [ pqc-scan • Post-Quantum Cryptography Scanner ]
 > ^ <     Scans your JavaScript, TypeScript, C, C++, Rust, Go and Python
           ---------------------------------------------------------
           Flags the cryptography a quantum computer could break
```

pqc-scan reads your source code, server configuration and lockfiles, lists the cryptography they use, and flags each use a quantum computer could break. It can also check what live servers negotiate, and count what real clients used from server logs.

A cryptanalytically relevant quantum computer (CRQC), one able to attack real cryptographic systems, would break RSA and elliptic-curve cryptography, which protect most signatures and encrypted connections today. None exists yet; a 2025 estimate is that one with fewer than a million noisy qubits could break 2048-bit RSA in under a week ([Gidney](https://arxiv.org/abs/2505.15917)). Two reasons to act before then, both set out in [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final):

- **Harvest now, decrypt later:** encrypted data recorded today can be decrypted once a CRQC exists.
- **Mosca's theorem:** if data must stay secret for X years, moving to new cryptography takes Y years, and a CRQC is Z years away, then when X + Y > Z that data will be exposed. The move has to start before that point.

NIST's transition plan begins phasing out quantum-vulnerable public-key algorithms after 2030, with broader disallowance milestones by 2035. The exact date depends on the algorithm and security strength. Replacing them starts with knowing where they are.

## Try it

```sh
npx pqc-scan .
```

Needs Node.js 22 or newer. It reads your code without running, changing or uploading it, and needs no build.

```
RESISTANT   index.ts:3                               SHA-256
VULNERABLE  keys.js:3                                RSA
            A quantum computer could work out the private key from the public key (using Shor's algorithm). Plan to replace this key type.
```

Each finding is one of:

| Label | Meaning |
|---|---|
| Vulnerable | RSA, DSA, elliptic curves or Diffie-Hellman. Plan to replace it. |
| Observed-resistant | The algorithm on this line is believed to withstand quantum computers, such as SHA-256, AES-256 or ML-KEM. This does not prove that the whole program is safe. |
| Review | Known exactly, but acceptable only by judgement, such as AES-128, SHA-1 or MD5. |
| Unresolved | The algorithm is chosen in a way the code does not show. Check that line by hand. |

## Output and CI

| Option | Writes |
|---|---|
| `--json` | The findings as JSON ([report schema](schema/report-v1.schema.json)). |
| `--sarif <file>` | SARIF for GitHub code scanning. |
| `--cbom <file>` | A CycloneDX 1.7 cryptography bill of materials. |
| `--write-baseline <file>`, `--baseline <file>` | Accepts the current findings, so CI fails only on new ones. |
| `--tls <server>` | Also checks a live server, such as `example.com`, `example.com:8443` or `smtp://mail.example.com`; repeat for more ([below](#live-servers-and-config-files)). SARIF leaves these out, since code scanning alerts must point at a file. |
| `--tls-log <file>` | Counts the key exchange real clients used, from a TLS server's access log; repeat for more ([below](#what-real-clients-use)). |
| `--exclude test,vendored,dependency` | Leaves findings in test code, vendored code, dependencies or any mix out of every output and the exit status, and says how many it left out. |

The exit status is 1 when anything is vulnerable, needs review or is unresolved. There is a [GitHub Action](docs/github-action.md).

## Test and vendored code

Every finding in a file has a scope: `source`, `test` or `vendored` (and `dependency` for libraries in lockfiles, [below](#dependencies)). It is judged in this order:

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

## Dependencies

Libraries your project installs are not scanned as code, but their cryptography still ships. pqc-scan reads `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `go.mod` and `Cargo.lock`, and reports the cryptography libraries in them, direct or pulled in by other packages ([details](rules/deps/README.md)).

```
VULNERABLE  package-lock.json:1840                   node-forge
            Pulled in by another dependency, for development only (node-forge 1.3.1). Implements RSA, X.509 and TLS ...
REVIEW      package-lock.json:2211                   jsonwebtoken
            A direct dependency (jsonwebtoken 9.0.2). A JWT or JOSE library. RS*, PS* and ES* tokens use ...
```

A dependency is not a use: the code scan shows what your own code calls. The CBOM lists each library version with its package URL.

## Live servers and config files

Code says what a program asks for; a running server decides what is negotiated. pqc-scan checks both.

```sh
npx pqc-scan . --tls example.com --tls internal.example:8443
```

`--tls` connects to each server twice. The first handshake offers hybrid post-quantum key exchange (X25519MLKEM768) first, as current browsers do, and reports what the server chose. If it chose hybrid, a second handshake offers only classical groups, to see whether clients without hybrid support still get in. It also reports the certificate's key. Each finding names the server as `tls://host:port`. It needs a Node.js built with OpenSSL 3.5 or later.

Servers that start in plain text and switch to TLS are checked the same way, after asking them to switch: `smtp://` (port 587 by default), `imap://` (143), `pop3://` (110), `ftp://` (21), `postgres://` (5432), `ldap://` (389) and `xmpp://` (5222). `smtps://`, `imaps://`, `pop3s://`, `ldaps://` and `ftps://` are TLS from the first byte. MySQL's switch to TLS is not supported.

```sh
npx pqc-scan --tls smtp://mail.example.com --tls postgres://db.internal:5432
```

```
RESISTANT   tls://example.com:443                    X25519MLKEM768
REVIEW      tls://example.com:443                    X25519
            A client offering only classical key exchange still connects, with X25519. ...
VULNERABLE  tls://example.com:443                    ECDSA-P-256
```

Configuration is read like source: the TLS key-exchange groups set for nginx, Apache, HAProxy, OpenSSL, Kubernetes ingress-nginx, Envoy, Traefik, Caddy and Java ([details](rules/tls/README.md)), following nginx and Apache includes, and the SSH key exchange in `sshd_config` and `ssh_config` ([details](rules/ssh/README.md)).

What this still does not see: TLS terminated somewhere `--tls` cannot reach, cloud load balancers configured by named policy, and settings outside the files read.

### What real clients use

A handshake from pqc-scan describes only its own connection. To see what your users' clients negotiate, log it at the TLS terminator and count it:

```nginx
log_format pq '$remote_addr [$time_local] "$request" $status $ssl_protocol $ssl_curve';
access_log /var/log/nginx/pq.log pq;
```

```sh
npx pqc-scan --tls-log /var/log/nginx/pq.log
```

```
RESISTANT   log:///var/log/nginx/pq.log              X25519MLKEM768
            3 of 6 TLS request(s) (50%) used this. Hybrid: stays secure if either ML-KEM-768 or X25519 holds.
VULNERABLE  log:///var/log/nginx/pq.log              X25519
            2 of 6 TLS request(s) (33.3%) used this. Those clients did not use post-quantum key exchange: ...
```

Any log with the negotiated group as a field of its own works: nginx's text or JSON logs, key=value logs, and `.gz` files. Groups logged as a code (`0x11ec`, as older nginx and OpenSSL write unnamed groups) are named. The counts are of requests, not connections: a connection that carries ten requests counts ten times. A line that names two groups (for example with `$ssl_curves`, the groups a client offered, logged as separate fields) is not counted and is reported.

## Languages

| Language | Libraries |
|---|---|
| [JavaScript / TypeScript](rules/javascript/README.md) | Node.js crypto, WebCrypto, jsonwebtoken, jws |
| [C](rules/c/README.md) | OpenSSL, libsodium, Mbed TLS, PSA Crypto, wolfSSL, GnuTLS, Botan |
| [C++](rules/cpp/README.md) | Crypto++, Botan, and the C libraries |
| [Rust](rules/rust/README.md) | RustCrypto, ring, aws-lc-rs, openssl, rustls, jsonwebtoken |
| [Go](rules/go/README.md) | Standard library, golang.org/x/crypto, CIRCL, golang-jwt |
| [Python](rules/python/README.md) | cryptography, PyJWT, PyCryptodome, ecdsa, hashlib, Paramiko, PyNaCl |
| [TLS configuration](rules/tls/README.md) | Key-exchange groups set for nginx, Apache, HAProxy, OpenSSL, ingress-nginx, Envoy, Traefik, Caddy and Java |
| [SSH configuration](rules/ssh/README.md) | `KexAlgorithms` in OpenSSH's `sshd_config` and `ssh_config` |
| [Dependencies](rules/deps/README.md) | Cryptography libraries in npm, PyPI, Go and Rust lockfiles |
