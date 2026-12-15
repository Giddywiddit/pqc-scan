# Dependencies

pqc-scan reads lockfiles and dependency lists, and reports the cryptography libraries in them. Installed dependencies (`node_modules`, Go's `vendor/`) are not scanned as code, so this is where their cryptography shows up.

| Registry | Files read | Rules |
|---|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` | `npm.yaml` |
| PyPI | `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock` | `pypi.yaml` |
| Go | `go.mod` | `go.yaml` |
| crates.io | `Cargo.lock` | `cargo.yaml` |

Each library is reported once per file, on the line of its first entry, with every version the file lists and how it is pulled in: a direct dependency, through another package, or for development only, where the file says. Its scope is `dependency`, so `--exclude dependency` leaves them out. In the CBOM each version is a `library` component with a package URL.

| Library | Status |
|---|---|
| Only quantum-vulnerable public-key cryptography: RSA (`node-rsa`, `rsa`), elliptic curves (`elliptic`, `ecdsa`, `p256`, `ed25519-dalek`), SSH (`ssh2`, `paramiko`), `node-forge` | Vulnerable |
| General libraries (`cryptography`, `ring`, `golang.org/x/crypto`), JWT and JOSE libraries, X.509 certificate libraries, OpenPGP | Review: the risk depends on which algorithms your code uses |
| Post-quantum libraries (`@noble/post-quantum`, `liboqs-python`, `ml-kem`, `filippo.io/mlkem768`) | Observed-resistant |

## Limits

- **A dependency is not a use.** A library in a lockfile may be unused, or used only for algorithms that are safe. The code scan shows which calls your own code makes.
- **No lockfile, no inventory.** `package.json`, `pyproject.toml` and `Cargo.toml` alone are not read: their version ranges do not say what is installed. Commit a lockfile, or run `npm install --package-lock-only` first.
- Java (Maven, Gradle), .NET, Ruby and PHP lockfiles are not read.
- In `Cargo.lock`, a crate without a `source` is local. It is left out when it is one of the project's own crates (its `Cargo.toml` is in the scanned folder), and listed when it is vendored (its `Cargo.toml` is under `vendor/`, `third_party/` and the like) or a path dependency from outside the scanned folder.
- Libraries are recognised by name only. A fork under another name, or a library that bundles crypto without saying so, is not recognised.
