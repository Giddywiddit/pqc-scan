# SSH configuration

pqc-scan reads `KexAlgorithms` in OpenSSH's `sshd_config` and `ssh_config`, and in the files of `sshd_config.d/` and `ssh_config.d/`. Rules are in `kex.yaml`.

| Methods | Status |
|---|---|
| `mlkem768x25519-sha256` | Observed-resistant |
| `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com` | Observed-resistant (not a NIST standard; `mlkem768x25519-sha256` is) |
| `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` | Observed-resistant |
| `curve25519-sha256`, `curve448-sha512`, `ecdh-sha2-nistp*`, every `diffie-hellman-*` | Vulnerable |
| `ext-info-c`, `kex-strict-*` (markers, not key exchanges) | Skipped |
| Anything else | Unresolved |

How the value is read:

| Value | Meaning | Reported |
|---|---|---|
| `a,b,c` | Exactly these methods | Classical methods after a post-quantum one are review (a fallback); otherwise as in the table |
| `+a,b` | Added to OpenSSH's defaults | Classical methods are review: the defaults start with post-quantum key exchange from OpenSSH 9.0 |
| `^a,b` | Put ahead of the defaults | As for an exact list |
| `-a,b` | Removed from the defaults | Each post-quantum method removed is review |

## Limits

- **No `KexAlgorithms` line** means OpenSSH's defaults, which depend on its version (post-quantum from 9.0); it is not reported.
- Host keys and signature algorithms (`HostKey`, `HostKeyAlgorithms`) are not read. OpenSSH has no post-quantum signatures yet, so they would all be vulnerable.
- `Match` blocks are not told apart: every `KexAlgorithms` line is reported.
- `Include` is not followed outside the `*_config.d/` folders.
