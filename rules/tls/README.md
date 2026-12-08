# TLS configuration

pqc-scan reads the key-exchange groups that server configuration files set, in files ending `.conf`, `.cnf` or `.cfg`.

| Server | Directives read |
|---|---|
| nginx | `ssl_ecdh_curve`, and `Groups` or `Curves` in `ssl_conf_command`, `proxy_ssl_conf_command`, `grpc_ssl_conf_command` and `uwsgi_ssl_conf_command` |
| Apache httpd | `Groups` or `Curves` in `SSLOpenSSLConfCmd` |
| HAProxy | `ssl-default-bind-curves`, `ssl-default-server-curves`, and `curves` on a `bind` or `server` line |
| OpenSSL (`openssl.cnf`) | `Groups` and `Curves` |

Every group in the list is reported, from `groups.yaml`:

| Groups | Status |
|---|---|
| X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024 | Observed-resistant |
| X25519Kyber768Draft00 and the other pre-standard Kyber hybrids | Review |
| X25519, X448, P-256, P-384, P-521, the brainpool curves, secp256k1, ffdhe | Vulnerable |
| `DEFAULT` (OpenSSL), `auto` (nginx) | Unresolved: depends on the OpenSSL version |
| Anything else | Unresolved |

A classical group listed after a hybrid one is a fallback for clients that do not support hybrid key exchange. It is reported as review, not vulnerable: keep it while old clients need it, and remove it to require hybrid key exchange.

## Limits

- **What a file sets is not what a server negotiates.** Another file, an include or the OpenSSL version can change it. Use `--tls` to check a running server.
- **No groups directive** means the library default, which depends on the OpenSSL version; it is not reported.
- Caddy, Envoy, Traefik and Java (`jdk.tls.namedGroups`) settings are not read.
- OpenSSL's `[group_list]` tuple syntax is read as one flat list.
