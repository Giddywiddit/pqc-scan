# TLS configuration

pqc-scan reads the key-exchange groups that server and runtime configuration sets.

| Software | Where | Setting read |
|---|---|---|
| nginx | `*.conf`, templates (`*.template`, `*.tmpl`, `*.tpl`, `*.j2`, `*.jinja`, `*.erb`), and any file in `sites-available/`, `sites-enabled/`, `conf.d/` or `snippets/` | `ssl_ecdh_curve`, and `Groups` or `Curves` in `ssl_conf_command`, `proxy_ssl_conf_command`, `grpc_ssl_conf_command` and `uwsgi_ssl_conf_command` |
| Apache httpd | `*.conf`, and the same folders | `Groups` or `Curves` in `SSLOpenSSLConfCmd` |
| HAProxy | `*.cfg`, `*.conf` | `ssl-default-bind-curves`, `ssl-default-server-curves`, and `curves` on a `bind` or `server` line |
| OpenSSL | `openssl.cnf` and other `*.cnf` | `Groups` and `Curves` |
| Kubernetes ingress-nginx | YAML (the controller ConfigMap) | `ssl-ecdh-curve` |
| Envoy | YAML or JSON | `ecdh_curves` |
| Traefik | YAML, TOML or JSON | `curvePreferences` |
| Caddy | `Caddyfile`, JSON | `curves` |
| Java | YAML, `Dockerfile`, `*.sh`, `.env`, `jvm.options` | the `jdk.tls.namedGroups` system property |

nginx `include` and Apache `Include`/`IncludeOptional` are followed to files inside the scanned folder that would not be read otherwise (a snippet without an extension). An absolute include such as `/etc/nginx/snippets/tls` is looked up by its last parts inside the scanned folder (`nginx/snippets/tls`). Files outside the scanned folder are never read.

Every group in the list is reported, from `groups.yaml`:

| Groups | Status |
|---|---|
| X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024, and the other registered hybrids (SecP256r1MLKEM512, MLKEM512X25519, MLKEM1024X448, curveSM2MLKEM768) | Observed-resistant |
| X25519Kyber768Draft00 and the other pre-standard Kyber hybrids | Review |
| X25519, X448, P-256, P-384, P-521 (also as prime256v1, secp256r1, CurveP256 ...), the brainpool curves, secp256k1, curveSM2, ffdhe, and the legacy curves RFC 8422 deprecates (sect163k1 ... sect571r1, secp160k1 ... secp224r1) | Vulnerable |
| `DEFAULT` (OpenSSL), `auto` (nginx) | Unresolved: depends on the OpenSSL version |
| Anything else | Unresolved |

A classical group listed after a post-quantum one is a fallback for clients that do not support post-quantum key exchange. It is reported as review, not vulnerable: keep it while old clients need it, and remove it to require post-quantum key exchange.

`curves` and `groups` are also ordinary words, so a Caddy `curves` line, a `groups =` line outside an OpenSSL `.cnf` file, or a `curves` list in YAML, JSON or TOML is read only when every name in it is a known group, and a `curves` list in a data file only when the file mentions TLS. A value filled in from a template or variable (`{{ curves }}`, `${CURVES}`, `<%= @groups %>`) is reported once, as unresolved.

An nginx, Apache or HAProxy TLS server (`ssl_certificate`, `listen ... ssl`, `SSLEngine on`, `bind ... ssl`) with no groups set in any scanned file, nor in an OpenSSL `.cnf`, is reported as unresolved where it is defined: it uses the library's defaults, which are post-quantum only from OpenSSL 3.5.

## Limits

- **What a file sets is not what a server negotiates.** Another file, a default or the library version can change it. Use `--tls` to check a running server.
- An include outside the scanned folder, or one matched by a wildcard in a folder name, is not followed.
- Cloud load balancers (AWS, Google Cloud, Azure) set TLS by named policy, not by group list, so their settings are not read.
- OpenSSL's `[group_list]` tuple syntax is read as one flat list.
