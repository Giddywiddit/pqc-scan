# Live servers and access logs

Code says what a program asks for; a running server decides what is negotiated. pqc-scan checks both.

```sh
npx pqc-scan . --tls example.com --tls internal.example:8443
```

`--tls` connects to each server twice. The first handshake offers hybrid post-quantum key exchange (X25519MLKEM768) first, as current browsers do, and reports what the server chose. If it chose hybrid, a second handshake offers only classical groups, to see whether clients without hybrid support still get in. A TLS 1.2 server that answers with RSA key transport (no forward secrecy) or finite-field DHE is reported as vulnerable. It also reports the certificate's key. Each finding names the server as `tls://host:port`. It needs a Node.js built with OpenSSL 3.5 or later. SARIF leaves these findings out, since code scanning alerts must point at a file.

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

Configuration is read like source: the TLS key-exchange groups set for nginx, Apache, HAProxy, OpenSSL, Kubernetes ingress-nginx, Envoy, Traefik, Caddy and Java ([details](../rules/tls/README.md)), following nginx and Apache includes, and the SSH key exchange in `sshd_config` and `ssh_config` ([details](../rules/ssh/README.md)).

Every certificate in use today has a classical key, so `--tls` always reports one and exits with 1. To use it in CI, accept today's findings once with `--write-baseline`, then run with `--baseline`: the check fails only when a server's answer changes.

What this still does not see: TLS terminated somewhere `--tls` cannot reach, cloud load balancers configured by named policy, and settings outside the files read.

## What real clients use

A handshake from pqc-scan describes only its own connection. To see what your users' clients negotiate, log it at the TLS terminator and count it:

```nginx
log_format pq '$remote_addr [$time_local] "$request" $status $ssl_protocol $ssl_cipher $ssl_curve';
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

Any log with the negotiated group as a field of its own works: nginx's text or JSON logs, key=value logs, and `.gz` files. Groups logged as a code (`0x11ec`, as older nginx and OpenSSL write unnamed groups) are named. The counts are of requests, not connections: a connection that carries ten requests counts ten times. A TLS 1.2 or older request with no group (logged by nginx as `-`) is counted, as vulnerable: as RSA key transport or finite-field DHE when the cipher suite is logged (`$ssl_cipher`, OpenSSL or IANA names), and as one or the other when only the protocol is (`$ssl_protocol`). A line that names two groups (for example with `$ssl_curves`, the groups a client offered, logged as separate fields) is not counted and is reported.
