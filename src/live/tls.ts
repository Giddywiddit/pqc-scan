import { connect as connectTcp, isIP } from 'node:net';
import tls from 'node:tls';
import { finding } from '../core/finding.ts';
import type { Finding, ModuleRules } from '../core/types.ts';
import { groupTable } from '../core/key-exchange.ts';
import { STARTTLS_PROTOCOLS, type StartTlsProtocol, startTls } from './starttls.ts';

// A live check of one TLS server: what it negotiates when offered hybrid post-quantum key exchange, whether it still
// accepts clients that offer only classical key exchange, and its certificate key. Source and config scans say what
// the code asks for; this says what the running server does, as seen by this client.

/** A server to check: TLS from the first byte, or `starttls` first, which asks a plain-text server to switch to TLS. */
export interface Endpoint { host: string; port: number; starttls?: StartTlsProtocol }

// URL schemes and their default ports. A scheme ending in s (smtps, imaps) is TLS from the first byte; the others
// switch to TLS with STARTTLS or the protocol's equivalent.
const IMPLICIT_PORTS: Record<string, number> = { tls: 443, https: 443, smtps: 465, imaps: 993, pop3s: 995, ftps: 990, ldaps: 636 };
const STARTTLS_PORTS: Record<StartTlsProtocol, number> = { smtp: 587, imap: 143, pop3: 110, ftp: 21, postgres: 5432, ldap: 389, xmpp: 5222 };
const ALIASES: Record<string, StartTlsProtocol> = { postgresql: 'postgres', submission: 'smtp' };

/**
 * `host`, `host:port`, `[::1]:8443`, `https://host/path`, or a URL whose scheme names a protocol that starts in plain
 * text and switches to TLS: `smtp://mail.example.com` (port 587), `imap://`, `pop3://`, `ftp://`, `postgres://`,
 * `ldap://` and `xmpp://`. Without a scheme the port defaults to 443.
 */
export function parseEndpoint(input: string): Endpoint {
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `tls://${input}`);
  } catch {
    throw new Error(`--tls ${input}: not a host name, host:port or URL.`);
  }
  if (!url.hostname) throw new Error(`--tls ${input}: no host name.`);
  const scheme = url.protocol.slice(0, -1).toLowerCase();
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const port = url.port ? Number(url.port) : undefined;
  const starttls = ALIASES[scheme] ?? (STARTTLS_PROTOCOLS as readonly string[]).find((name) => name === scheme) as StartTlsProtocol | undefined;
  if (starttls) return { host, port: port ?? STARTTLS_PORTS[starttls], starttls };
  if (scheme === 'mysql') throw new Error(`--tls ${input}: MySQL's switch to TLS is not supported. Check the server's TLS settings by hand.`);
  return { host, port: port ?? IMPLICIT_PORTS[scheme] ?? 443 };
}

/** How an endpoint is named in findings, as the `file`: `tls://host:port`, or `smtp://host:port` for STARTTLS. */
export const endpointName = ({ host, port, starttls }: Endpoint) => `${starttls ?? 'tls'}://${host.includes(':') ? `[${host}]` : host}:${port}`;

// Groups offered: hybrid first, as browsers do, then the common classical ones so any TLS 1.3 server can answer.
const POST_QUANTUM = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'];
const HYBRID_OFFER = [...POST_QUANTUM, 'X25519', 'P-256', 'P-384'].join(':');
const CLASSICAL_OFFER = 'X25519:P-256:P-384:P-521';

/** Whether this Node.js can offer hybrid key exchange: it needs OpenSSL 3.5 or later. */
export function canOfferHybrid(): boolean {
  try {
    tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768' });
    return true;
  } catch {
    return false;
  }
}

// `type` is what Node.js says of the key exchange: ECDH (a named group), DH (finite-field DHE, unnamed), or nothing,
// when TLS 1.2 sends the session key encrypted with the certificate's RSA key (no ephemeral key at all).
interface Handshake { group: string; type?: string; size?: number; protocol: string; key?: import('node:crypto').KeyObject }

/** A plain connection that has been switched to TLS-ready with STARTTLS (or the protocol's equivalent). */
function plainThenStartTls(endpoint: Endpoint, timeoutMs: number): Promise<import('node:net').Socket> {
  return new Promise((resolve, reject) => {
    const plain = connectTcp({ host: endpoint.host, port: endpoint.port });
    plain.setTimeout(timeoutMs, () => plain.destroy(new Error(`no answer within ${timeoutMs / 1000} s`)));
    plain.once('error', reject);
    plain.once('connect', () => {
      startTls(endpoint.starttls!, plain, endpoint.host).then(() => {
        plain.off('error', reject);
        plain.setTimeout(0);
        resolve(plain);
      }, (error: unknown) => {
        plain.destroy();
        // Marked, so the report says the switch to TLS failed rather than the TLS handshake.
        reject(Object.assign(error instanceof Error ? error : new Error(String(error)), { starttls: true }));
      });
    });
  });
}

async function handshake(endpoint: Endpoint, groups: string, timeoutMs: number): Promise<Handshake> {
  const plain = endpoint.starttls ? await plainThenStartTls(endpoint, timeoutMs) : undefined;
  return new Promise((resolve, reject) => {
    // The certificate is read, not trusted: an inventory must also cover internal servers with private CAs.
    const socket = tls.connect({ ...(plain ? { socket: plain } : { host: endpoint.host, port: endpoint.port }), servername: isIP(endpoint.host) ? undefined : endpoint.host, ecdhCurve: groups, rejectUnauthorized: false, minVersion: 'TLSv1.2' });
    socket.setTimeout(timeoutMs, () => socket.destroy(new Error(`no answer within ${timeoutMs / 1000} s`)));
    socket.once('secureConnect', () => {
      const info = socket.getEphemeralKeyInfo() as { name?: string; type?: string; size?: number };
      resolve({ group: info.name ?? '', type: info.type, size: info.size, protocol: socket.getProtocol() ?? '', key: socket.getPeerX509Certificate()?.publicKey });
      socket.end();
    });
    socket.on('error', (error) => {
      plain?.destroy();
      reject(error);
    });
  });
}

/** A connection error in a few words. Connecting to `localhost` tries IPv6 and IPv4, giving an AggregateError with no message. */
function reason(error: unknown): string {
  const first = error instanceof AggregateError ? error.errors[0] : error;
  const { code, message } = (first ?? {}) as { code?: string; message?: string };
  return code ?? message ?? String(error);
}

const OPENSSL_CURVES: Record<string, string> = { prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521' };

/** The certificate's key as the rules name algorithms (`RSA`, `ECDSA-P-256`, `Ed25519`, `ML-DSA-65`). */
function certificateAlgorithm(key: import('node:crypto').KeyObject): { algorithm: string; detail: string; resistant: boolean } {
  const type = key.asymmetricKeyType ?? 'unknown';
  const details = key.asymmetricKeyDetails ?? {};
  if (type === 'rsa' || type === 'rsa-pss') return { algorithm: type === 'rsa' ? 'RSA' : 'RSA-PSS', detail: `${details.modulusLength}-bit`, resistant: false };
  if (type === 'ec') return { algorithm: `ECDSA-${OPENSSL_CURVES[details.namedCurve!] ?? details.namedCurve}`, detail: '', resistant: false };
  if (type === 'ed25519' || type === 'ed448') return { algorithm: type === 'ed25519' ? 'Ed25519' : 'Ed448', detail: '', resistant: false };
  if (type.startsWith('ml-dsa')) return { algorithm: type.toUpperCase(), detail: '', resistant: true };
  return { algorithm: type, detail: '', resistant: false };
}

/** The findings for one server, all with `file` set to `tls://host:port` and line 1. */
export async function probeTls(endpoint: Endpoint, rules: ModuleRules[], timeoutMs = 10_000): Promise<Finding[]> {
  const name = endpointName(endpoint);
  const table = groupTable(rules.filter((group) => group.language === 'tls'));
  let offered: Handshake;
  try {
    offered = await handshake(endpoint, HYBRID_OFFER, timeoutMs);
  } catch (error) {
    if ((error as { starttls?: boolean }).starttls) {
      return [finding(name, 1, 'tls-handshake-failed', 'key-exchange', null, 'unresolved', `Could not switch to TLS over ${endpoint.starttls!.toUpperCase()}: ${reason(error)}. Check the host and port, and that the server offers TLS.`)];
    }
    const how = endpoint.starttls ? `, after asking it to switch to TLS over ${endpoint.starttls.toUpperCase()}` : '';
    return [finding(name, 1, 'tls-handshake-failed', 'key-exchange', null, 'unresolved', `Could not complete a TLS handshake${how} (${reason(error)}). Check the host and port, and that it speaks TLS 1.2 or later.`)];
  }
  // Node.js before 24 names classical groups but returns nothing for post-quantum ones. An unnamed TLS 1.3 group is
  // therefore post-quantum; find which by offering them one at a time.
  let identified = '';
  if (!offered.group && offered.protocol === 'TLSv1.3') {
    for (const group of POST_QUANTUM) {
      if (await handshake(endpoint, group, timeoutMs).then(() => true, () => false)) {
        offered.group = group;
        identified = ' This Node.js does not name post-quantum groups, so it was found by offering them one at a time.';
        break;
      }
    }
  }
  const findings: Finding[] = [];
  const rule = table.get(offered.group.toLowerCase());
  if (!offered.group && offered.protocol !== 'TLSv1.3' && offered.type !== 'ECDH') {
    // TLS 1.2 without a named group: finite-field DHE, or RSA key transport, where there is no key exchange at all.
    findings.push(offered.type === 'DH'
      ? finding(name, 1, 'tls-dhe', 'key-exchange', 'DH', 'vulnerable', `Negotiated finite-field Diffie-Hellman (DHE${offered.size ? `, ${offered.size}-bit` : ''}) over ${offered.protocol}, although this client offered X25519MLKEM768 first. The server only spoke TLS 1.2, which has no hybrid key exchange. A quantum computer could work out the session key, so recorded traffic could be decrypted later.`)
      : finding(name, 1, 'tls-rsa-key-transport', 'key-exchange', 'RSA', 'vulnerable', `Negotiated RSA key transport over ${offered.protocol}: the session key is sent encrypted with the certificate's RSA key, with no forward secrecy. Anyone who later gets that key, by a quantum computer or a leak, can decrypt every recorded session. Turn on ECDHE and TLS 1.3, then hybrid key exchange.`));
  } else if (!rule) {
    findings.push(finding(name, 1, 'tls-handshake-group', 'key-exchange', null, 'unresolved', `Negotiated the key-exchange group "${offered.group}" over ${offered.protocol}, which pqc-scan does not know. Check it by hand.`));
  } else if (rule.status === 'observed-resistant') {
    findings.push(finding(name, 1, rule.id, 'key-exchange', rule.algorithm ?? null, 'observed-resistant', `Negotiated over ${offered.protocol} by this client, which offered hybrid first. ${rule.note ?? ''}${identified}`.trim()));
    // A server that prefers hybrid may still accept clients that cannot offer it; their traffic is not protected.
    try {
      const classical = await handshake(endpoint, CLASSICAL_OFFER, timeoutMs);
      const fallback = table.get(classical.group.toLowerCase());
      findings.push(finding(name, 1, 'tls-classical-accepted', 'key-exchange', fallback?.algorithm ?? classical.group, 'needs-review',
        `A client offering only classical key exchange still connects, with ${classical.group}. Traffic from clients without hybrid support could be decrypted later by a quantum computer. Require hybrid key exchange once those clients no longer need to connect.`));
    } catch {
      // Refused: the server requires hybrid key exchange. Nothing more to report.
    }
  } else {
    const why = offered.protocol === 'TLSv1.2' ? 'The server only spoke TLS 1.2, which has no hybrid key exchange.' : 'The server does not support hybrid key exchange, or prefers classical.';
    findings.push(finding(name, 1, rule.id, 'key-exchange', rule.algorithm ?? null, rule.status ?? 'unresolved', `Negotiated over ${offered.protocol}, although this client offered X25519MLKEM768 first. ${why} Recorded traffic could be decrypted later by a quantum computer.`));
  }
  if (offered.key) {
    const { algorithm, detail, resistant } = certificateAlgorithm(offered.key);
    findings.push(finding(name, 1, 'tls-certificate-key', 'signature', algorithm, resistant ? 'observed-resistant' : 'vulnerable', resistant
      ? 'The server certificate uses a post-quantum signature.'
      : `The server certificate key${detail ? ` (${detail})` : ''}. A quantum computer could forge signatures with it. Unlike key exchange, recorded traffic is not at risk: it matters once a quantum computer exists, so plan it after key exchange.`));
  }
  return findings;
}
