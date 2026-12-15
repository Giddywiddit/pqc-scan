import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import { createGunzip } from 'node:zlib';
import { finding } from '../core/finding.ts';
import type { Finding, ModuleRules, Rule } from '../core/types.ts';
import { groupTable } from '../core/key-exchange.ts';

// Counts the key exchange real clients negotiated, from a TLS terminator's access log: nginx with $ssl_curve in its
// log_format, or any log with the negotiated group as a field of its own. A handshake check (--tls) describes one
// client's connection; this describes every request that reached the server.

// TLS group code points (IANA "TLS Supported Groups"). nginx logs a group its OpenSSL cannot name as 0x and its code.
const CODE_POINTS: Record<string, string> = {
  '0x0017': 'secp256r1', '0x0018': 'secp384r1', '0x0019': 'secp521r1', '0x001d': 'X25519', '0x001e': 'X448',
  '0x0100': 'ffdhe2048', '0x0101': 'ffdhe3072', '0x0102': 'ffdhe4096', '0x0103': 'ffdhe6144', '0x0104': 'ffdhe8192',
  '0x0200': 'MLKEM512', '0x0201': 'MLKEM768', '0x0202': 'MLKEM1024',
  '0x0029': 'curveSM2', '0x11e9': 'SecP256r1MLKEM512', '0x11ea': 'MLKEM512X25519',
  '0x11eb': 'SecP256r1MLKEM768', '0x11ec': 'X25519MLKEM768', '0x11ed': 'SecP384r1MLKEM1024', '0x11ee': 'curveSM2MLKEM768', '0x11ef': 'MLKEM1024X448',
  '0x6399': 'X25519Kyber768Draft00', '0x639a': 'SecP256r1Kyber768Draft00',
};

// A field is what lies between spaces, quotes, commas, brackets, braces and `=`, so `"ssl_curve":"X25519"` (JSON) and
// `curve=X25519` (key=value) work. A colon-separated list (`X25519:prime256v1`, nginx's $ssl_curves: what the client
// offered, not what it got) is one field that is not a group name, so it is not counted.
const SEPARATORS = /[\s"',{}[\]=]+/;

/** How a log line names a group, as the rule it matches. Only rules for one named algorithm count, not DEFAULT or auto. */
function groupIn(line: string, table: Map<string, Rule>): Rule[] {
  const found = new Map<string, Rule>();
  for (const field of line.split(SEPARATORS)) {
    if (!field) continue;
    const name = CODE_POINTS[field.toLowerCase()] ?? field;
    const rule = table.get(name.toLowerCase());
    if (rule?.algorithm) found.set(rule.id, rule);
  }
  return [...found.values()];
}

// The protocol as nginx's $ssl_protocol logs it. A TLS 1.2 or older request with no group used RSA key transport or
// finite-field DHE ($ssl_curve is empty for both), which is counted, not dropped: those are the weakest connections.
const OLD_TLS = /^TLSv1(\.[012])?$/;

// The key exchange a TLS 1.2 cipher suite names, in OpenSSL's names ($ssl_cipher: `DHE-RSA-AES128-GCM-SHA256`,
// `AES128-GCM-SHA256` with no prefix for RSA key transport) or IANA's (`TLS_RSA_WITH_AES_128_GCM_SHA256`).
type Ungrouped = 'rsa' | 'dhe' | 'ecdhe' | 'unknown';
const CIPHERS: [RegExp, Ungrouped][] = [
  [/^(?:(?:DHE|EDH)-[A-Z0-9-]+|TLS_DHE_\w+)$/, 'dhe'],
  [/^(?:ECDHE-[A-Z0-9-]+|TLS_ECDHE_\w+)$/, 'ecdhe'],
  [/^(?:(?:AES|DES|CAMELLIA|ARIA|SEED|IDEA|RC4|NULL)[A-Z0-9]*(?:-[A-Z0-9]+)+|TLS_RSA_WITH_\w+)$/, 'rsa'],
];

/** The key exchange of a request that names no group: from its cipher suite, if logged and TLS 1.2 or older. */
function ungroupedKind(fields: string[]): Ungrouped | undefined {
  for (const field of fields) {
    const kind = CIPHERS.find(([pattern]) => pattern.test(field))?.[1];
    if (kind) return kind;
  }
  return fields.some((field) => OLD_TLS.test(field)) ? 'unknown' : undefined;
}

const UNGROUPED: Record<Ungrouped, { ruleId: string; algorithm: string | null; text: string }> = {
  rsa: { ruleId: 'tls-log-rsa-key-transport', algorithm: 'RSA', text: 'used RSA key transport, which has no forward secrecy: anyone who later gets the server\'s RSA key, by a quantum computer or a leak, can decrypt every recorded session' },
  dhe: { ruleId: 'tls-log-dhe', algorithm: 'DH', text: 'used finite-field Diffie-Hellman (DHE), which a quantum computer could break, so their recorded traffic could be decrypted later' },
  ecdhe: { ruleId: 'tls-log-ecdhe', algorithm: 'ECDH', text: 'used elliptic-curve Diffie-Hellman with a group the log does not name, which a quantum computer could break' },
  unknown: { ruleId: 'tls-log-no-group', algorithm: null, text: 'used TLS 1.2 or older with no elliptic-curve group: RSA key transport, which has no forward secrecy, or finite-field Diffie-Hellman. Log $ssl_cipher to tell which. A quantum computer could decrypt that recorded traffic' },
};

const percent = (count: number, total: number) => `${Math.round((count / total) * 1000) / 10}%`;

/** The findings for one log file, named `log://<path as given>`, each on the line where that group first appears. */
export async function readTlsLog(path: string, rules: ModuleRules[]): Promise<Finding[]> {
  const name = `log://${path}`;
  const table = groupTable(rules.filter((group) => group.language === 'tls'));
  const counts = new Map<string, { rule: Rule; count: number; first: number }>();
  let lines = 0;
  let ambiguous = 0;
  let firstAmbiguous = 0;
  const ungrouped = new Map<Ungrouped, { count: number; first: number }>();
  const stream = createReadStream(path);
  const input = path.endsWith('.gz') ? stream.pipe(createGunzip()) : stream;
  try {
    for await (const line of createInterface({ input, crlfDelay: Infinity })) {
      lines++;
      const groups = groupIn(line, table);
      if (groups.length > 1) {
        ambiguous++;
        firstAmbiguous ||= lines;
      } else if (groups.length === 0) {
        const kind = ungroupedKind(line.split(SEPARATORS));
        if (kind) {
          const entry = ungrouped.get(kind) ?? { count: 0, first: lines };
          entry.count++;
          ungrouped.set(kind, entry);
        }
      } else {
        const entry = counts.get(groups[0].id) ?? { rule: groups[0], count: 0, first: lines };
        entry.count++;
        counts.set(groups[0].id, entry);
      }
    }
  } catch (error) {
    return [finding(name, 1, 'tls-log-unreadable', 'key-exchange', null, 'unresolved', `Could not read this log (${error instanceof Error ? error.message : String(error)}).`)];
  }
  const total = [...counts.values(), ...ungrouped.values()].reduce((sum, entry) => sum + entry.count, 0);
  const findings: Finding[] = [];
  if (total === 0) {
    findings.push(finding(name, 1, 'tls-log-no-groups', 'key-exchange', null, 'unresolved',
      `None of its ${lines} line(s) names a key-exchange group. For nginx, add $ssl_curve to the log_format of the TLS server and check again.`));
  }
  for (const { rule, count, first } of [...counts.values()].sort((left, right) => right.count - left.count)) {
    const share = `${count} of ${total} TLS request(s) (${percent(count, total)}) used this.`;
    const why = rule.status === 'observed-resistant' ? rule.note ?? '' : rule.status === 'vulnerable'
      ? 'Those clients did not use post-quantum key exchange: their recorded traffic could be decrypted later by a quantum computer.'
      : rule.note ?? '';
    findings.push(finding(name, first, rule.id, 'key-exchange', rule.algorithm ?? null, rule.status ?? 'unresolved', `${share} ${why}`.trim()));
  }
  for (const [kind, { count, first }] of [...ungrouped].sort(([, left], [, right]) => right.count - left.count)) {
    const { ruleId, algorithm, text } = UNGROUPED[kind];
    findings.push(finding(name, first, ruleId, 'key-exchange', algorithm, 'vulnerable', `${count} of ${total} TLS request(s) (${percent(count, total)}) ${text}. Turn on TLS 1.3 and hybrid key exchange.`));
  }
  if (ambiguous > 0) {
    findings.push(finding(name, firstAmbiguous, 'tls-log-ambiguous', 'key-exchange', null, 'unresolved',
      `${ambiguous} line(s) name more than one key-exchange group, so which one was used is not known; they are not counted. Log $ssl_curve (the group used) as its own field.`));
  }
  return findings;
}
