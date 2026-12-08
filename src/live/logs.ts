import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import { createGunzip } from 'node:zlib';
import { finding } from '../core/finding.ts';
import type { Finding, ModuleRules, Rule } from '../core/types.ts';
import { groupTable } from '../languages/tls/adapter.ts';

// Counts the key exchange real clients negotiated, from a TLS terminator's access log: nginx with $ssl_curve in its
// log_format, or any log with the negotiated group as a field of its own. A handshake check (--tls) describes one
// client's connection; this describes every request that reached the server.

// TLS group code points (IANA "TLS Supported Groups"). nginx logs a group its OpenSSL cannot name as 0x and its code.
const CODE_POINTS: Record<string, string> = {
  '0x0017': 'secp256r1', '0x0018': 'secp384r1', '0x0019': 'secp521r1', '0x001d': 'X25519', '0x001e': 'X448',
  '0x0100': 'ffdhe2048', '0x0101': 'ffdhe3072', '0x0102': 'ffdhe4096', '0x0103': 'ffdhe6144', '0x0104': 'ffdhe8192',
  '0x0200': 'MLKEM512', '0x0201': 'MLKEM768', '0x0202': 'MLKEM1024',
  '0x11eb': 'SecP256r1MLKEM768', '0x11ec': 'X25519MLKEM768', '0x11ed': 'SecP384r1MLKEM1024',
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

const percent = (count: number, total: number) => `${Math.round((count / total) * 1000) / 10}%`;

/** The findings for one log file, named `log://<path as given>`, each on the line where that group first appears. */
export async function readTlsLog(path: string, rules: ModuleRules[]): Promise<Finding[]> {
  const name = `log://${path}`;
  const table = groupTable(rules.filter((group) => group.language === 'tls'));
  const counts = new Map<string, { rule: Rule; count: number; first: number }>();
  let lines = 0;
  let ambiguous = 0;
  let firstAmbiguous = 0;
  const stream = createReadStream(path);
  const input = path.endsWith('.gz') ? stream.pipe(createGunzip()) : stream;
  try {
    for await (const line of createInterface({ input, crlfDelay: Infinity })) {
      lines++;
      const groups = groupIn(line, table);
      if (groups.length > 1) {
        ambiguous++;
        firstAmbiguous ||= lines;
      } else if (groups.length === 1) {
        const entry = counts.get(groups[0].id) ?? { rule: groups[0], count: 0, first: lines };
        entry.count++;
        counts.set(groups[0].id, entry);
      }
    }
  } catch (error) {
    return [finding(name, 1, 'tls-log-unreadable', 'key-exchange', null, 'unresolved', `Could not read this log (${error instanceof Error ? error.message : String(error)}).`)];
  }
  const total = [...counts.values()].reduce((sum, entry) => sum + entry.count, 0);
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
  if (ambiguous > 0) {
    findings.push(finding(name, firstAmbiguous, 'tls-log-ambiguous', 'key-exchange', null, 'unresolved',
      `${ambiguous} line(s) name more than one key-exchange group, so which one was used is not known; they are not counted. Log $ssl_curve (the group used) as its own field.`));
  }
  return findings;
}
