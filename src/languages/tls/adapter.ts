import { finding } from '../../core/finding.ts';
import type { LanguageAdapter } from '../../core/language.ts';
import type { Finding, ModuleRules, Rule } from '../../core/types.ts';

// Server configuration files: the TLS key-exchange groups they set. Each directive is one line; the group list is
// captured, split and looked up in rules/tls/. See rules/tls/README.md for what is read.
const DIRECTIVES: RegExp[] = [
  /^\s*ssl_ecdh_curve\s+([^;#]+)/i, // nginx
  /^\s*(?:(?:proxy|grpc|uwsgi)_)?ssl_conf_command\s+(?:groups|curves)\s+([^;#]+)/i, // nginx, via OpenSSL
  /^\s*SSLOpenSSLConfCmd\s+(?:groups|curves)\s+([^#]+)/i, // Apache httpd
  /^\s*ssl-default-(?:bind|server)-curves\s+(\S+)/i, // HAProxy global
  /^\s*(?:bind|server|default-server)\s.*?\scurves\s+(\S+)/i, // HAProxy bind or server option
  /^\s*(?:groups|curves)\s*=\s*([^#]+)/i, // openssl.cnf
];

const FALLBACK_NOTE = 'A classical fallback after a hybrid group: clients without hybrid support still connect with it, and that traffic could be decrypted later by a quantum computer. Remove it to require hybrid key exchange once old clients no longer need it.';

/**
 * The group names in a list such as `X25519MLKEM768:X25519` or `"x25519, P-256"`. OpenSSL's prefixes are dropped: `?`
 * (ignore if unknown) and `*` (send a key share). A `-` prefix removes a group, so it is skipped.
 */
export function groupNames(list: string): string[] {
  return list.replace(/["']/g, '').split(/[:,/\s]+/).map((name) => name.replace(/^[?*]+/, '')).filter((name) => name && !name.startsWith('-'));
}

/** Every group name in the rules, lower-cased, with the rule it belongs to. */
export function groupTable(rules: ModuleRules[]): Map<string, Rule> {
  return new Map(rules.flatMap((group) => group.rules.flatMap((rule) => (rule.names ?? []).map((name) => [name.toLowerCase(), rule] as const))));
}

/** The findings for one group list: one per distinct group, with classical fallbacks after a hybrid group as review. */
export function groupFindings(names: string[], table: Map<string, Rule>, file: string, line: number): Finding[] {
  const rules = names.map((name) => table.get(name.toLowerCase()));
  const hybrid = rules.some((rule) => rule?.status === 'observed-resistant');
  const seen = new Set<string>();
  return names.flatMap((name, index) => {
    const rule = rules[index];
    const id = rule?.id ?? `tls-unknown-group:${name.toLowerCase()}`;
    if (seen.has(id)) return [];
    seen.add(id);
    if (!rule) return [finding(file, line, 'tls-unknown-group', 'key-exchange', null, 'unresolved', `Unknown key-exchange group "${name}". Check it by hand.`)];
    if (hybrid && rule.status === 'vulnerable') return [finding(file, line, rule.id, rule.category, rule.algorithm ?? null, 'needs-review', FALLBACK_NOTE)];
    return [finding(file, line, rule.id, rule.category, rule.algorithm ?? null, rule.status ?? 'unresolved', rule.note)];
  });
}

export const tls: LanguageAdapter = {
  id: 'tls',
  extensions: ['.conf', '.cnf', '.cfg'],
  scanSource(text: string, file: string, rules: ModuleRules[]): Finding[] {
    const table = groupTable(rules);
    return text.split('\n').flatMap((line, index) => {
      for (const directive of DIRECTIVES) {
        const match = directive.exec(line);
        if (match) return groupFindings(groupNames(match[1]), table, file, index + 1);
      }
      return [];
    });
  },
};
