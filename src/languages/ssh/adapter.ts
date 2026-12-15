import { finding } from '../../core/finding.ts';
import type { LanguageAdapter } from '../../core/language.ts';
import type { Finding, ModuleRules } from '../../core/types.ts';
import { groupFindings, groupTable } from '../../core/key-exchange.ts';

// OpenSSH client and server configuration: the key-exchange methods `KexAlgorithms` allows. See rules/ssh/README.md.
const KEX = /^\s*KexAlgorithms(?:\s*=\s*|\s+)(\S+)/i;

// Markers sent in the key-exchange list that are not key exchanges: extension negotiation (RFC 8308) and OpenSSH's
// strict key exchange (the Terrapin fix). They are skipped rather than reported as unknown.
const MARKERS = /^(ext-info-[cs]|kex-strict-[cs]-v00@openssh\.com)$/i;

const APPENDED_NOTE = "A classical method added to OpenSSH's default list. From OpenSSH 9.0 the defaults start with post-quantum key exchange, so this is a fallback for peers without it; on older OpenSSH it may be what is used.";

function scanSource(text: string, file: string, rules: ModuleRules[]): Finding[] {
  const table = groupTable(rules);
  return text.split(/\r?\n/).flatMap((line, index) => {
    const match = KEX.exec(line.replace(/\s+#.*$/, ''));
    if (!match) return [];
    const value = match[1];
    const names = value.replace(/^[+^-]/, '').split(',').filter((name) => name && !MARKERS.test(name));
    // `-list` removes methods from the defaults. Removing every post-quantum one leaves only classical key exchange.
    if (value.startsWith('-')) {
      return names.filter((name) => table.get(name.toLowerCase())?.status === 'observed-resistant').map((name) => finding(file, index + 1, 'ssh-kex-removed', 'key-exchange', table.get(name.toLowerCase())!.algorithm ?? name, 'needs-review',
        `Removes ${name} from OpenSSH's defaults. Unless another post-quantum method remains, connections fall back to classical key exchange, which a quantum computer could break.`));
    }
    // `+list` appends to the defaults; `^list` puts the methods first, ahead of the defaults.
    const appended = value.startsWith('+');
    return groupFindings(names, table, file, index + 1, { unknown: 'ssh-unknown-kex', fallbackOnly: appended, ...(appended ? { fallbackNote: APPENDED_NOTE } : {}) });
  });
}

export const ssh: LanguageAdapter = {
  id: 'ssh',
  config: true,
  extensions: [],
  // sshd_config, ssh_config, and the files in sshd_config.d/ or ssh_config.d/ they include.
  paths: /(^|\/)sshd?_config$|(^|\/)sshd?_config\.d\/[^/]+$/,
  scanSource,
};
