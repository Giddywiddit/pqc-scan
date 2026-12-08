import { finding } from './finding.ts';
import type { Finding, ModuleRules, Rule } from './types.ts';

// Key-exchange option lists, shared by everything that reads them: TLS groups in config files (languages/tls), SSH
// key-exchange methods (languages/ssh), and what a live server negotiated or a log recorded (live/). Each looks names up
// in a table built from its rules folder.

const FALLBACK_NOTE = 'A classical fallback after a post-quantum option: clients without post-quantum support still connect with it, and that traffic could be decrypted later by a quantum computer. Remove it to require post-quantum key exchange once old clients no longer need it.';

/**
 * The group names in a list such as `X25519MLKEM768:X25519`, `"x25519, P-256"` or `[X25519, P-256]`. OpenSSL's
 * prefixes are dropped: `?` (ignore if unknown) and `*` (send a key share). A `-` prefix removes a group, so it is skipped.
 */
export function groupNames(list: string): string[] {
  return list.replace(/["'[\]]/g, '').split(/[:,/\s]+/).map((name) => name.replace(/^[?*]+/, '')).filter((name) => name && !name.startsWith('-'));
}

/** Every group name in the rules, lower-cased, with the rule it belongs to. */
export function groupTable(rules: ModuleRules[]): Map<string, Rule> {
  return new Map(rules.flatMap((group) => group.rules.flatMap((rule) => (rule.names ?? []).map((name) => [name.toLowerCase(), rule] as const))));
}

/** How `groupFindings` treats a list, where it differs from a TLS group list. */
export interface ListOptions {
  /** The rule id for options not in the table. */
  unknown?: string;
  /** Every classical option counts as a fallback, as for options added to a default list that is already post-quantum. */
  fallbackOnly?: boolean;
  /** The note for a classical fallback. */
  fallbackNote?: string;
}

/**
 * The findings for one list of key-exchange options: one per distinct option, with classical options after a
 * post-quantum one as review (a fallback).
 */
export function groupFindings(names: string[], table: Map<string, Rule>, file: string, line: number, { unknown = 'tls-unknown-group', fallbackOnly = false, fallbackNote = FALLBACK_NOTE }: ListOptions = {}): Finding[] {
  const rules = names.map((name) => table.get(name.toLowerCase()));
  const hybrid = fallbackOnly || rules.some((rule) => rule?.status === 'observed-resistant');
  const seen = new Set<string>();
  return names.flatMap((name, index) => {
    const rule = rules[index];
    const id = rule?.id ?? `${unknown}:${name.toLowerCase()}`;
    if (seen.has(id)) return [];
    seen.add(id);
    if (!rule) return [finding(file, line, unknown, 'key-exchange', null, 'unresolved', `Unknown key-exchange option "${name}". Check it by hand.`)];
    if (hybrid && rule.status === 'vulnerable') return [finding(file, line, rule.id, rule.category, rule.algorithm ?? null, 'needs-review', fallbackNote)];
    return [finding(file, line, rule.id, rule.category, rule.algorithm ?? null, rule.status ?? 'unresolved', rule.note)];
  });
}
