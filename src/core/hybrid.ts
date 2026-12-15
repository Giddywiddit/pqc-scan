import type { LanguageAdapter } from './language.ts';
import type { Finding } from './types.ts';

// The classical half of a hybrid key exchange, told apart from classical-only key exchange as far as one file shows.

// Post-quantum KEMs, and the classical key exchanges that hybrid schemes pair them with (X25519 in X25519MLKEM768 and
// X-Wing, P-256 in SecP256r1MLKEM768).
const POST_QUANTUM_KEM = /ML-KEM|X-Wing|Kyber|HQC|sntrup|McEliece|FrodoKEM/i;
const CLASSICAL_KEY_EXCHANGE = /^(X25519|X448|EC|ECDH(-P-\d+)?|DH)$/;

/**
 * In a code file that also uses a post-quantum KEM, a classical key exchange is likely the other half of a hybrid (as
 * in OpenSSH's and Paramiko's mlkem768x25519-sha256), which is not a risk on its own. It is reported for review, with
 * the reason, instead of as vulnerable. In the same function as the KEM it is almost certainly the hybrid half; in
 * another function it may also be a classical-only path. Whether the two shared secrets are really combined is not
 * checked (that needs data flow), so it stays review either way.
 */
export function markHybridHalves(adapter: LanguageAdapter, findings: Finding[], text: () => string): Finding[] {
  // Config files have their own rule for a classical group listed after a post-quantum one (core/key-exchange.ts).
  if (adapter.config) return findings;
  const kems = findings.filter((item) => item.status === 'observed-resistant' && item.algorithm && POST_QUANTUM_KEM.test(item.algorithm));
  const classical = (item: Finding) => item.status === 'vulnerable' && (item.category === 'key-exchange' || item.category === 'keygen') && !!item.algorithm && CLASSICAL_KEY_EXCHANGE.test(item.algorithm);
  if (kems.length === 0 || !findings.some(classical)) return findings;
  let functions: [number, number][] = [];
  try {
    functions = adapter.functionLines?.(text()) ?? [];
  } catch {
    // A file the function reader cannot parse: each finding gets the "another function" note, which asks for a check.
  }
  // The innermost function around a line, as `first:last`, or undefined outside any function.
  const functionAt = (line: number) => functions.filter(([first, last]) => first <= line && line <= last)
    .sort(([first, last], [otherFirst, otherLast]) => (last - first) - (otherLast - otherFirst))
    .map(([first, last]) => `${first}:${last}`)[0];
  return findings.map((item) => {
    if (!classical(item)) return item;
    const where = functionAt(item.line);
    const partner = where ? kems.find((kem) => functionAt(kem.line) === where) : undefined;
    const note = partner
      ? `In the same function as ${partner.algorithm} (line ${partner.line}), so this is the classical half of a hybrid key exchange, which stays secure while either half holds. Check that the two shared secrets are combined, for example hashed together.`
      : `This file also uses ${kems[0].algorithm} (line ${kems[0].line}), in another function: this may be the classical half of a hybrid key exchange, which stays secure while either half holds, or a classical-only path. Check which.`;
    return { ...item, status: 'needs-review', note };
  });
}
