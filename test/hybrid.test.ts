import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { loadRules } from '../src/core/rules.ts';
import { loadLanguages, scan } from '../src/core/scan.ts';

beforeAll(() => loadLanguages());

/** The findings for one file, as `line algorithm status`, with the start of the note of reviewed ones. */
const scanned = (file: string, text: string) => {
  const dir = mkdtempSync(join(tmpdir(), 'pqc-hybrid-'));
  writeFileSync(join(dir, file), text);
  return scan(dir, loadRules()).map((item) => `${item.line} ${item.algorithm} ${item.status}${item.status === 'needs-review' ? `: ${item.note!.split(',')[0]}` : ''}`);
};

describe('the classical half of a hybrid key exchange', () => {
  it('is review, not vulnerable, beside a post-quantum KEM: firmly in the same function, less so in another', () => {
    expect(scanned('kex.py', [
      'from cryptography.hazmat.primitives.asymmetric import mlkem, x25519',
      'def hybrid():',
      '    pq = mlkem.MLKEM768PrivateKey.generate()',
      '    ec = x25519.X25519PrivateKey.generate()',
      'def classical_only():',
      '    return x25519.X25519PrivateKey.generate()',
      '',
    ].join('\n'))).toEqual([
      '3 ML-KEM-768 observed-resistant',
      '4 X25519 needs-review: In the same function as ML-KEM-768 (line 3)',
      '6 X25519 needs-review: This file also uses ML-KEM-768 (line 3)',
    ]);
  });

  it('works in every language that reads functions', () => {
    expect(scanned('kex.c', 'void kex(void) {\n  OQS_KEM_new(OQS_KEM_alg_ml_kem_768);\n  EVP_PKEY_Q_keygen(NULL, NULL, "X25519");\n}\n')).toEqual([
      '2 ML-KEM-768 observed-resistant',
      '3 X25519 needs-review: In the same function as ML-KEM-768 (line 2)',
    ]);
    expect(scanned('kex.ts', [
      "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';",
      "import { generateKeyPairSync } from 'node:crypto';",
      'export const keys = () => [ml_kem768.keygen(), generateKeyPairSync(\'x25519\')];',
      '',
    ].join('\n'))).toEqual(['3 ML-KEM-768 observed-resistant', '3 X25519 needs-review: In the same function as ML-KEM-768 (line 3)']);
    expect(scanned('kex.go', 'package kex\nimport ("crypto/ecdh"; "crypto/mlkem"; "crypto/rand")\nfunc Keys() {\n\tmlkem.GenerateKey768()\n\tecdh.X25519().GenerateKey(rand.Reader)\n}\n')
      .filter((line) => !line.includes('CSPRNG'))).toEqual(['4 ML-KEM-768 observed-resistant', '5 X25519 needs-review: In the same function as ML-KEM-768 (line 4)']);
    expect(scanned('kex.rs', 'fn keys() {\n    let pq = ml_kem::MlKem768::generate(&mut rng);\n    let ec = x25519_dalek::EphemeralSecret::random();\n}\n')).toEqual([
      '2 ML-KEM-768 observed-resistant',
      '3 X25519 needs-review: In the same function as ML-KEM-768 (line 2)',
    ]);
  });

  it('stays vulnerable without a post-quantum KEM in the file, and leaves signatures and config files alone', () => {
    expect(scanned('kex.py', 'from cryptography.hazmat.primitives.asymmetric import x25519\nx25519.X25519PrivateKey.generate()\n')).toEqual(['2 X25519 vulnerable']);
    expect(scanned('sign.py', 'from cryptography.hazmat.primitives.asymmetric import mlkem, ed25519\nmlkem.MLKEM768PrivateKey.generate()\ned25519.Ed25519PrivateKey.generate()\n'))
      .toEqual(['2 ML-KEM-768 observed-resistant', '3 Ed25519 vulnerable']);
    // In config, a classical group listed after a post-quantum one has its own rule (a fallback); one listed alone does not.
    expect(scanned('nginx.conf', 'ssl_ecdh_curve X25519MLKEM768;\nssl_ecdh_curve X25519;\n')).toEqual(['1 X25519MLKEM768 observed-resistant', '2 X25519 vulnerable']);
  });
});
