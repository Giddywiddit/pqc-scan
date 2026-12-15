import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { loadRules } from '../src/core/rules.ts';
import { readTlsLog } from '../src/live/logs.ts';

const root = fileURLToPath(new URL('..', import.meta.url));
const cli = (...args: string[]) => spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { cwd: root, encoding: 'utf8' });
const rules = loadRules();
const log = (name: string, text: string | Buffer) => {
  const file = join(mkdtempSync(join(tmpdir(), 'pqc-log-')), name);
  writeFileSync(file, text);
  return file;
};
const summary = async (file: string) => (await readTlsLog(file, rules)).map((item) => `${item.line} ${item.ruleId} ${item.algorithm} ${item.status}`);

// nginx: log_format pq '$remote_addr - [$time_local] "$request" $status $ssl_protocol $ssl_curve';
const nginx = [
  '203.0.113.5 - [08/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 TLSv1.3 X25519MLKEM768',
  '203.0.113.6 - [08/Dec/2026:10:00:01 +0000] "GET /a HTTP/1.1" 200 TLSv1.3 X25519',
  '203.0.113.5 - [08/Dec/2026:10:00:02 +0000] "GET /b HTTP/2.0" 200 TLSv1.3 X25519MLKEM768',
  '203.0.113.7 - [08/Dec/2026:10:00:03 +0000] "GET /c HTTP/1.1" 200 TLSv1.2 prime256v1',
  '203.0.113.8 - [08/Dec/2026:10:00:04 +0000] "GET /X25519 HTTP/1.1" 301 - -',
  '203.0.113.5 - [08/Dec/2026:10:00:05 +0000] "GET /d HTTP/2.0" 200 TLSv1.3 0x11ec',
].join('\n');

describe('--tls-log', () => {
  it('counts the group each request used, most used first, on the line it first appears', async () => {
    const file = log('access.log', `${nginx}\n`);
    expect(await summary(file)).toEqual([
      '1 tls-x25519mlkem768 X25519MLKEM768 observed-resistant',
      '2 tls-x25519 X25519 vulnerable',
      '4 tls-p256 ECDH-P-256 vulnerable',
    ]);
    const [hybrid, classical] = await readTlsLog(file, rules);
    expect(hybrid.file).toBe(`log://${file}`);
    expect(hybrid.note).toMatch(/^3 of 5 TLS request\(s\) \(60%\) used this\./);
    expect(classical.note).toMatch(/^1 of 5 TLS request\(s\) \(20%\) used this\. Those clients did not use post-quantum key exchange/);
  });

  it('reads JSON and key=value logs, gzip files and Windows line endings', async () => {
    const json = '{"time":"2026-12-08T10:00:00Z","ssl_protocol":"TLSv1.3","ssl_curve":"X25519MLKEM768"}\n{"ssl_curve":"x25519"}\n';
    expect(await summary(log('access.json', json))).toEqual(['1 tls-x25519mlkem768 X25519MLKEM768 observed-resistant', '2 tls-x25519 X25519 vulnerable']);
    expect(await summary(log('access.log', 'ts=1 curve=secp384r1 status=200\r\nts=2 curve=SecP256r1MLKEM768\r\n'))).toEqual(['1 tls-p384 ECDH-P-384 vulnerable', '2 tls-secp256r1mlkem768 SecP256r1MLKEM768 observed-resistant']);
    expect(await summary(log('access.log.1.gz', gzipSync(nginx)))).toHaveLength(3);
  });

  it('does not count the list of groups a client offered ($ssl_curves), and reports lines naming two groups', async () => {
    const text = 'TLSv1.3 X25519MLKEM768 X25519MLKEM768:X25519:prime256v1\nTLSv1.3 X25519 prime256v1\n';
    expect(await summary(log('access.log', text))).toEqual(['1 tls-x25519mlkem768 X25519MLKEM768 observed-resistant', '2 tls-log-ambiguous null unresolved']);
  });

  it('counts TLS 1.2 requests with no elliptic-curve group (RSA key transport or DHE) as vulnerable, in the total', async () => {
    const text = 'TLSv1.3 X25519MLKEM768\nTLSv1.2 -\nTLSv1.2 ""\nHTTP/1.1 -\n';
    const findings = await readTlsLog(log('access.log', text), rules);
    expect(findings.map((item) => `${item.line} ${item.ruleId} ${item.status}`)).toEqual(['1 tls-x25519mlkem768 observed-resistant', '2 tls-log-no-group vulnerable']);
    expect(findings[0].note).toMatch(/^1 of 3 TLS request/);
    expect(findings[1].note).toMatch(/^2 of 3 TLS request\(s\) \(66\.7%\) used TLS 1\.2 or older with no elliptic-curve group/);
  });

  it('tells RSA key transport from DHE by the cipher suite, in OpenSSL or IANA names', async () => {
    const text = [
      'TLSv1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768',
      'TLSv1.2 AES128-GCM-SHA256 -',
      'TLSv1.2 DES-CBC3-SHA -',
      'TLSv1.2 TLS_RSA_WITH_AES_256_CBC_SHA -',
      'TLSv1.2 DHE-RSA-AES256-GCM-SHA384 -',
      'TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 prime256v1',
      'GET /AES128-GCM-SHA256 HTTP/1.1 200',
    ].join('\n');
    const findings = await readTlsLog(log('access.log', `${text}\n`), rules);
    expect(findings.map((item) => `${item.line} ${item.ruleId} ${item.algorithm} ${item.status}`)).toEqual([
      '1 tls-x25519mlkem768 X25519MLKEM768 observed-resistant',
      '6 tls-p256 ECDH-P-256 vulnerable',
      '2 tls-log-rsa-key-transport RSA vulnerable',
      '5 tls-log-dhe DH vulnerable',
    ]);
    expect(findings[2].note).toMatch(/^3 of 6 TLS request\(s\) \(50%\) used RSA key transport, which has no forward secrecy/);
  });

  it('names the registered hybrid and SM2 groups logged as codes', async () => {
    expect(await summary(log('access.log', 'TLSv1.3 0x11ee\nTLSv1.3 0x11ef\nTLSv1.3 0x0029\n'))).toEqual([
      '1 tls-curvesm2mlkem768 curveSM2MLKEM768 observed-resistant',
      '2 tls-mlkem1024x448 MLKEM1024X448 observed-resistant',
      '3 tls-sm2 ECDH-SM2 vulnerable',
    ]);
  });

  it('says when a log names no group at all', async () => {
    const [only, ...rest] = await readTlsLog(log('access.log', '1.2.3.4 "GET / HTTP/1.1" 200\n1.2.3.4 "GET / HTTP/1.1" 200 auto DEFAULT\n'), rules);
    expect(rest).toEqual([]);
    expect(`${only.ruleId} ${only.status}`).toBe('tls-log-no-groups unresolved');
    expect(only.note).toContain('None of its 2 line(s)');
    expect(only.note).toContain('$ssl_curve');
  });

  it('works on the command line with no folder, and checks its argument', { timeout: 60_000 }, () => {
    const file = log('access.log', `${nginx}\n`);
    const text = cli('--quiet', '--tls-log', file);
    expect(text.status).toBe(1);
    expect(text.stdout).toMatch(/RESISTANT\s+log:\/\/\S+access\.log\s+X25519MLKEM768/);
    const report = JSON.parse(cli('--json', '--tls-log', file).stdout);
    expect(report.summary).toMatchObject({ total: 3, vulnerable: 2, 'observed-resistant': 1 });
    expect(cli('--tls-log', join(root, 'no-such.log')).stderr).toContain('no such file');
    expect(cli('--tls-log').stderr).toContain('--tls-log needs a log file');
    const sarif = join(mkdtempSync(join(tmpdir(), 'pqc-log-')), 'out.sarif');
    expect(cli('test/fixtures/tls', '--quiet', '--tls-log', file, '--sarif', sarif).status).toBe(1);
  });
});
