import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { createServer, type Server, type TlsOptions } from 'node:tls';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { loadRules } from '../src/core/rules.ts';
import { endpointName, parseEndpoint, probeTls } from '../src/live/tls.ts';

// Local TLS servers with self-signed certificates (test/certs), each configured with different key-exchange groups.
const root = fileURLToPath(new URL('..', import.meta.url));
const cert = (name: string) => ({ key: readFileSync(new URL(`./certs/${name}-key.pem`, import.meta.url)), cert: readFileSync(new URL(`./certs/${name}-cert.pem`, import.meta.url)) });
const servers: Server[] = [];
async function server(options: TlsOptions): Promise<number> {
  const listening = createServer(options, (socket) => socket.end());
  listening.on('tlsClientError', () => {});
  servers.push(listening);
  await new Promise<void>((resolve) => listening.listen(0, '127.0.0.1', resolve));
  return (listening.address() as AddressInfo).port;
}
afterAll(() => servers.forEach((item) => item.close()));

const rules = loadRules();
const summary = async (port: number) => (await probeTls({ host: '127.0.0.1', port }, rules, 5000)).map(({ ruleId, algorithm, status }) => `${ruleId} ${algorithm} ${status}`);

describe('probeTls', () => {
  it('a server that prefers hybrid but still accepts classical clients', async () => {
    const port = await server({ ...cert('ec'), ecdhCurve: 'X25519MLKEM768:X25519' });
    expect(await summary(port)).toEqual([
      'tls-x25519mlkem768 X25519MLKEM768 observed-resistant',
      'tls-classical-accepted X25519 needs-review',
      'tls-certificate-key ECDSA-P-256 vulnerable',
    ]);
  });

  it('a server that requires hybrid', async () => {
    const port = await server({ ...cert('rsa'), ecdhCurve: 'X25519MLKEM768' });
    const findings = await probeTls({ host: '127.0.0.1', port }, rules, 5000);
    expect(findings.map(({ ruleId, algorithm, status }) => `${ruleId} ${algorithm} ${status}`)).toEqual([
      'tls-x25519mlkem768 X25519MLKEM768 observed-resistant',
      'tls-certificate-key RSA vulnerable',
    ]);
    expect(findings[1].note).toContain('2048-bit');
    expect(findings.every((item) => item.file === `tls://127.0.0.1:${port}` && item.line === 1)).toBe(true);
  });

  it('a classical-only server', async () => {
    const port = await server({ ...cert('ec'), ecdhCurve: 'X25519:P-256' });
    const findings = await probeTls({ host: '127.0.0.1', port }, rules, 5000);
    expect(findings.map(({ ruleId, algorithm, status }) => `${ruleId} ${algorithm} ${status}`)).toEqual([
      'tls-x25519 X25519 vulnerable',
      'tls-certificate-key ECDSA-P-256 vulnerable',
    ]);
    expect(findings[0].note).toContain('does not support hybrid key exchange');
  });

  it('a TLS 1.2 server, which cannot offer hybrid', async () => {
    const port = await server({ ...cert('ec'), ecdhCurve: 'P-256', maxVersion: 'TLSv1.2' });
    const findings = await probeTls({ host: '127.0.0.1', port }, rules, 5000);
    expect(`${findings[0].algorithm} ${findings[0].status}`).toBe('ECDH-P-256 vulnerable');
    expect(findings[0].note).toContain('only spoke TLS 1.2');
  });

  it('a TLS 1.2 server with RSA key transport (no forward secrecy) or finite-field DHE', async () => {
    const rsa = await server({ ...cert('rsa'), maxVersion: 'TLSv1.2', ciphers: 'AES128-GCM-SHA256' });
    expect(await summary(rsa)).toEqual(['tls-rsa-key-transport RSA vulnerable', 'tls-certificate-key RSA vulnerable']);
    const dhe = await server({ ...cert('rsa'), maxVersion: 'TLSv1.2', ciphers: 'DHE-RSA-AES128-GCM-SHA256', dhparam: 'auto' });
    const findings = await probeTls({ host: '127.0.0.1', port: dhe }, rules, 5000);
    expect(`${findings[0].ruleId} ${findings[0].algorithm} ${findings[0].status}`).toBe('tls-dhe DH vulnerable');
    expect(findings[0].note).toMatch(/DHE, \d+-bit/);
  });

  it('says when the switch to TLS failed, rather than the handshake', async () => {
    const listening = (await import('node:net')).createServer((socket) => {
      socket.write('220 ftp\r\n');
      socket.once('data', () => socket.end('530 Please login with USER and PASS.\r\n'));
    });
    await new Promise<void>((resolve) => listening.listen(0, '127.0.0.1', resolve));
    const port = (listening.address() as AddressInfo).port;
    const [only] = await probeTls({ host: '127.0.0.1', port, starttls: 'ftp' }, rules, 5000);
    listening.close();
    expect(only.note).toBe('Could not switch to TLS over FTP: the FTP server does not offer TLS (AUTH TLS was answered "530 Please login with USER and PASS."). Check the host and port, and that the server offers TLS.');
  });

  it('reports a server it cannot reach, rather than skipping it', async () => {
    const port = await server({ ...cert('ec') });
    servers.pop()!.close();
    await new Promise((resolve) => setTimeout(resolve, 50));
    const [only, ...rest] = await probeTls({ host: '127.0.0.1', port }, rules, 5000);
    expect(rest).toEqual([]);
    expect(`${only.ruleId} ${only.status}`).toBe('tls-handshake-failed unresolved');
    expect(only.note).toContain('ECONNREFUSED');
  });
});

describe('parseEndpoint', () => {
  it.each([
    ['example.com', 'example.com', 443],
    ['example.com:8443', 'example.com', 8443],
    ['https://example.com/path?q=1', 'example.com', 443],
    ['https://example.com:9443', 'example.com', 9443],
    ['[::1]:8443', '::1', 8443],
    ['10.0.0.1', '10.0.0.1', 443],
  ])('%s', (input, host, port) => {
    expect(parseEndpoint(input)).toEqual({ host, port });
  });

  it('names an endpoint as a tls:// address', () => {
    expect(endpointName({ host: '::1', port: 8443 })).toBe('tls://[::1]:8443');
    expect(endpointName({ host: 'example.com', port: 443 })).toBe('tls://example.com:443');
  });

  it('rejects what is not a host', () => {
    expect(() => parseEndpoint('http://')).toThrow();
    expect(() => parseEndpoint('exa mple.com')).toThrow();
  });
});

describe('--tls on the command line', () => {
  // Asynchronous, so this process's test servers can answer while the command runs.
  const cli = (...args: string[]) => new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve) => {
    execFile(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { cwd: root, encoding: 'utf8' }, (error, stdout, stderr) => {
      resolve({ status: error ? (typeof error.code === 'number' ? error.code : null) : 0, stdout, stderr });
    });
  });

  it('checks servers without a folder to scan', { timeout: 60_000 }, async () => {
    const port = await server({ ...cert('ec'), ecdhCurve: 'X25519MLKEM768' });
    const text = await cli('--quiet', '--tls', `127.0.0.1:${port}`);
    expect(text.status).toBe(1);
    expect(text.stdout).toMatch(new RegExp(`RESISTANT\\s+tls://127\\.0\\.0\\.1:${port}\\s+X25519MLKEM768`));
    const report = JSON.parse((await cli('--json', '--tls', `127.0.0.1:${port}`)).stdout);
    expect(report.findings.map((item: { algorithm: string }) => item.algorithm)).toEqual(['X25519MLKEM768', 'ECDSA-P-256']);
  });

  it('adds server checks to a folder scan', { timeout: 60_000 }, async () => {
    const port = await server({ ...cert('ec'), ecdhCurve: 'X25519MLKEM768' });
    const report = JSON.parse((await cli('test/fixtures/tls', '--json', '--tls', `127.0.0.1:${port}`)).stdout);
    expect(report.findings.some((item: { file: string }) => item.file === 'nginx.conf')).toBe(true);
    expect(report.findings.some((item: { file: string }) => item.file.startsWith('tls://'))).toBe(true);
  });

  it('accepts today\'s classical certificate with a baseline, and still fails on a server it does not list', { timeout: 60_000 }, async () => {
    const port = await server({ ...cert('ec'), ecdhCurve: 'X25519MLKEM768' });
    const baseline = join(mkdtempSync(join(tmpdir(), 'pqc-baseline-')), 'baseline.json');
    expect((await cli('--quiet', '--tls', `127.0.0.1:${port}`, '--write-baseline', baseline)).status).toBe(1);
    expect((await cli('--quiet', '--tls', `127.0.0.1:${port}`, '--baseline', baseline)).status).toBe(0);
    const classical = await server({ ...cert('ec'), ecdhCurve: 'X25519' });
    expect((await cli('--quiet', '--tls', `127.0.0.1:${classical}`, '--baseline', baseline)).status).toBe(1);
  });

  it('needs a path or a server, and a value for --tls', { timeout: 60_000 }, async () => {
    expect((await cli()).status).toBe(2);
    const empty = await cli('--tls');
    expect(empty.status).toBe(2);
    expect(empty.stderr).toContain('--tls needs a server');
  });
});
