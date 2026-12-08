import { readFileSync } from 'node:fs';
import { type AddressInfo, type Server, type Socket, createServer } from 'node:net';
import { TLSSocket, createSecureContext } from 'node:tls';
import { afterAll, describe, expect, it } from 'vitest';
import { loadRules } from '../src/core/rules.ts';
import { endpointName, parseEndpoint, probeTls } from '../src/live/tls.ts';

// Plain-text servers that switch to TLS when asked, one per protocol, each with a self-signed certificate (test/certs).
const context = (ecdhCurve: string) => createSecureContext({
  key: readFileSync(new URL('./certs/ec-key.pem', import.meta.url)),
  cert: readFileSync(new URL('./certs/ec-cert.pem', import.meta.url)),
  ecdhCurve,
});

/** Hands the connection over to TLS, as the server side. */
function upgrade(socket: Socket, ecdhCurve: string): void {
  socket.removeAllListeners('data');
  const secure = new TLSSocket(socket, { isServer: true, secureContext: context(ecdhCurve) });
  secure.on('error', () => {});
  secure.on('secure', () => secure.end());
}

/** Calls `onLine` for each line the client sends, until the connection is handed over. */
function lines(socket: Socket, onLine: (line: string) => void): void {
  let buffer = '';
  socket.on('data', (chunk) => {
    buffer += chunk.toString('latin1');
    let end;
    while ((end = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, end).replace(/\r$/, '');
      buffer = buffer.slice(end + 1);
      onLine(line);
    }
  });
}

type Behaviour = (socket: Socket, groups: string) => void;
const BEHAVIOURS: Record<string, Behaviour> = {
  smtp: (socket, groups) => {
    socket.write('220-mail.test ESMTP\r\n220 ready\r\n');
    lines(socket, (line) => {
      if (/^EHLO/i.test(line)) socket.write('250-mail.test\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 SIZE 1000\r\n');
      else if (line === 'STARTTLS') {
        socket.write('220 go ahead\r\n');
        upgrade(socket, groups);
      }
    });
  },
  'smtp-without-starttls': (socket) => {
    socket.write('220 ready\r\n');
    lines(socket, (line) => { if (/^EHLO/i.test(line)) socket.write('250-mail.test\r\n250 SIZE 1000\r\n'); });
  },
  imap: (socket, groups) => {
    socket.write('* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n');
    lines(socket, (line) => {
      if (line === 'a1 STARTTLS') {
        socket.write('a1 OK Begin TLS negotiation now\r\n');
        upgrade(socket, groups);
      }
    });
  },
  pop3: (socket, groups) => {
    socket.write('+OK POP3 ready\r\n');
    lines(socket, (line) => {
      if (line === 'STLS') {
        socket.write('+OK Begin TLS\r\n');
        upgrade(socket, groups);
      }
    });
  },
  ftp: (socket, groups) => {
    socket.write('220 FTP ready\r\n');
    lines(socket, (line) => {
      if (line === 'AUTH TLS') {
        socket.write('234 AUTH TLS successful\r\n');
        upgrade(socket, groups);
      }
    });
  },
  postgres: (socket, groups) => {
    socket.once('data', (chunk) => {
      if (chunk.equals(Buffer.from([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]))) {
        socket.write('S');
        upgrade(socket, groups);
      }
    });
  },
  'postgres-without-tls': (socket) => socket.once('data', () => socket.write('N')),
  ldap: (socket, groups) => {
    let received = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      received = Buffer.concat([received, chunk]);
      if (received.length < 31) return;
      expect(received.subarray(9).toString('latin1')).toBe('1.3.6.1.4.1.1466.20037');
      // extendedResp, message 1, resultCode success, empty matchedDN and diagnosticMessage.
      socket.write(Buffer.from([0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]));
      upgrade(socket, groups);
    });
  },
  'ldap-refused': (socket) => socket.once('data', () => socket.write(Buffer.from([0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x02, 0x04, 0x00, 0x04, 0x00]))),
  xmpp: (socket, groups) => {
    let received = '';
    socket.on('data', (chunk) => {
      received += chunk.toString('latin1');
      if (received.includes('<stream:stream') && !received.includes('features-sent')) {
        received += 'features-sent';
        socket.write("<?xml version='1.0'?><stream:stream from='chat.test' id='1' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>");
        socket.write("<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>");
      }
      if (received.includes('<starttls')) {
        socket.write("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
        upgrade(socket, groups);
      }
    });
  },
};

const servers: Server[] = [];
async function server(behaviour: string, groups = 'X25519MLKEM768:X25519'): Promise<number> {
  const listening = createServer((socket) => {
    socket.on('error', () => {});
    BEHAVIOURS[behaviour](socket, groups);
  });
  servers.push(listening);
  await new Promise<void>((resolve) => listening.listen(0, '127.0.0.1', resolve));
  return (listening.address() as AddressInfo).port;
}
afterAll(() => servers.forEach((item) => item.close()));

const rules = loadRules();
const summary = async (url: string) => (await probeTls(parseEndpoint(url), rules, 5000)).map(({ file, ruleId, algorithm, status }) => `${file} ${ruleId} ${algorithm} ${status}`);

describe('STARTTLS', () => {
  it.each(['smtp', 'imap', 'pop3', 'ftp', 'postgres', 'ldap', 'xmpp'])('%s', async (protocol) => {
    const port = await server(protocol);
    expect(await summary(`${protocol}://127.0.0.1:${port}`)).toEqual([
      `${protocol}://127.0.0.1:${port} tls-x25519mlkem768 X25519MLKEM768 observed-resistant`,
      `${protocol}://127.0.0.1:${port} tls-classical-accepted X25519 needs-review`,
      `${protocol}://127.0.0.1:${port} tls-certificate-key ECDSA-P-256 vulnerable`,
    ]);
  });

  it('reports a classical-only mail server as vulnerable', async () => {
    const port = await server('smtp', 'P-256');
    expect((await summary(`smtp://127.0.0.1:${port}`))[0]).toBe(`smtp://127.0.0.1:${port} tls-p256 ECDH-P-256 vulnerable`);
  });

  it.each([
    ['smtp-without-starttls', 'smtp', 'the SMTP server does not offer STARTTLS'],
    ['postgres-without-tls', 'postgres', 'does not accept TLS'],
    ['ldap-refused', 'ldap', 'refused StartTLS (result code 2)'],
  ])('says why a %s server cannot be checked', async (behaviour, protocol, why) => {
    const port = await server(behaviour);
    const [only, ...rest] = await probeTls(parseEndpoint(`${protocol}://127.0.0.1:${port}`), rules, 5000);
    expect(rest).toEqual([]);
    expect(`${only.ruleId} ${only.status}`).toBe('tls-handshake-failed unresolved');
    expect(only.note).toContain(`switch to TLS over ${protocol.toUpperCase()}`);
    expect(only.note).toContain(why);
  });

  it('gives up on a server that never answers', async () => {
    const listening = createServer(() => {});
    servers.push(listening);
    await new Promise<void>((resolve) => listening.listen(0, '127.0.0.1', resolve));
    const { port } = listening.address() as AddressInfo;
    const [only] = await probeTls(parseEndpoint(`imap://127.0.0.1:${port}`), rules, 500);
    expect(only.note).toContain('no answer within 0.5 s');
  });
});

describe('parseEndpoint with a protocol', () => {
  it.each([
    ['smtp://mail.example.com', 'smtp', 587],
    ['smtp://mail.example.com:25', 'smtp', 25],
    ['submission://mail.example.com', 'smtp', 587],
    ['imap://mail.example.com', 'imap', 143],
    ['pop3://mail.example.com', 'pop3', 110],
    ['ftp://files.example.com', 'ftp', 21],
    ['postgres://db.example.com', 'postgres', 5432],
    ['postgresql://user@db.example.com:6432/app', 'postgres', 6432],
    ['ldap://dir.example.com', 'ldap', 389],
    ['xmpp://chat.example.com', 'xmpp', 5222],
  ])('%s', (input, starttls, port) => {
    const endpoint = parseEndpoint(input);
    expect(endpoint).toEqual({ host: expect.stringContaining('example.com'), port, starttls });
    expect(endpointName(endpoint)).toBe(`${starttls}://${endpoint.host}:${port}`);
  });

  it.each([
    ['smtps://mail.example.com', 465],
    ['imaps://mail.example.com', 993],
    ['pop3s://mail.example.com', 995],
    ['ldaps://dir.example.com', 636],
    ['ftps://files.example.com', 990],
  ])('%s is TLS from the first byte', (input, port) => {
    const endpoint = parseEndpoint(input);
    expect(endpoint.starttls).toBeUndefined();
    expect(endpoint.port).toBe(port);
    expect(endpointName(endpoint)).toMatch(/^tls:\/\//);
  });

  it('says MySQL is not supported rather than sending it TLS', () => {
    expect(() => parseEndpoint('mysql://db.example.com')).toThrow('MySQL');
  });
});
