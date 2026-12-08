import type { Socket } from 'node:net';

// Protocols that start in plain text and switch to TLS when asked (STARTTLS and its relatives). Each function talks
// the protocol up to the point where the next bytes are the TLS handshake, or throws saying why it cannot.

export const STARTTLS_PROTOCOLS = ['smtp', 'imap', 'pop3', 'ftp', 'postgres', 'ldap', 'xmpp'] as const;
export type StartTlsProtocol = (typeof STARTTLS_PROTOCOLS)[number];

/** Reads from `socket` until `done` accepts everything received so far, and returns it. */
function receive(socket: Socket, done: (data: Buffer) => boolean): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let data = Buffer.alloc(0);
    const cleanup = () => {
      socket.off('data', onData);
      socket.off('close', onClose);
      socket.off('error', onError);
    };
    const onData = (chunk: Buffer) => {
      data = Buffer.concat([data, chunk]);
      if (data.length > 64 * 1024) {
        cleanup();
        reject(new Error('the server sent more than 64 KB before switching to TLS'));
      } else if (done(data)) {
        cleanup();
        resolve(data);
      }
    };
    const onClose = () => {
      cleanup();
      reject(new Error(`the server closed the connection${data.length ? ` after: ${data.toString('latin1').trim().slice(0, 120)}` : ''}`));
    };
    const onError = (error: Error) => {
      cleanup();
      reject(error);
    };
    socket.on('data', onData);
    socket.once('close', onClose);
    socket.once('error', onError);
  });
}

const text = (data: Buffer) => data.toString('latin1');
const lastLine = (data: Buffer) => text(data).trimEnd().split(/\r?\n/).at(-1) ?? '';

/** A reply with three-digit codes (SMTP, FTP), complete when its last line is `250 text` rather than `250-text`. */
async function codedReply(socket: Socket): Promise<{ code: string; text: string }> {
  const data = await receive(socket, (received) => /(^|\n)\d{3}( [^\n]*)?\r?\n$/.test(text(received)));
  return { code: lastLine(data).slice(0, 3), text: text(data).trim() };
}

async function smtp(socket: Socket): Promise<void> {
  const greeting = await codedReply(socket);
  if (greeting.code !== '220') throw new Error(`SMTP greeting was "${greeting.text.slice(0, 120)}"`);
  socket.write('EHLO pqc-scan\r\n');
  const hello = await codedReply(socket);
  if (hello.code !== '250') throw new Error(`SMTP EHLO was answered "${hello.text.slice(0, 120)}"`);
  if (!/^250[- ]STARTTLS\b/im.test(hello.text)) throw new Error('the SMTP server does not offer STARTTLS');
  socket.write('STARTTLS\r\n');
  const ready = await codedReply(socket);
  if (ready.code !== '220') throw new Error(`SMTP STARTTLS was answered "${ready.text.slice(0, 120)}"`);
}

async function ftp(socket: Socket): Promise<void> {
  const greeting = await codedReply(socket);
  if (greeting.code !== '220') throw new Error(`FTP greeting was "${greeting.text.slice(0, 120)}"`);
  socket.write('AUTH TLS\r\n');
  const ready = await codedReply(socket);
  if (ready.code !== '234') throw new Error(`the FTP server does not offer TLS (AUTH TLS was answered "${ready.text.slice(0, 120)}")`);
}

async function imap(socket: Socket): Promise<void> {
  const greeting = text(await receive(socket, (data) => /\r?\n$/.test(text(data))));
  if (!/^\* (OK|PREAUTH)\b/i.test(greeting)) throw new Error(`IMAP greeting was "${greeting.trim().slice(0, 120)}"`);
  socket.write('a1 STARTTLS\r\n');
  const reply = text(await receive(socket, (data) => /(^|\n)a1 [^\n]*\r?\n$/i.test(text(data))));
  if (!/(^|\n)a1 OK\b/i.test(reply)) throw new Error(`the IMAP server refused STARTTLS ("${reply.trim().split(/\r?\n/).at(-1)!.slice(0, 120)}")`);
}

async function pop3(socket: Socket): Promise<void> {
  const greeting = text(await receive(socket, (data) => /\r?\n$/.test(text(data))));
  if (!greeting.startsWith('+OK')) throw new Error(`POP3 greeting was "${greeting.trim().slice(0, 120)}"`);
  socket.write('STLS\r\n');
  const reply = text(await receive(socket, (data) => /\r?\n$/.test(text(data))));
  if (!reply.startsWith('+OK')) throw new Error(`the POP3 server refused STLS ("${reply.trim().slice(0, 120)}")`);
}

/** PostgreSQL's SSLRequest: a length of 8 and the code 80877103. The server answers one byte, S (yes) or N (no). */
async function postgres(socket: Socket): Promise<void> {
  socket.write(Buffer.from([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]));
  const reply = await receive(socket, (data) => data.length >= 1);
  if (reply[0] === 0x4e) throw new Error('the PostgreSQL server does not accept TLS (it answered N to SSLRequest)');
  if (reply[0] !== 0x53 || reply.length > 1) throw new Error(`the server did not answer SSLRequest as PostgreSQL does (first byte 0x${reply[0].toString(16)})`);
}

/** The length of a BER element starting at `at`, header included, or undefined if not all of it has arrived. */
function berLength(data: Buffer, at = 0): { header: number; total: number } | undefined {
  if (data.length < at + 2) return undefined;
  const first = data[at + 1];
  if (first < 0x80) return { header: 2, total: 2 + first };
  const bytes = first & 0x7f;
  if (bytes === 0 || bytes > 4 || data.length < at + 2 + bytes) return undefined;
  let length = 0;
  for (let index = 0; index < bytes; index++) length = length * 256 + data[at + 2 + index];
  return { header: 2 + bytes, total: 2 + bytes + length };
}

// The LDAP StartTLS extended request (RFC 4511, 4.14): message 1, OID 1.3.6.1.4.1.1466.20037.
const LDAP_STARTTLS = Buffer.concat([Buffer.from([0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16]), Buffer.from('1.3.6.1.4.1.1466.20037', 'latin1')]);

async function ldap(socket: Socket): Promise<void> {
  socket.write(LDAP_STARTTLS);
  const reply = await receive(socket, (data) => {
    const size = berLength(data);
    return size !== undefined && data.length >= size.total;
  });
  // LDAPMessage: SEQUENCE { messageID INTEGER, extendedResp [APPLICATION 24] { resultCode ENUMERATED, ... } }.
  const message = berLength(reply)!;
  const id = berLength(reply, message.header)!;
  const responseAt = message.header + id.total;
  const response = reply[responseAt] === 0x78 ? berLength(reply, responseAt) : undefined;
  const codeAt = response ? responseAt + response.header : -1;
  if (!response || reply[codeAt] !== 0x0a || reply[codeAt + 1] !== 0x01) throw new Error('the server did not answer StartTLS as LDAP does');
  if (reply[codeAt + 2] !== 0) throw new Error(`the LDAP server refused StartTLS (result code ${reply[codeAt + 2]})`);
}

async function xmpp(socket: Socket, host: string): Promise<void> {
  socket.write(`<?xml version='1.0'?><stream:stream to='${host.replace(/[<>&'"]/g, '')}' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`);
  const features = text(await receive(socket, (data) => /<\/stream:features>|<stream:features\s*\/>|<\/stream:stream>|<stream:error/.test(text(data))));
  if (!/<starttls[\s>/]/.test(features)) throw new Error('the XMPP server does not offer STARTTLS');
  socket.write("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
  const reply = text(await receive(socket, (data) => /<proceed[\s/>]|<failure[\s/>]/.test(text(data))));
  if (!/<proceed[\s/>]/.test(reply)) throw new Error('the XMPP server refused STARTTLS');
}

/** Asks the server to switch to TLS. When this returns, the next bytes on `socket` are the TLS handshake. */
export function startTls(protocol: StartTlsProtocol, socket: Socket, host: string): Promise<void> {
  switch (protocol) {
    case 'smtp': return smtp(socket);
    case 'imap': return imap(socket);
    case 'pop3': return pop3(socket);
    case 'ftp': return ftp(socket);
    case 'postgres': return postgres(socket);
    case 'ldap': return ldap(socket);
    case 'xmpp': return xmpp(socket, host);
  }
}
