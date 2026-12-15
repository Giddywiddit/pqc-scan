import { mkdirSync, mkdtempSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { loadRules } from '../src/core/rules.ts';
import { adapterFor, loadLanguages, planScan, rulesByAdapter, scan } from '../src/core/scan.ts';
import { tls } from '../src/languages/tls/adapter.ts';

const rules = rulesByAdapter(loadRules()).get(tls)!;
const groups = (file: string, text: string) => tls.scanSource(text, file, rules).map((item) => `${item.line} ${item.algorithm ?? '-'} ${item.status}`);
beforeAll(() => loadLanguages());

const tree = (files: Record<string, string>) => {
  const dir = mkdtempSync(join(tmpdir(), 'pqc-config-'));
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(join(dir, file, '..'), { recursive: true });
    writeFileSync(join(dir, file), text);
  }
  return dir;
};

describe('config formats without comments', () => {
  it('reads Caddy JSON curves, Envoy JSON ecdh_curves and Traefik JSON curvePreferences', () => {
    const json = JSON.stringify({ apps: { tls: { policies: [{ curves: ['x25519mlkem768', 'x25519'] }] } }, tls_params: { ecdh_curves: ['P-256'] }, options: { curvePreferences: ['CurveP384'] } }, null, 2);
    const lines = json.split('\n');
    const at = (key: string) => lines.findIndex((line) => line.includes(`"${key}"`)) + 1;
    expect(groups('caddy.json', json)).toEqual([
      `${at('curves')} X25519MLKEM768 observed-resistant`,
      `${at('curves')} X25519 needs-review`,
      `${at('ecdh_curves')} ECDH-P-256 vulnerable`,
      `${at('curvePreferences')} ECDH-P-384 vulnerable`,
    ]);
  });

  it('reads a one-line JSON list, and ignores a `curves` list with no TLS group in it', () => {
    expect(groups('caddy.json', '{"tls_connection_policies":[{"curves":["x25519"]}]}')).toEqual(['1 X25519 vulnerable']);
    expect(groups('min.json', '{"a":{"ecdh_curves":["P-256"]},"b":{"curvePreferences":["X25519MLKEM768"]}}')).toEqual(['1 ECDH-P-256 vulnerable', '1 X25519MLKEM768 observed-resistant']);
    expect(groups('chart.json', '{"curves": ["linear", "smooth"]}')).toEqual([]);
    expect(groups('notes.conf', 'curves are drawn smoothly')).toEqual([]);
  });

  it('does not take a list of elliptic curves or user groups outside TLS settings for TLS groups', () => {
    // Curve lists in data files that are not about TLS: a wallet's settings, CycloneDX's own algorithm registry.
    expect(groups('wallet.json', '{"supported":{"curves":["P-256","secp256k1"]}}')).toEqual([]);
    expect(groups('defs.json', '{\n  "curves": [\n    "x25519",\n    "brainpoolP160r1"\n  ]\n}')).toEqual([]);
    // `groups =` is an OpenSSL setting only when it names TLS groups, except in an OpenSSL .cnf file.
    expect(groups('app.toml', '[access]\ngroups = admin,editors')).toEqual([]);
    expect(groups('sssd.conf', '[sssd]\ngroups = wheel')).toEqual([]);
    expect(groups('openssl.conf', 'Groups = X25519MLKEM768:X25519')).toEqual(['1 X25519MLKEM768 observed-resistant', '1 X25519 needs-review']);
    expect(groups('openssl.cnf', 'Groups = X25519MLKEM768:brainpoolP160r1')).toEqual(['1 X25519MLKEM768 observed-resistant', '1 - unresolved']);
    // An INI assignment whose value happens to say "Curves" (OpenSSL's own test configs) is not HAProxy's `server ... curves`.
    expect(groups('20-cert-select.cnf', 'server = 25-Ed25519 CipherString and Curves Selection-server')).toEqual([]);
    expect(groups('haproxy.cfg', '  server web1 10.0.0.1:443 ssl curves X25519MLKEM768:X25519')).toEqual(['1 X25519MLKEM768 observed-resistant', '1 X25519 needs-review']);
  });

  it('reads templates, and reports groups filled in from a variable once, as unresolved', () => {
    expect(['templates/default.conf.template', 'nginx.tmpl', 'roles/web/templates/site.conf.j2', 'chart/templates/_tls.tpl', 'site.conf.erb'].map((name) => adapterFor(name)?.id)).toEqual(['tls', 'tls', 'tls', 'tls', 'tls']);
    expect(groups('site.conf.j2', 'ssl_ecdh_curve {{ nginx_curves }};')).toEqual(['1 - unresolved']);
    expect(groups('default.conf.template', 'ssl_ecdh_curve ${NGINX_CURVES};')).toEqual(['1 - unresolved']);
    expect(groups('site.erb', 'SSLOpenSSLConfCmd Groups <%= @groups %>')).toEqual(['1 - unresolved']);
    expect(groups('app.toml', 'groups = ${ADMINS}')).toEqual([]);
    expect(groups('nginx.tmpl', 'ssl_ecdh_curve X25519MLKEM768:X25519;')).toEqual(['1 X25519MLKEM768 observed-resistant', '1 X25519 needs-review']);
  });
});

describe('TLS servers on default groups', () => {
  const findings = (files: Record<string, string>) => scan(tree(files), loadRules()).map((item) => `${item.file}:${item.line} ${item.ruleId} ${item.status}`);

  it('reports an nginx, Apache or HAProxy TLS server that sets no groups, where it is defined', () => {
    expect(findings({
      'nginx/site.conf': 'server {\n  listen 443 ssl;\n  ssl_certificate /etc/ssl/site.pem;\n}\n',
      'apache/ssl.conf': '<VirtualHost *:443>\n  SSLEngine on\n</VirtualHost>\n',
      'haproxy.cfg': 'frontend web\n  bind :443 ssl crt /etc/ssl/site.pem\n',
      'plain.conf': 'server {\n  listen 80;\n}\n',
    })).toEqual(['apache/ssl.conf:2 tls-server-default-groups unresolved', 'haproxy.cfg:2 tls-server-default-groups unresolved', 'nginx/site.conf:2 tls-server-default-groups unresolved']);
  });

  it('does not report one whose groups are set in another scanned file, or by an OpenSSL config', () => {
    expect(findings({
      'nginx/nginx.conf': 'http {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n  include sites/*.conf;\n}\n',
      'nginx/sites/a.conf': 'server {\n  listen 443 ssl;\n}\n',
    })).toEqual(['nginx/nginx.conf:2 tls-x25519mlkem768 observed-resistant', 'nginx/nginx.conf:2 tls-x25519 needs-review']);
    expect(findings({ 'site.conf': 'server {\n  listen 443 ssl;\n}\n', 'openssl.cnf': 'Groups = X25519MLKEM768\n' })).toEqual(['openssl.cnf:1 tls-x25519mlkem768 observed-resistant']);
  });

  it('reads jdk.tls.namedGroups in shell scripts and .env files', () => {
    expect(groups('start.sh', 'exec java -Djdk.tls.namedGroups="secp384r1,x25519" -jar app.jar')).toEqual(['1 ECDH-P-384 vulnerable', '1 X25519 vulnerable']);
    expect(groups('.env', 'JAVA_TOOL_OPTIONS=-Djdk.tls.namedGroups=X25519MLKEM768')).toEqual(['1 X25519MLKEM768 observed-resistant']);
  });

  it('chooses the reader by path for files without a telling extension', () => {
    expect(['Caddyfile', 'deploy/Dockerfile', 'config/jvm.options', 'nginx/sites-available/example.com', 'nginx/conf.d/default', 'etc/ssh/sshd_config', 'etc/ssh/sshd_config.d/50-pq.conf', 'yarn.lock']
      .map((name) => adapterFor(name)?.id)).toEqual(['tls', 'tls', 'tls', 'tls', 'tls', 'ssh', 'ssh', 'deps']);
    // A script in a config folder is still read as a script.
    expect(adapterFor('nginx/conf.d/reload.py')?.id).toBe('python');
    expect(adapterFor('README')).toBeUndefined();
  });
});

describe('nginx and Apache includes', () => {
  it('follows relative, absolute and wildcard includes to files inside the scanned folder', () => {
    const dir = tree({
      'nginx/nginx.conf': 'http {\n  include snippets/tls;\n  include /etc/nginx/extra/*.tls;\n  include mime.types;\n  include /etc/elsewhere/missing;\n}\n',
      'nginx/snippets/tls': 'ssl_ecdh_curve X25519MLKEM768:X25519;\ninclude ../deeper/groups;\n',
      'nginx/deeper/groups': 'ssl_conf_command Groups P-256;\n',
      'nginx/extra/a.tls': 'ssl_ecdh_curve X448;\n',
      'nginx/extra/b.tls': 'ssl_ecdh_curve secp521r1;\n',
      'nginx/mime.types': 'types { text/html html; }\n',
      'apache/httpd.conf': 'IncludeOptional "conf.local/*.load"\n',
      'apache/conf.local/pq.load': 'SSLOpenSSLConfCmd Groups X25519MLKEM768\n',
    });
    const names = planScan(dir).files.map((file) => file.name).sort();
    expect(names).toEqual(['apache/conf.local/pq.load', 'apache/httpd.conf', 'nginx/deeper/groups', 'nginx/extra/a.tls', 'nginx/extra/b.tls', 'nginx/mime.types', 'nginx/nginx.conf', 'nginx/snippets/tls']);
    expect(scan(dir, loadRules()).map((item) => `${item.file}:${item.line} ${item.algorithm}`)).toEqual(expect.arrayContaining([
      'nginx/snippets/tls:1 X25519MLKEM768',
      'nginx/deeper/groups:1 ECDH-P-256',
      'nginx/extra/a.tls:1 X448',
      'apache/conf.local/pq.load:1 X25519MLKEM768',
    ]));
  });

  it('never reads an include outside the scanned folder, and survives include loops', () => {
    const outside = tree({ 'secret.conf': 'ssl_ecdh_curve X25519;\n' });
    const dir = tree({ 'a.conf': `include ${join(outside, 'secret.conf')};\ninclude ../${outside.split('/').pop()}/secret.conf;\ninclude loop;\n`, loop: 'include a.conf;\ninclude loop;\n' });
    expect(planScan(dir).files.map((file) => file.name).sort()).toEqual(['a.conf', 'loop']);
  });

  it('does not follow an include through a symbolic link, as the folder walk does not', () => {
    const outside = tree({ 'secret': 'ssl_ecdh_curve X25519;\n' });
    const dir = tree({ 'nginx.conf': 'include snippets/link;\n' });
    mkdirSync(join(dir, 'snippets'));
    symlinkSync(join(outside, 'secret'), join(dir, 'snippets', 'link'));
    expect(planScan(dir).files.map((file) => file.name)).toEqual(['nginx.conf']);
  });

  it('does not follow an include through a linked folder on the way to the file', () => {
    const outside = tree({ 'secret.conf': 'ssl_ecdh_curve X25519;\n', 'more/a.conf': 'ssl_ecdh_curve X448;\n' });
    const dir = tree({ 'nginx.conf': 'include linked/secret.conf;\ninclude linked/more/*.conf;\ninclude site/../linked/secret.conf;\n', 'site/x.conf': '' });
    symlinkSync(outside, join(dir, 'linked'));
    expect(planScan(dir).files.map((file) => file.name).sort()).toEqual(['nginx.conf', 'site/x.conf']);
  });

  it('reads site files in sites-available/ and conf.d/ without an extension', () => {
    const dir = tree({ 'sites-available/example.com': 'server {\n  ssl_ecdh_curve prime256v1;\n}\n', 'conf.d/default': 'ssl_ecdh_curve X25519MLKEM768;\n' });
    expect(scan(dir, loadRules()).map((item) => `${item.file} ${item.algorithm}`)).toEqual(['conf.d/default X25519MLKEM768', 'sites-available/example.com ECDH-P-256']);
  });
});

describe('Windows line endings', () => {
  // A Windows checkout with core.autocrlf turns every \n into \r\n; config and lockfile readers must not care.
  const fixtures = fileURLToPath(new URL('./fixtures/', import.meta.url));
  const all = rulesByAdapter(loadRules());
  it.each(['deps', 'ssh', 'tls'].flatMap((folder) => readdirSync(join(fixtures, folder)).map((file) => [folder, file] as const)))('%s/%s', (folder, file) => {
    const adapter = adapterFor(file)!;
    // On Windows the fixture itself may already have been checked out with \r\n.
    const text = readFileSync(join(fixtures, folder, file), 'utf8').replace(/\r\n/g, '\n');
    const run = (input: string) => adapter.scanSource(input, file, all.get(adapter)!).map((item) => `${item.line} ${item.algorithm} ${item.status}`);
    const expected = run(text);
    expect(expected.length).toBeGreaterThan(file === 'chart-values.yaml' ? -1 : 0);
    expect(run(text.replace(/\n/g, '\r\n'))).toEqual(expected);
  });
});
