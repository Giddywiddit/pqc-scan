import { readFileSync } from 'node:fs';
import { finding } from '../../core/finding.ts';
import { groupFindings, groupNames, groupTable } from '../../core/key-exchange.ts';
import type { LanguageAdapter } from '../../core/language.ts';
import type { Finding, ModuleRules } from '../../core/types.ts';

// Server configuration files: the TLS key-exchange groups they set. Each directive is one line; the group list is
// captured, split and looked up in rules/tls/. See rules/tls/README.md for what is read.
// `software` is the TLS server whose own groups setting a directive is (see defaultGroupServers below); `generic` marks a
// directive whose name is also a common word outside TLS (`groups = admin` in an app's config), read only when every
// name in its list is a known group, except in an OpenSSL .cnf file.
interface Directive { pattern: RegExp; software?: 'nginx' | 'apache' | 'haproxy' | 'openssl'; generic?: boolean }
const DIRECTIVES: Directive[] = [
  { pattern: /^\s*ssl_ecdh_curve\s+([^;#]+)/i, software: 'nginx' },
  { pattern: /^\s*(?:(?:proxy|grpc|uwsgi)_)?ssl_conf_command\s+(?:groups|curves)\s+([^;#]+)/i, software: 'nginx' }, // via OpenSSL
  { pattern: /^\s*SSLOpenSSLConfCmd\s+(?:groups|curves)\s+([^#]+)/i, software: 'apache' },
  { pattern: /^\s*ssl-default-(?:bind|server)-curves\s+(\S+)/i, software: 'haproxy' }, // HAProxy global
  { pattern: /^\s*(?:bind|server|default-server)\s+(?!=).*?\scurves\s+(\S+)/i, software: 'haproxy' }, // HAProxy bind or server option, not an INI `server = ...`
  { pattern: /^\s*(?:groups|curves)\s*=\s*([^#]+)/i, software: 'openssl', generic: true }, // openssl.cnf
  { pattern: /^\s*["']?ssl-ecdh-curve["']?\s*:\s*["']?([^"'#\n]+)/i }, // Kubernetes ingress-nginx ConfigMap
  { pattern: /jdk\.tls\.namedGroups\s*[=:]\s*["']?([^"'\s]+)/ }, // Java, as a -D system property anywhere (scripts, Dockerfiles, manifests)
];

// A value filled in from a template or variable (`{{ .Values.curves }}`, `{% ... %}`, `<%= ... %>`, `${CURVES}`, nginx
// `$curves`): the groups are not in the file, so it is reported once as unresolved rather than as unknown names.
const TEMPLATED = /\{\{|\{%|<%|\$\{?[A-Za-z_]/;
const VARIABLE_NOTE = 'The key-exchange groups are filled in from a template or variable, so they are not in this file. Check the value it is given, or probe the server with --tls.';

// A TLS server defined in a file, and the line that shows it, for each server whose groups pqc-scan reads.
const TLS_SERVER: { software: 'nginx' | 'apache' | 'haproxy'; pattern: RegExp }[] = [
  { software: 'nginx', pattern: /^\s*(?:ssl_certificate\s|listen\s[^;#]*\bssl\b)/ },
  { software: 'apache', pattern: /^\s*(?:SSLEngine\s+on\b|SSLCertificateFile\s)/i },
  { software: 'haproxy', pattern: /^\s*bind\s[^#]*\sssl(?:\s|$)/ },
];
const DEFAULT_GROUPS_NOTE = 'A TLS server with no key-exchange groups set anywhere in the scanned files, so it uses its TLS library\'s defaults. OpenSSL 3.5 and later offer X25519MLKEM768 first; earlier versions offer only classical groups, which a quantum computer could break. Check the OpenSSL version, set the groups explicitly, or probe the server with --tls.';

// Keys whose value is a list, inline (`[a, b]`, YAML, TOML, JSON) or as a YAML block of `- item` lines: Envoy's
// ecdh_curves, Traefik's curvePreferences and Caddy's JSON curves. `curves` is a common word, so a list under that key
// is read only when every name in it is a known group.
const LIST_KEY = /^\s*["']?(ecdh_curves|curvePreferences|curve_preferences|curves)["']?\s*[:=]\s*(.*)$/;
const GENERIC_KEYS = new Set(['curves']);
// The same keys anywhere in a line with the whole list on it, as in minified JSON: {"curves":["x25519"]}.
const INLINE_LIST = /["'](ecdh_curves|curvePreferences|curve_preferences|curves)["']\s*:\s*(\[[^\]]*\])/g;
// Caddyfile: `curves x25519mlkem768 x25519` inside a tls block. Also a common word, so read only when every name is a known group.
const CADDY_CURVES = /^\s*curves\s+([^{}#=:]+)$/i;
// A `curves` key in a JSON, YAML or TOML file is read only when the file mentions TLS (Caddy's tls_connection_policies),
// so a list of elliptic curves elsewhere (a wallet's settings, a crypto library's test data) is not taken for TLS groups.
const DATA_FILE = /\.(json|ya?ml|toml)$/;

/** The list under a key: inline on its line (possibly continued until `]`), or the YAML `- item` lines below it. */
function listAt(lines: string[], index: number, rest: string): string {
  const value = rest.replace(/(^|\s+)#.*$/, '').trim();
  if (value.startsWith('[')) {
    let text = value;
    for (let next = index + 1; !text.includes(']') && next < lines.length; next++) text += ` ${lines[next].replace(/\s+#.*$/, '')}`;
    return text.slice(0, text.includes(']') ? text.indexOf(']') : undefined);
  }
  if (value) return value;
  const items: string[] = [];
  for (let next = index + 1; next < lines.length; next++) {
    const item = /^\s*-\s*["']?([^"'\s#]+)/.exec(lines[next]);
    if (!item) {
      if (lines[next].trim() === '' || /^\s*#/.test(lines[next])) continue;
      break;
    }
    items.push(item[1]);
  }
  return items.join(',');
}

// Config files without a telling extension: nginx and Apache keep site and snippet files in these folders, often
// named after the site (`sites-available/example.com`). Files with a source-code or data extension are left to their own reader.
const CONFIG_FOLDERS = /(^|\/)(sites-available|sites-enabled|conf\.d|conf-available|conf-enabled|snippets)\/(?![^/]*\.(?:[cm]?[jt]sx?|py|go|rs|c|cc|cpp|cxx|h|hh|hpp|hxx|md|txt|json|ya?ml|toml|sh|html?|css)$)[^/]+$/;

// nginx `include file;` and Apache `Include`/`IncludeOptional`, for files the folder walk would not pick up.
const INCLUDE = /^\s*(?:include\s+([^;\s]+)\s*;|Include(?:Optional)?\s+"?([^"\s]+)"?)/gim;

export const tls: LanguageAdapter = {
  id: 'tls',
  config: true,
  // Templates too: nginx's Docker image reads templates/*.conf.template, and Ansible, Chef and Helm render .j2, .erb and .tpl.
  extensions: ['.conf', '.cnf', '.cfg', '.inc', '.yaml', '.yml', '.toml', '.json', '.caddyfile', '.sh', '.env', '.template', '.tmpl', '.tpl', '.j2', '.jinja', '.jinja2', '.erb'],
  paths: new RegExp(`${CONFIG_FOLDERS.source}|(^|/)(Caddyfile|Dockerfile|jvm\\.options)$`),
  includes(text: string, file: string): string[] {
    if (/\.(ya?ml|toml|json|sh|env)$/.test(file)) return [];
    return [...text.matchAll(INCLUDE)].map((match) => match[1] ?? match[2]);
  },
  scanSource(text: string, file: string, rules: ModuleRules[]): Finding[] {
    const table = groupTable(rules);
    const allKnown = (names: string[]) => names.length > 0 && names.every((name) => table.has(name.toLowerCase()));
    const read = (value: string, line: number, generic: boolean): Finding[] => {
      // A generic setting from a variable (`groups = ${ADMINS}`) cannot be told apart from one outside TLS, so it is skipped.
      if (TEMPLATED.test(value)) return generic ? [] : [finding(file, line, 'tls-groups-variable', 'key-exchange', null, 'unresolved', VARIABLE_NOTE)];
      const names = groupNames(value);
      return !generic || allKnown(names) ? groupFindings(names, table, file, line) : [];
    };
    const cnf = file.endsWith('.cnf');
    const tlsData = !DATA_FILE.test(file) || /tls/i.test(text);
    // Windows line endings (a checkout with core.autocrlf) would otherwise end every value in \r.
    const lines = text.split(/\r?\n/);
    const findings = lines.flatMap((line, index) => {
      for (const directive of DIRECTIVES) {
        const match = directive.pattern.exec(line);
        if (match) return read(match[1], index + 1, !!directive.generic && !cnf);
      }
      const caddy = CADDY_CURVES.exec(line.replace(/\s+#.*$/, ''));
      if (caddy) return read(caddy[1], index + 1, true);
      const lists = [...line.matchAll(INLINE_LIST)].map((match) => [match[1], match[2]] as const);
      const keyed = lists.length === 0 ? LIST_KEY.exec(line) : null;
      if (keyed) lists.push([keyed[1], listAt(lines, index, keyed[2])]);
      return lists.flatMap(([key, list]) => (GENERIC_KEYS.has(key) && !tlsData ? [] : read(list, index + 1, GENERIC_KEYS.has(key))));
    });
    return [...findings, ...defaultGroupServers(lines, file)].sort((left, right) => left.line - right.line);
  },
  // A server whose groups are set in another file (nginx's http block in nginx.conf, an openssl.cnf) is not on defaults.
  finish(files) {
    const texts = new Map(files.map((item) => [item, readFileSync(item.path, 'utf8').split(/\r?\n/)] as const));
    const setting = new Set([...texts.values()].flatMap((lines) => groupSoftware(lines)));
    for (const item of files) {
      const lines = texts.get(item)!;
      item.findings = item.findings.filter((entry) => entry.ruleId !== DEFAULT_GROUPS_RULE_ID
        || !(setting.has('openssl') || TLS_SERVER.some(({ software, pattern }) => setting.has(software) && pattern.test(lines[entry.line - 1] ?? ''))));
    }
  },
};

const DEFAULT_GROUPS_RULE_ID = 'tls-server-default-groups';

/** Which servers' own groups settings a file has (`openssl` for an OpenSSL config, which every OpenSSL-based server reads). */
function groupSoftware(lines: string[]): string[] {
  return lines.flatMap((line) => DIRECTIVES.filter((directive) => directive.software && directive.pattern.test(line)).map((directive) => directive.software!));
}

/**
 * One finding for each kind of TLS server defined in a file that sets no groups for it, on the first line that shows
 * the server. `finish` drops it when another scanned file sets them.
 */
function defaultGroupServers(lines: string[], file: string): Finding[] {
  const setting = new Set(groupSoftware(lines));
  if (setting.has('openssl')) return [];
  return TLS_SERVER.flatMap(({ software, pattern }) => {
    if (setting.has(software)) return [];
    const index = lines.findIndex((line) => pattern.test(line));
    return index < 0 ? [] : [finding(file, index + 1, DEFAULT_GROUPS_RULE_ID, 'key-exchange', null, 'unresolved', DEFAULT_GROUPS_NOTE)];
  });
}
