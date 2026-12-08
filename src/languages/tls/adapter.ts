import { groupFindings, groupNames, groupTable } from '../../core/key-exchange.ts';
import type { LanguageAdapter } from '../../core/language.ts';
import type { Finding, ModuleRules } from '../../core/types.ts';

// Server configuration files: the TLS key-exchange groups they set. Each directive is one line; the group list is
// captured, split and looked up in rules/tls/. See rules/tls/README.md for what is read.
const DIRECTIVES: RegExp[] = [
  /^\s*ssl_ecdh_curve\s+([^;#]+)/i, // nginx
  /^\s*(?:(?:proxy|grpc|uwsgi)_)?ssl_conf_command\s+(?:groups|curves)\s+([^;#]+)/i, // nginx, via OpenSSL
  /^\s*SSLOpenSSLConfCmd\s+(?:groups|curves)\s+([^#]+)/i, // Apache httpd
  /^\s*ssl-default-(?:bind|server)-curves\s+(\S+)/i, // HAProxy global
  /^\s*(?:bind|server|default-server)\s.*?\scurves\s+(\S+)/i, // HAProxy bind or server option
  /^\s*(?:groups|curves)\s*=\s*([^#]+)/i, // openssl.cnf
  /^\s*["']?ssl-ecdh-curve["']?\s*:\s*["']?([^"'#\n]+)/i, // Kubernetes ingress-nginx ConfigMap
  /jdk\.tls\.namedGroups\s*[=:]\s*["']?([^"'\s]+)/, // Java, as a -D system property anywhere (scripts, Dockerfiles, manifests)
];

// Keys whose value is a list, inline (`[a, b]`, YAML, TOML, JSON) or as a YAML block of `- item` lines: Envoy's
// ecdh_curves, Traefik's curvePreferences and Caddy's JSON curves. `curves` is a common word, so a list under that key
// is read only when it names at least one known group.
const LIST_KEY = /^\s*["']?(ecdh_curves|curvePreferences|curve_preferences|curves)["']?\s*[:=]\s*(.*)$/;
const GENERIC_KEYS = new Set(['curves']);
// The same keys anywhere in a line with the whole list on it, as in minified JSON: {"curves":["x25519"]}.
const INLINE_LIST = /["'](ecdh_curves|curvePreferences|curve_preferences|curves)["']\s*:\s*(\[[^\]]*\])/g;
// Caddyfile: `curves x25519mlkem768 x25519` inside a tls block. Also a common word, so read only with a known group.
const CADDY_CURVES = /^\s*curves\s+([^{}#=:]+)$/i;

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
  extensions: ['.conf', '.cnf', '.cfg', '.inc', '.yaml', '.yml', '.toml', '.json', '.caddyfile', '.sh', '.env'],
  paths: new RegExp(`${CONFIG_FOLDERS.source}|(^|/)(Caddyfile|Dockerfile|jvm\\.options)$`),
  includes(text: string, file: string): string[] {
    if (/\.(ya?ml|toml|json|sh|env)$/.test(file)) return [];
    return [...text.matchAll(INCLUDE)].map((match) => match[1] ?? match[2]);
  },
  scanSource(text: string, file: string, rules: ModuleRules[]): Finding[] {
    const table = groupTable(rules);
    // Windows line endings (a checkout with core.autocrlf) would otherwise end every value in \r.
    const lines = text.split(/\r?\n/);
    return lines.flatMap((line, index) => {
      for (const directive of DIRECTIVES) {
        const match = directive.exec(line);
        if (match) return groupFindings(groupNames(match[1]), table, file, index + 1);
      }
      const caddy = CADDY_CURVES.exec(line.replace(/\s+#.*$/, ''));
      if (caddy) {
        const names = groupNames(caddy[1]);
        return names.some((name) => table.has(name.toLowerCase())) ? groupFindings(names, table, file, index + 1) : [];
      }
      const lists = [...line.matchAll(INLINE_LIST)].map((match) => [match[1], match[2]] as const);
      const keyed = lists.length === 0 ? LIST_KEY.exec(line) : null;
      if (keyed) lists.push([keyed[1], listAt(lines, index, keyed[2])]);
      return lists.flatMap(([key, list]) => {
        const names = groupNames(list);
        if (GENERIC_KEYS.has(key) && !names.some((name) => table.has(name.toLowerCase()))) return [];
        return groupFindings(names, table, file, index + 1);
      });
    });
  },
};
