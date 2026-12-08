import { finding } from '../../core/finding.ts';
import type { LanguageAdapter } from '../../core/language.ts';
import type { Finding, ModuleRules, Rule } from '../../core/types.ts';

// Lockfiles and dependency lists: which cryptography libraries a project depends on, directly or through other
// packages. Installed dependencies (node_modules, Go's vendor/) are not scanned as code, so this is where their
// cryptography shows up. Each reader returns every package entry with its line; rules/deps/ says which are crypto.

/** One package entry in a dependency file. `direct` and `dev` are undefined where the file does not say. */
export interface Entry { name: string; version: string; line: number; direct?: boolean; dev?: boolean }

type Reader = (text: string) => Entry[];

const lineAt = (text: string, index: number) => text.slice(0, index).split('\n').length;

/** package-lock.json and npm-shrinkwrap.json, lockfile versions 1 to 3. */
const npmLock: Reader = (text) => {
  const lock = JSON.parse(text) as { packages?: Record<string, { version?: string; dev?: boolean; devOptional?: boolean; link?: boolean }>; dependencies?: Record<string, unknown> };
  const entries: Entry[] = [];
  if (lock.packages) {
    const root = lock.packages[''] as { dependencies?: object; devDependencies?: object; optionalDependencies?: object; peerDependencies?: object } | undefined;
    const direct = new Set(Object.keys({ ...root?.dependencies, ...root?.devDependencies, ...root?.optionalDependencies, ...root?.peerDependencies }));
    // Lines of each "node_modules/..." key, in file order, to give each entry its line.
    const lines = new Map<string, number>();
    for (const match of text.matchAll(/^\s*"((?:[^"]*\/)?node_modules\/[^"]+)"\s*:/gm)) lines.set(match[1], lineAt(text, match.index));
    for (const [key, value] of Object.entries(lock.packages)) {
      const at = key.lastIndexOf('node_modules/');
      if (at < 0 || value.link) continue;
      const name = key.slice(at + 'node_modules/'.length);
      const nested = key.slice(0, at).includes('node_modules/');
      entries.push({ name, version: value.version ?? '', line: lines.get(key) ?? 1, direct: !nested && direct.has(name), dev: value.dev === true || value.devOptional === true });
    }
    return entries;
  }
  // Version 1: a tree of "name": { "version", "dev", "dependencies" }. Lines are found in order of appearance.
  let from = 0;
  const walk = (dependencies: Record<string, unknown> | undefined, depth: number): void => {
    for (const [name, value] of Object.entries(dependencies ?? {})) {
      const item = value as { version?: string; dev?: boolean; dependencies?: Record<string, unknown> };
      const index = text.indexOf(`"${name}": {`, from);
      if (index >= 0) from = index + 1;
      entries.push({ name, version: item.version ?? '', line: index >= 0 ? lineAt(text, index) : 1, dev: item.dev === true, ...(depth > 0 ? { direct: false } : {}) });
      walk(item.dependencies, depth + 1);
    }
  };
  walk(lock.dependencies, 0);
  return entries;
};

/** yarn.lock, classic (`pkg@^1.0.0:`) and Berry (`"pkg@npm:^1.0.0":`). */
const yarnLock: Reader = (text) => {
  const entries: Entry[] = [];
  const lines = text.split('\n');
  lines.forEach((raw, index) => {
    const line = raw.replace(/\s+#.*$/, '');
    if (!line || /^[\s#]/.test(line) || !line.trimEnd().endsWith(':') || line.startsWith('__metadata')) return;
    const first = line.trimEnd().slice(0, -1).split(',')[0].trim().replace(/^"|"$/g, '');
    const at = first.indexOf('@', 1);
    if (at < 0) return;
    let version = '';
    for (let next = index + 1; next < lines.length && /^\s/.test(lines[next]); next++) {
      const match = /^\s+version:?\s+"?([^"\s]+)"?/.exec(lines[next]);
      if (match) {
        version = match[1];
        break;
      }
    }
    entries.push({ name: first.slice(0, at), version, line: index + 1 });
  });
  return entries;
};

/** pnpm-lock.yaml: the keys under `packages:` (`/name@1.0.0:` in v5 and v6, `name@1.0.0:` in v9). */
const pnpmLock: Reader = (text) => {
  const entries: Entry[] = [];
  let inPackages = false;
  text.split('\n').forEach((line, index) => {
    if (/^\S/.test(line)) inPackages = /^packages:\s*$/.test(line);
    if (!inPackages) return;
    const match = /^ {2}['"]?\/?((?:@[^/@\s'"]+\/)?[^/@\s'"]+)[@/]([^('":\s]+)/.exec(line);
    if (match) entries.push({ name: match[1], version: match[2], line: index + 1 });
  });
  return entries;
};

/** requirements.txt and its variants: `name==1.0`, `name[extra]>=1.0 ; marker`. Options and URLs are skipped. */
const requirements: Reader = (text) => text.split('\n').flatMap((raw, index) => {
  const line = raw.replace(/(^|\s)#.*$/, '').trim();
  if (!line || line.startsWith('-') || /^[a-z+]+:\/\//i.test(line)) return [];
  const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(===?|~=|!=|<=|>=|<|>)\s*([^\s,;]+))?/.exec(line);
  if (!match) return [];
  return [{ name: match[1], version: match[2] === '==' || match[2] === '===' ? match[3] : match[3] ? `${match[2]}${match[3]}` : '', line: index + 1 }];
});

type Package = Entry & { source?: string; dependencies: string[] };

/** `[[package]]` tables with `name` and `version`, as in Cargo.lock, poetry.lock and uv.lock. */
function tomlPackages(text: string): Package[] {
  const packages: Package[] = [];
  const lines = text.split('\n');
  let current: Package | undefined;
  let inDependencies = false;
  lines.forEach((raw, index) => {
    // A comment after a value (`name = "rsa" # note`); a # inside a string is kept.
    const line = raw.replace(/\s+#[^"]*$/, '');
    if (/^\[\[package\]\]\s*$/.test(line)) {
      current = { name: '', version: '', line: index + 1, dependencies: [] };
      packages.push(current);
      inDependencies = false;
      return;
    }
    if (/^\[/.test(line)) {
      inDependencies = false;
      if (!/^\[package\./.test(line)) current = undefined;
      return;
    }
    if (!current) return;
    const field = /^(\w+)\s*=\s*(.*)$/.exec(line);
    if (field) {
      const [, key, value] = field;
      if (key === 'name') {
        current.name = value.replace(/^"|"$/g, '');
        current.line = index + 1;
      } else if (key === 'version') current.version = value.replace(/^"|"$/g, '');
      else if (key === 'source') current.source = value;
      inDependencies = key === 'dependencies' && value.trim().startsWith('[') && !value.includes(']');
      if (key === 'dependencies') current.dependencies.push(...[...value.matchAll(/"([^"\s]+)|name\s*=\s*"([^"]+)"/g)].map((match) => match[1] ?? match[2]));
      return;
    }
    if (inDependencies) {
      current.dependencies.push(...[...line.matchAll(/^\s*\{?\s*(?:name\s*=\s*)?"([^"\s]+)/g)].map((match) => match[1]));
      if (line.includes(']')) inDependencies = false;
    }
  });
  return packages.filter((item) => item.name);
}

/** Cargo.lock: packages without a `source` are the workspace's own crates; what they depend on is direct. */
const cargoLock: Reader = (text) => {
  const packages = tomlPackages(text);
  const direct = new Set(packages.filter((item) => item.source === undefined).flatMap((item) => item.dependencies));
  return packages.filter((item) => item.source !== undefined).map(({ name, version, line }) => ({ name, version, line, direct: direct.has(name) }));
};

/** poetry.lock and uv.lock. In uv.lock the project itself is a package with an editable or virtual source. */
const pythonLock: Reader = (text) => {
  const packages = tomlPackages(text);
  const roots = packages.filter((item) => /^\{\s*(editable|virtual)\s*=/.test(item.source ?? ''));
  const direct = new Set(roots.flatMap((item) => item.dependencies.map(normalisePython)));
  return packages.filter((item) => !roots.includes(item)).map(({ name, version, line }) => ({ name, version, line, ...(roots.length ? { direct: direct.has(normalisePython(name)) } : {}) }));
};

/** Pipfile.lock: `default` and `develop` maps of name to `{ "version": "==1.0" }`. */
const pipfileLock: Reader = (text) => {
  const lock = JSON.parse(text) as Record<string, Record<string, { version?: string }> | undefined>;
  return (['default', 'develop'] as const).flatMap((section) => Object.entries(lock[section] ?? {}).map(([name, value]) => {
    const index = text.indexOf(`"${name}": {`, text.indexOf(`"${section}"`));
    return { name, version: (value.version ?? '').replace(/^==/, ''), line: index >= 0 ? lineAt(text, index) : 1, dev: section === 'develop' };
  }));
};

/** go.mod: `require` lines and blocks; `// indirect` marks a module the project does not import itself. */
const goMod: Reader = (text) => {
  const entries: Entry[] = [];
  let inRequire = false;
  text.split('\n').forEach((line, index) => {
    if (/^\s*require\s*\(\s*$/.test(line)) {
      inRequire = true;
      return;
    }
    if (inRequire && /^\s*\)/.test(line)) {
      inRequire = false;
      return;
    }
    const match = (inRequire ? /^\s*([^\s/]\S*)\s+(v\S+)/ : /^\s*require\s+(\S+)\s+(v\S+)/).exec(line);
    if (match) entries.push({ name: match[1], version: match[2], line: index + 1, direct: !/\/\/\s*indirect\b/.test(line) });
  });
  return entries;
};

/** Package names as their registry compares them: Python's PEP 503 form, Go without its major-version suffix. */
function normalisePython(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}
const NORMALISE: Record<string, (name: string) => string> = {
  npm: (name) => name.toLowerCase(),
  pypi: normalisePython,
  go: (name) => name.replace(/\/v\d+$/, '').replace(/\.v\d+$/, ''),
  cargo: (name) => name.toLowerCase().replace(/_/g, '-'),
};

/** Each dependency file pqc-scan reads, by name, with its package registry. */
const FILES: { name: RegExp; ecosystem: keyof typeof NORMALISE; read: Reader }[] = [
  { name: /^(package-lock|npm-shrinkwrap)\.json$/, ecosystem: 'npm', read: npmLock },
  { name: /^yarn\.lock$/, ecosystem: 'npm', read: yarnLock },
  { name: /^pnpm-lock\.yaml$/, ecosystem: 'npm', read: pnpmLock },
  { name: /^requirements[\w.-]*\.txt$/, ecosystem: 'pypi', read: requirements },
  { name: /^(poetry|uv)\.lock$/, ecosystem: 'pypi', read: pythonLock },
  { name: /^Pipfile\.lock$/, ecosystem: 'pypi', read: pipfileLock },
  { name: /^go\.mod$/, ecosystem: 'go', read: goMod },
  { name: /^Cargo\.lock$/, ecosystem: 'cargo', read: cargoLock },
];

const baseName = (file: string) => file.slice(file.lastIndexOf('/') + 1);

/** Every package entry in a dependency file, with the file's registry, or undefined for a file this does not read. */
export function readDependencies(text: string, file: string): { ecosystem: string; entries: Entry[] } | undefined {
  const reader = FILES.find((item) => item.name.test(baseName(file)));
  return reader && { ecosystem: reader.ecosystem, entries: reader.read(text) };
}

const tables = new WeakMap<ModuleRules[], Map<string, Rule>>();
function tableFor(rules: ModuleRules[]): Map<string, Rule> {
  if (!tables.has(rules)) {
    tables.set(rules, new Map(rules.flatMap((group) => group.module.flatMap((ecosystem) => group.rules.flatMap((rule) => (rule.names ?? [])
      .map((name) => [`${ecosystem}:${NORMALISE[ecosystem]?.(name) ?? name}`, rule] as const))))));
  }
  return tables.get(rules)!;
}

function scanSource(text: string, file: string, rules: ModuleRules[]): Finding[] {
  let found: ReturnType<typeof readDependencies>;
  try {
    // Windows line endings (a checkout with core.autocrlf) would otherwise end every value in \r.
    found = readDependencies(text.replace(/\r\n?/g, '\n'), file);
  } catch (error) {
    return [{ ...finding(file, 1, 'dependency-file-unreadable', 'unknown', null, 'unresolved', `Could not read this dependency file (${error instanceof Error ? error.message : String(error)}); its cryptography libraries are not listed. Check it by hand.`), scope: 'dependency' }];
  }
  if (!found) return [];
  const table = tableFor(rules);
  const normalise = NORMALISE[found.ecosystem];
  // One finding per library, on its first entry, listing every version the file holds.
  const byRule = new Map<string, { rule: Rule; name: string; entries: Entry[] }>();
  for (const entry of found.entries) {
    const rule = table.get(`${found.ecosystem}:${normalise(entry.name)}`);
    if (!rule) continue;
    const key = `${rule.id}\0${normalise(entry.name)}`;
    if (!byRule.has(key)) byRule.set(key, { rule, name: entry.name, entries: [] });
    byRule.get(key)!.entries.push(entry);
  }
  return [...byRule.values()].map(({ rule, name, entries }) => {
    const versions = [...new Set(entries.map((entry) => entry.version).filter(Boolean))];
    const how = entries.some((entry) => entry.direct) ? 'A direct dependency' : entries.every((entry) => entry.direct === false) ? 'Pulled in by another dependency' : 'A dependency';
    const dev = entries.every((entry) => entry.dev) ? ', for development only' : '';
    const note = `${how}${dev}${versions.length ? ` (${name} ${versions.join(', ')})` : ` (${name})`}. ${rule.note ?? ''}`.trim();
    return { ...finding(file, entries[0].line, rule.id, rule.category, rule.algorithm ?? null, rule.status ?? 'unresolved', note),
      scope: 'dependency' as const, package: { ecosystem: found.ecosystem, name, versions } };
  }).sort((left, right) => left.line - right.line);
}

export const deps: LanguageAdapter = {
  id: 'deps',
  extensions: [],
  paths: new RegExp(`(^|/)(${FILES.map((item) => item.name.source.replace(/^\^|\$$/g, '')).join('|')})$`),
  scanSource,
};
