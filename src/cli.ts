#!/usr/bin/env node
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { dirname, isAbsolute, relative, resolve } from 'node:path';
import { loadRules } from './core/rules.ts';
import { ResultCache } from './core/cache.ts';
import { scanInParallel } from './core/parallel.ts';
import { loadLanguages } from './core/scan.ts';
import { readScopeConfig } from './core/scope.ts';
import { SCOPES } from './core/types.ts';
import { canOfferHybrid, type Endpoint, parseEndpoint, probeTls } from './live/tls.ts';
import { readTlsLog } from './live/logs.ts';
import { fingerprints, readBaseline, toBaseline } from './output/baseline.ts';
import { toCbom } from './output/cbom.ts';
import { toReport } from './output/json.ts';
import { toSarif } from './output/sarif.ts';
import { MASCOT_BANNER, printTable } from './output/text.ts';

// Exit status 1 means findings and 2 means the scan could not run, so an error nobody expected must exit with 2: as 1,
// CI would read a crash as a scan result.
// A system error (a file that cannot be written) is the user's to fix; anything else is a bug to report.
const internalError = (error: unknown): never => {
  const system = error instanceof Error && typeof (error as NodeJS.ErrnoException).code === 'string';
  console.error(system ? `pqc-scan: ${(error as Error).message}` : `pqc-scan: internal error: ${error instanceof Error ? error.stack ?? error.message : String(error)}\nPlease report it at https://github.com/Giddywiddit/pqc-scan/issues`);
  process.exit(2);
};
process.on('uncaughtException', internalError);
process.on('unhandledRejection', internalError);

const options = { json: { type: 'boolean' }, quiet: { type: 'boolean', short: 'q' }, 'no-banner': { type: 'boolean' }, cache: { type: 'string' }, 'max-file-size': { type: 'string' }, sarif: { type: 'string' }, cbom: { type: 'string' }, baseline: { type: 'string' }, 'write-baseline': { type: 'string' }, exclude: { type: 'string' }, tls: { type: 'string', multiple: true }, 'tls-log': { type: 'string', multiple: true } } as const;
// Not strict, so that a missing value gets the plain messages below rather than parseArgs's own. What strict mode would
// catch is refused here instead, never ignored: an unknown option (a typo such as --sarfi would skip the SARIF file and
// still pass CI), a value given to a switch (--json=yes), or a second path.
const { values, positionals } = parseArgs({ allowPositionals: true, strict: false, options });
const spelled = (name: string) => (name.length === 1 ? `-${name}` : `--${name}`);
const misuse = [
  ...Object.keys(values).filter((name) => !(name in options)).map((name) => `unknown option ${spelled(name)}`),
  ...Object.entries(options).filter(([name, option]) => option.type === 'boolean' && typeof values[name] === 'string').map(([name]) => `${spelled(name)} takes no value`),
  ...(positionals.length > 1 ? [`one path at a time, not ${positionals.length} (${positionals.join(', ')})`] : []),
];
if (misuse.length > 0) {
  console.error(`pqc-scan: ${misuse.join('; ')}. Run pqc-scan with no arguments for the list of options.`);
  process.exit(2);
}
const json = values.json === true;
const quiet = values.quiet === true || values['no-banner'] === true;
const target = positionals[0];
const tlsTargets = (values.tls ?? []) as (string | boolean)[];
const tlsLogs = (values['tls-log'] ?? []) as (string | boolean)[];
const showBanner = !json && !quiet;

if (!target && tlsTargets.length === 0 && tlsLogs.length === 0) {
  if (showBanner) console.log(MASCOT_BANNER);
  console.error('Usage: pqc-scan [<path>] [--tls <host[:port]|smtp://host|postgres://host|...>]... [--tls-log <access.log>]... [--json] [--quiet] [--sarif <file>] [--cbom <file>] [--baseline <file>] [--write-baseline <file>] [--cache <file>] [--max-file-size <MB>] [--exclude test,vendored,dependency]');
  process.exit(2);
}

for (const [option, example] of [['cache', '~/.cache/pqc-scan.json'], ['sarif', 'pqc-scan.sarif'], ['cbom', 'cbom.json'], ['baseline', 'pqc-scan-baseline.json'], ['write-baseline', 'pqc-scan-baseline.json']] as const) {
  if (values[option] !== undefined && typeof values[option] !== 'string') {
    console.error(`pqc-scan: --${option} needs a file name, for example --${option} ${example}`);
    process.exit(2);
  }
}

// An output option may only replace a file that an earlier pqc-scan run wrote (a baseline, SARIF, CBOM or cache), so a
// mistyped path such as --sarif src/index.ts cannot overwrite someone's source code.
function isEarlierOutput(file: string): boolean {
  try {
    const parsed = JSON.parse(readFileSync(file, 'utf8'));
    return parsed.baselineVersion === 1 || parsed.runs?.[0]?.tool?.driver?.name === 'pqc-scan' || parsed.metadata?.tools?.components?.[0]?.name === 'pqc-scan' || (typeof parsed.body === 'string' && parsed.body.includes('"files"'));
  } catch {
    return false;
  }
}
for (const option of ['cache', 'sarif', 'cbom', 'write-baseline'] as const) {
  const file = values[option];
  if (typeof file === 'string' && !existsSync(dirname(resolve(file)))) {
    console.error(`pqc-scan: --${option} ${file}: the folder ${dirname(resolve(file))} does not exist. Create it first.`);
    process.exit(2);
  }
  if (typeof file === 'string' && existsSync(resolve(file)) && !isEarlierOutput(resolve(file))) {
    console.error(`pqc-scan: --${option} ${file} would overwrite a file that pqc-scan did not write. Choose a new file name, or delete that file first.`);
    process.exit(2);
  }
}

// --exclude test,vendored leaves findings in those scopes (see core/scope.ts) out of every output and the exit status.
const excluded = new Set(typeof values.exclude === 'string' ? values.exclude.split(',').map((item) => item.trim()).filter(Boolean) : []);
if (values.exclude !== undefined && (excluded.size === 0 || [...excluded].some((item) => !(SCOPES as readonly string[]).includes(item) || item === 'source'))) {
  console.error('pqc-scan: --exclude takes test, vendored, dependency or a list of them, for example --exclude test,vendored');
  process.exit(2);
}

let endpoints: Endpoint[] = [];
try {
  if (tlsTargets.some((item) => typeof item !== 'string')) throw new Error('--tls needs a server, for example --tls example.com or --tls example.com:8443');
  endpoints = (tlsTargets as string[]).map(parseEndpoint);
} catch (error) {
  console.error(`pqc-scan: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(2);
}
for (const log of tlsLogs) {
  if (typeof log !== 'string') {
    console.error('pqc-scan: --tls-log needs a log file, for example --tls-log /var/log/nginx/access.log');
    process.exit(2);
  }
  if (!existsSync(log) || !statSync(log).isFile()) {
    console.error(`pqc-scan: --tls-log ${log}: no such file.`);
    process.exit(2);
  }
}
if (endpoints.length > 0 && !canOfferHybrid()) {
  console.error(`pqc-scan: --tls needs a Node.js built with OpenSSL 3.5 or later to offer hybrid key exchange; this one has OpenSSL ${process.versions.openssl}. Update Node.js.`);
  process.exit(2);
}

const maxFileSize = values['max-file-size'] === undefined ? undefined : Number(values['max-file-size']);
if (maxFileSize !== undefined && !(maxFileSize > 0)) {
  console.error('pqc-scan: --max-file-size needs a size in MB greater than 0, for example --max-file-size 50');
  process.exit(2);
}

// With only --tls, there is no folder to scan.
const path = target ? resolve(target) : undefined;
if (path && !existsSync(path)) {
  console.error(`pqc-scan: path not found: ${path}`);
  process.exit(2);
}
try {
  if (path && statSync(path).isDirectory()) readScopeConfig(path);
} catch (error) {
  console.error(`pqc-scan: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(2);
}

// A cache inside the folder being scanned could come from the code itself (a commit in a pull request), and a planted
// cache can hide findings. It is allowed there only when signed with a key (PQC_SCAN_CACHE_KEY) the code cannot know.
const cacheKey = process.env.PQC_SCAN_CACHE_KEY;
const cachePath = typeof values.cache === 'string' ? resolve(values.cache) : undefined;
if (path && cachePath && !cacheKey) {
  const folder = statSync(path).isDirectory() ? path : dirname(path);
  const inside = relative(folder, cachePath);
  if (!inside.startsWith('..') && !isAbsolute(inside)) {
    console.error(`pqc-scan: the cache file is inside the folder being scanned (${cachePath}). A cache there could be changed by the code being scanned to hide findings. Keep it outside, for example --cache ~/.cache/pqc-scan.json, or set PQC_SCAN_CACHE_KEY to sign it.`);
    process.exit(2);
  }
}

if (showBanner) console.log(MASCOT_BANNER);
await loadLanguages();
const cache = cachePath ? new ResultCache(cachePath, cacheKey) : undefined;
if (cache?.warning) console.error(`pqc-scan: ${cache.warning}`);
let baseline: Set<string> | undefined;
try {
  baseline = typeof values.baseline === 'string' ? readBaseline(resolve(values.baseline)) : undefined;
} catch (error) {
  console.error(`pqc-scan: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(2);
}
const rules = loadRules();
const scanned = path ? await scanInParallel(path, rules, { cache, maxFileBytes: maxFileSize === undefined ? undefined : maxFileSize * 1024 * 1024 }) : [];
const live = [
  ...(await Promise.all(endpoints.map((endpoint) => probeTls(endpoint, rules)))).flat(),
  ...(await Promise.all((tlsLogs as string[]).map((log) => readTlsLog(log, rules)))).flat(),
];
const findings = [...scanned.filter((item) => !excluded.has(item.scope!)), ...live];
// How many findings --exclude left out, per scope, so nothing disappears without a count.
const left = excluded.size > 0 ? Object.fromEntries([...excluded].sort().map((scope) => [scope, scanned.filter((item) => item.scope === scope).length])) : undefined;
cache?.save();
const prints = baseline || values.sarif || values['write-baseline'] ? fingerprints(findings, path ?? process.cwd()) : [];
if (typeof values['write-baseline'] === 'string') writeFileSync(resolve(values['write-baseline']), `${JSON.stringify(toBaseline(findings, prints), null, 2)}\n`);
if (typeof values.sarif === 'string') writeFileSync(resolve(values.sarif), JSON.stringify(toSarif(findings, prints, baseline)));
// The CBOM is the full inventory: every finding, whatever the baseline says.
if (typeof values.cbom === 'string') writeFileSync(resolve(values.cbom), `${JSON.stringify(toCbom(findings, path ?? 'tls-endpoints'), null, 2)}\n`);
// With a baseline, the findings it lists are left out of the output and do not change the exit status.
const shown = baseline ? findings.filter((_, index) => !baseline.has(prints[index])) : findings;
const known = baseline ? findings.length - shown.length : undefined;
if (json) console.log(JSON.stringify(toReport(shown, known, left), null, 2));
else printTable(shown, known, left);

// exitCode, not exit(): exiting at once would cut off output still being written to a pipe.
process.exitCode = shown.some((item) => item.status !== 'observed-resistant') ? 1 : 0;
