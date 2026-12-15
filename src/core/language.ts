import type { Finding, ModuleRules } from './types.ts';
import type { CallSite } from './wrappers.ts';

export interface ImportRef {
  specifier: string;
  line: number;
}

/**
 * What a language must provide. The core owns everything else: walking folders, giving each adapter only its own
 * rules, the cross-file wrapper report, and all output formats.
 */
export interface LanguageAdapter {
  /** Matches the `rules/<id>/` folder that holds this language's rule files. */
  id: string;
  /** Rule folders to read besides its own, such as C's for C++, which calls the same C libraries. */
  alsoUsesRulesOf?: readonly string[];
  /**
   * Optional: true for an adapter that reads settings or lockfiles rather than code (`tls`, `ssh`, `deps`). Checks that
   * are about code, such as telling the classical half of a hybrid key exchange (core/hybrid.ts), skip its files.
   */
  config?: boolean;
  /** File extensions this adapter reads, with the leading dot. */
  extensions: readonly string[];
  /**
   * Optional: files this adapter reads by path rather than extension (`package-lock.json`, `sshd_config`), tested on
   * the path relative to the scanned folder with `/` separators. A match here wins over another adapter's extension.
   */
  paths?: RegExp;
  /**
   * Optional: the other files a config file includes (nginx `include`, Apache `Include`), as written. The core adds
   * those found inside the scanned folder that the folder walk did not pick up, read by the same adapter.
   */
  includes?(text: string, file: string): string[];
  /** Optional one-time async setup, such as loading a parser grammar. The core calls it before any scan. */
  load?(): Promise<void>;
  /** Report every crypto use in one file. `file` is the name to put in findings. */
  scanSource(text: string, file: string, rules: ModuleRules[]): Finding[];
  /**
   * Optional: the calls in one file, with their arguments. With it, a function whose crypto algorithm is one of its
   * parameters (marked by `scanSource` with `wrapper`) is followed to where it is called.
   */
  callSites?(text: string): CallSite[];
  /**
   * Optional: a last look at all of this adapter's files once each has been scanned, for findings that depend on the
   * other files (a TLS server whose groups are set in another config file). It may change each file's `findings`.
   * `root` is the scanned folder, or undefined when a single file is scanned.
   */
  finish?(files: { name: string; path: string; findings: Finding[] }[], root: string | undefined): void;
  /**
   * Optional: the scanned files (`known`, full paths) that one file imports. Used only to tell whether test-looking code
   * is imported by production code (core/scope.ts), for languages without `localImports`.
   */
  importedFiles?(text: string, path: string, name: string, known: ReadonlySet<string>): string[];
  /**
   * Optional: the first and last line of each function (and method, closure) in a file, so two findings can be told to
   * be in the same function (see core/hybrid.ts).
   */
  functionLines?(text: string): [number, number][];
  /** Optional. Together these enable the cross-file wrapper report for this language. */
  localImports?(text: string, file: string): ImportRef[];
  resolveImport?(from: string, specifier: string, known: ReadonlySet<string>): string | undefined;
}
