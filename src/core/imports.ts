import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, sep } from 'node:path';

// Local imports for languages without a cross-file wrapper report, used only to tell whether test-looking code is
// imported by production code (core/scope.ts). Each returns full paths among the scanned files (`known`).

/** The scanned files grouped by a key (their folder, their file name), built once for each set of scanned files. */
const groupings = new WeakMap<ReadonlySet<string>, Map<string, Map<string, string[]>>>();
function groupedBy(known: ReadonlySet<string>, kind: 'folder' | 'name'): Map<string, string[]> {
  if (!groupings.has(known)) groupings.set(known, new Map());
  const cache = groupings.get(known)!;
  if (!cache.has(kind)) {
    const groups = new Map<string, string[]>();
    for (const file of known) {
      const key = kind === 'folder' ? dirname(file) : file.slice(dirname(file).length + 1);
      groups.set(key, [...(groups.get(key) ?? []), file]);
    }
    cache.set(kind, groups);
  }
  return cache.get(kind)!;
}

/**
 * Python modules by dotted name, for each set of scanned files: `/r/src/myapp/testing/keys.py` is `keys`,
 * `testing.keys`, `myapp.testing.keys` and so on, each with the folder its top package is in (`/r/src/myapp/testing`,
 * `/r/src/myapp`, `/r/src`).
 */
interface PythonModule { file: string; base: string }
const pythonIndexes = new WeakMap<ReadonlySet<string>, Map<string, PythonModule[]>>();
function pythonIndex(known: ReadonlySet<string>): Map<string, PythonModule[]> {
  let index = pythonIndexes.get(known);
  if (index) return index;
  index = new Map();
  for (const path of known) {
    if (!/\.pyw?$/.test(path)) continue;
    const parts = path.replace(/\.pyw?$/, '').split(sep);
    if (parts.at(-1) === '__init__') parts.pop();
    for (let start = parts.length - 1; start >= 1; start--) {
      const name = parts.slice(start).join('.');
      index.set(name, [...(index.get(name) ?? []), { file: path, base: parts.slice(0, start).join(sep) || sep }]);
    }
  }
  pythonIndexes.set(known, index);
  return index;
}

/** The scanned Python files a file imports: `import a.b`, `from a.b import c` (c may be a module), and relative imports. */
export function pythonImports(text: string, path: string, known: ReadonlySet<string>): string[] {
  const index = pythonIndex(known);
  // Parenthesised and backslash-continued import lists are joined onto one line first.
  const source = text.replace(/\(([^()]*)\)/g, (_, inner: string) => inner.replace(/\s*\n\s*/g, ' ')).replace(/\\\r?\n/g, ' ');
  const found = new Set<string>();
  // Only a module whose top package is in the importing file's folder or one above it, as Python's search path would
  // find it, so `import keys` does not match every keys.py in the project.
  const folder = dirname(path);
  const reachable = (base: string) => folder === base || folder.startsWith(base.endsWith(sep) ? base : `${base}${sep}`);
  const add = (name: string) => index.get(name)?.filter((module) => reachable(module.base)).forEach((module) => found.add(module.file));
  for (const match of source.matchAll(/^\s*import\s+([^#\n]+)/gm)) {
    for (const item of match[1].split(',')) add(item.trim().split(/\s+as\s+/)[0]);
  }
  for (const match of source.matchAll(/^\s*from\s+(\.*)([\w.]*)\s+import\s+([^#\n]+)/gm)) {
    const [, dots, module, names] = match;
    // A relative import names a module from the importing file's package, by path rather than by dotted name.
    if (dots) {
      let parent = folder;
      for (let up = 1; up < dots.length; up++) parent = dirname(parent);
      const local = join(parent, ...module.split('.').filter(Boolean));
      const files = [`${local}.py`, join(local, '__init__.py')].filter((file) => known.has(file));
      files.forEach((file) => found.add(file));
      for (const name of names.split(',').map((item) => item.trim().split(/\s+as\s+/)[0])) {
        [`${join(local, name)}.py`, join(local, name, '__init__.py')].filter((file) => known.has(file)).forEach((file) => found.add(file));
      }
      continue;
    }
    add(module);
    for (const name of names.split(',')) add(`${module}.${name.trim().split(/\s+as\s+/)[0]}`);
  }
  found.delete(path);
  return [...found];
}

/** go.mod files by folder: the module path, or null where there is none. */
const goModules = new Map<string, { folder: string; module: string } | null>();
function goModuleOf(folder: string): { folder: string; module: string } | null {
  if (goModules.has(folder)) return goModules.get(folder)!;
  const file = join(folder, 'go.mod');
  let found: { folder: string; module: string } | null = null;
  if (existsSync(file)) {
    const module = /^\s*module\s+"?([^\s"]+)"?/m.exec(readFileSync(file, 'utf8'))?.[1];
    found = module ? { folder, module } : null;
  } else if (dirname(folder) !== folder) found = goModuleOf(dirname(folder));
  goModules.set(folder, found);
  return found;
}

/** The scanned Go files of the packages a file imports from its own module (a package is every .go file in a folder). */
export function goImports(text: string, path: string, known: ReadonlySet<string>): string[] {
  const owner = goModuleOf(dirname(path));
  if (!owner) return [];
  // `import "x"`, `import name "x"`, and each line of an `import ( ... )` block.
  const single = [...text.matchAll(/^\s*import\s+(?:[\w.]+\s+)?"([^"]+)"/gm)].map((match) => match[1]);
  const grouped = [...text.matchAll(/^\s*import\s*\(([^)]*)\)/gm)].flatMap((match) => [...match[1].matchAll(/^\s*(?:[\w.]+\s+)?"([^"]+)"/gm)].map((item) => item[1]));
  const imports = [...single, ...grouped];
  const folders = new Set(imports.filter((item) => item === owner.module || item.startsWith(`${owner.module}/`))
    .map((item) => join(owner.folder, ...item.slice(owner.module.length).split('/').filter(Boolean))));
  const byFolder = groupedBy(known, 'folder');
  return [...folders].flatMap((folder) => byFolder.get(folder) ?? []).filter((file) => file.endsWith('.go') && file !== path && !file.endsWith('_test.go'));
}

// A Rust `mod name;` with the attributes before it: `#[cfg(test)]` (compiled only for tests) and `#[path = "x.rs"]`.
const RUST_MOD = /^((?:[ \t]*#\[[^\]\n]*\][ \t]*\n?)*)[ \t]*(?:pub(?:\([^)\n]*\))?\s+)?mod\s+(\w+)\s*;/gm;

/**
 * The scanned Rust files a file brings into its crate with `mod name;`, each with whether the declaration is
 * `#[cfg(test)]` (compiled only for tests). `lib.rs`, `main.rs` and `mod.rs` declare modules beside them; `foo.rs`
 * declares them in `foo/`; `#[path = "x.rs"]` names the file from the declaring file's folder.
 */
export function rustModuleDeclarations(text: string, path: string, known: ReadonlySet<string>): { file: string; test: boolean }[] {
  const folder = dirname(path);
  const name = path.slice(folder.length + 1);
  const base = /^(lib|main|mod)\.rs$/.test(name) ? folder : join(folder, name.replace(/\.rs$/, ''));
  return [...text.matchAll(RUST_MOD)].flatMap(([, attributes, module]) => {
    const test = /#\[\s*cfg\s*\(\s*test\s*\)\s*\]/.test(attributes);
    const custom = /#\[\s*path\s*=\s*"([^"]+)"\s*\]/.exec(attributes)?.[1];
    const candidates = custom ? [join(folder, custom)] : [join(base, `${module}.rs`), join(base, module, 'mod.rs')];
    return candidates.filter((file) => known.has(file)).map((file) => ({ file, test }));
  });
}

/** The Rust files a file declares as modules outside `#[cfg(test)]`: compiled into the product, wherever they are. */
export function rustModules(text: string, path: string, known: ReadonlySet<string>): string[] {
  return rustModuleDeclarations(text, path, known).filter((item) => !item.test).map((item) => item.file);
}

/**
 * The scanned files a C or C++ file includes with `#include "..."`: beside it first, as compilers look, then any
 * scanned file whose path ends with the name written, since the build's include folders are not known.
 * `#include <...>` is for system and library headers, so it is not followed.
 */
export function cIncludes(text: string, path: string, known: ReadonlySet<string>): string[] {
  return [...text.matchAll(/^[ \t]*#[ \t]*include[ \t]*"([^"\n]+)"/gm)].flatMap(([, written]) => {
    const beside = join(dirname(path), written);
    if (known.has(beside)) return [beside];
    const tail = `${sep}${written.split('/').join(sep)}`;
    return (groupedBy(known, 'name').get(written.slice(written.lastIndexOf('/') + 1)) ?? []).filter((file) => file.endsWith(tail));
  });
}
