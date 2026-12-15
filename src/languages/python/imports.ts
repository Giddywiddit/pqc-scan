import { dirname, join, sep } from 'node:path';

// Local imports, used only to tell whether test-looking code is imported by production code (core/scope.ts).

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
