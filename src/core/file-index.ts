import { dirname } from 'node:path';

// The scanned files grouped by folder or by file name, for the languages' import readers (src/languages/*/imports.ts),
// which tell whether test-looking code is imported by production code (core/scope.ts).

/** The scanned files grouped by a key (their folder, their file name), built once for each set of scanned files. */
const groupings = new WeakMap<ReadonlySet<string>, Map<string, Map<string, string[]>>>();
export function groupedBy(known: ReadonlySet<string>, kind: 'folder' | 'name'): Map<string, string[]> {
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
