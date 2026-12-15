import { dirname, join, sep } from 'node:path';
import { groupedBy } from '../../core/file-index.ts';

// Local includes, used only to tell whether test-looking code is included by production code (core/scope.ts). Shared
// by the C and C++ readers.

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
