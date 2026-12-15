import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { groupedBy } from '../../core/file-index.ts';

// Local imports, used only to tell whether test-looking code is imported by production code (core/scope.ts).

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
