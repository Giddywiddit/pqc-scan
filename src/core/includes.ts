import { lstatSync, readFileSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import type { PlannedFile } from './scan.ts';
import { escape } from './syntax.ts';

/**
 * Files that config files include and the folder walk did not pick up (an nginx snippet without a .conf extension), each
 * read by the adapter of the file that includes it. A relative include is looked up from the including file's folder
 * and from the scanned folder; an absolute one (`/etc/nginx/snippets/ssl`) by its last parts inside the scanned folder.
 * `*` is expanded in the last part. Files outside the scanned folder are not read.
 */
export function includedFiles(root: string, planned: PlannedFile[], nameOf: (path: string) => string, maxBytes: number): PlannedFile[] {
  const known = new Set(planned.map((file) => file.path));
  const added: PlannedFile[] = [];
  const queue = planned.filter((file) => file.adapter.includes);
  const inside = (path: string) => !relative(root, path).startsWith('..') && !isAbsolute(relative(root, path));
  // Symbolic links are not followed, as the folder walk does not follow them: one could point outside the scanned folder.
  // That covers a link to a file and a link to a folder on the way to it (`linked-dir/site.conf`), so the folder the
  // file is in must be where its path says, with no link in between.
  const realRoot = realpathSync(root);
  const isFile = (path: string) => {
    try {
      return lstatSync(path).isFile() && realpathSync(dirname(path)) === join(realRoot, relative(root, dirname(path)));
    } catch {
      return false;
    }
  };
  const expand = (path: string): string[] => {
    const name = basename(path);
    if (!name.includes('*')) return isFile(path) ? [path] : [];
    const pattern = new RegExp(`^${name.split('*').map(escape).join('[^/]*')}$`);
    try {
      return readdirSync(dirname(path), { withFileTypes: true }).filter((entry) => entry.isFile() && pattern.test(entry.name)).map((entry) => join(dirname(path), entry.name)).filter(isFile).sort();
    } catch {
      return [];
    }
  };
  while (queue.length > 0) {
    const file = queue.shift()!;
    let text: string;
    try {
      if (statSync(file.path).size > maxBytes) continue;
      text = readFileSync(file.path, 'utf8');
    } catch {
      continue;
    }
    for (const written of file.adapter.includes!(text, file.name)) {
      const parts = written.split(/[\\/]/).filter(Boolean);
      const candidates = isAbsolute(written) || written.startsWith('/')
        ? parts.slice(0, -1).map((_, index) => join(root, ...parts.slice(index)))
        : [resolve(dirname(file.path), written), resolve(root, written)];
      const found = candidates.filter(inside).map(expand).find((paths) => paths.length > 0) ?? [];
      for (const path of found) {
        if (known.has(path)) continue;
        known.add(path);
        const included = { path, name: nameOf(path), adapter: file.adapter };
        added.push(included);
        queue.push(included);
      }
    }
  }
  return added;
}
