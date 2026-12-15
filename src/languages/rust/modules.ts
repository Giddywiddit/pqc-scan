import { dirname, join } from 'node:path';

// Rust modules: which files a crate compiles, and which only for tests (see the adapter's `finish`), used to tell
// whether test-looking code ships (core/scope.ts).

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
