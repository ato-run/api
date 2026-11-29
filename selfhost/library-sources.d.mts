// Types for the plain-JavaScript Library add-source module, which the info
// route in app.ts imports. The module is shared with the host CLI, so it stays
// .mjs.
export type LibraryAddSource =
  | { kind: "import" }
  | { kind: "link"; id: string; label: string; url: string };

export const MAX_LIBRARY_SOURCES: number;
export const DEFAULT_LIBRARY_SOURCES: readonly LibraryAddSource[];

export function validateLibrarySources(value: unknown): LibraryAddSource[];
export function readLibrarySources(db: D1Database): Promise<LibraryAddSource[]>;
export function setLibrarySources(
  db: D1Database,
  value: unknown,
): Promise<LibraryAddSource[]>;
export function clearLibrarySources(db: D1Database): Promise<LibraryAddSource[]>;
export function describeLibrarySources(sources: LibraryAddSource[]): {
  add_sources: LibraryAddSource[];
};
