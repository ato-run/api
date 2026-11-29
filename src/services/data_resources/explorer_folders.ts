/**
 * The Data Explorer's own arrangement: folders per owner scope, the folder a
 * Resource is placed in, and the default App a person opens a Resource with.
 *
 * These rows are arrangement metadata only. A folder never grants access to a
 * Resource: the folder contents and the search go through `listDataResources`,
 * so the same access rule the ordinary listing enforces stays the only one, and
 * opening a Resource re-authorizes through `authorizeResource`. Moving a
 * Resource between folders changes no `data_resources`, Binding or Grant row and
 * does not bump `access_epoch`.
 *
 * The module is written against the plain D1Database API, so a hosted
 * deployment and a self-hosted Coordinator run this exact code: the Coordinator
 * passes its local D1 adapter.
 */
import { ulid } from "ulid";

import { authorizeResource, instanceUseSql } from "./authorize";
import {
  DataResourceError,
  type ResourceActor,
  type ResourceContext,
} from "./contract";
import {
  listDataResources,
  type DataResourceExplorerScope,
  type DataResourceListSort,
} from "./management";
import { selfhostOrganizationOwners } from "./organization_ownership";
import { resolveAppPresentation } from "../compute_instances/presentation";

/** The design document's depth limit, counting a root folder as level 1. */
export const EXPLORER_MAX_FOLDER_DEPTH = 32;
const MAX_FOLDER_NAME_LENGTH = 100;
const MAX_SEARCH_RESULTS = 50;
const MAX_SEARCH_QUERY_LENGTH = 200;
/** Control characters, including the line breaks a single-line name cannot hold. */
const CONTROL = new RegExp("[\\u0000-\\u001F\\u007F]", "u");

/**
 * One owner scope of the Explorer. `shared` is a view, not a scope: it has no
 * folders, because 共有データ is what somebody else owns.
 */
export type ExplorerScope =
  | { kind: "user"; id: string }
  | { kind: "organization"; id: string }
  | { kind: "shared" };

const SCOPE_PATTERN = /^(user|organization):([^:\s]{1,200})$/u;

/** Strict: `user:<id>`, `organization:<id>` or `shared`; anything else is 400. */
export function parseExplorerScope(raw: string): ExplorerScope {
  if (raw === "shared") return { kind: "shared" };
  const match = SCOPE_PATTERN.exec(raw);
  if (!match) throw new DataResourceError("invalid_scope", 400);
  return {
    kind: match[1] as "user" | "organization",
    id: match[2],
  };
}

export function explorerScopeValue(scope: ExplorerScope): string {
  return scope.kind === "shared" ? "shared" : scope.kind + ":" + scope.id;
}

type FolderRow = {
  folder_id: string;
  parent_id: string | null;
  name: string;
  name_key: string;
  updated_at: string;
};

type ScopedFolderRow = FolderRow & {
  scope_kind: "user" | "organization";
  scope_id: string;
};

type FolderItem = {
  folder_id: string;
  parent_id: string | null;
  name: string;
  updated_at: string;
};

const folderItem = (row: FolderRow): FolderItem => ({
  folder_id: row.folder_id,
  parent_id: row.parent_id,
  name: row.name,
  updated_at: row.updated_at,
});

/** The folders of one owner scope, flat. */
async function scopeFolders(
  db: D1Database,
  scope: ExplorerScope,
): Promise<FolderRow[]> {
  if (scope.kind === "shared") return [];
  return (
    await db
      .prepare(
        `SELECT id AS folder_id,parent_id,name,name_key,updated_at
           FROM data_explorer_folders WHERE scope_kind=? AND scope_id=?
          ORDER BY name_key,id`,
      )
      .bind(scope.kind, scope.id)
      .all<FolderRow>()
  ).results;
}

/** One folder by id, whichever scope it is in; used after a caller named it. */
async function folderAnywhere(
  db: D1Database,
  folderId: string,
): Promise<ScopedFolderRow | null> {
  return db
    .prepare(
      `SELECT id AS folder_id,parent_id,name,name_key,updated_at,scope_kind,scope_id
         FROM data_explorer_folders WHERE id=?`,
    )
    .bind(folderId)
    .first<ScopedFolderRow>();
}

/** May this actor look at (and arrange) this scope? */
async function scopeAccess(
  db: D1Database,
  actor: ResourceActor,
  scope: ExplorerScope,
): Promise<{ view: boolean; manage: boolean }> {
  if (scope.kind === "user") {
    const own = scope.id === actor.userId;
    return { view: own, manage: own };
  }
  if (scope.kind === "shared") return { view: true, manage: false };
  const membership = await db
    .prepare("SELECT role FROM member WHERE organizationId=? AND userId=?")
    .bind(scope.id, actor.userId)
    .first<{ role: string }>();
  if (!membership) return { view: false, manage: false };
  return {
    view: true,
    manage: membership.role === "owner" || membership.role === "admin",
  };
}

/**
 * A scope the actor may not LOOK at does not exist for them: the design
 * document answers `folder_not_found` for a scope outside their authority,
 * never a hint that somebody else's tree is there.
 */
async function requireScopeView(
  db: D1Database,
  actor: ResourceActor,
  scope: ExplorerScope,
): Promise<{ manage: boolean }> {
  const access = await scopeAccess(db, actor, scope);
  if (!access.view) throw new DataResourceError("folder_not_found", 404);
  return access;
}

/** Viewing is not arranging: a plain organization member is refused here. */
async function requireScopeManage(
  db: D1Database,
  actor: ResourceActor,
  scope: ExplorerScope,
): Promise<{ manage: boolean }> {
  const access = await requireScopeView(db, actor, scope);
  if (!access.manage) throw new DataResourceError("folder_forbidden", 403);
  return access;
}

/** The design document's name rule: trimmed, 1-100 characters, no control characters. */
function normalizedFolderName(raw: string): {
  name: string;
  nameKey: string;
} {
  const name = raw.trim();
  const length = [...name].length;
  if (length < 1 || length > MAX_FOLDER_NAME_LENGTH || CONTROL.test(name))
    throw new DataResourceError("invalid_folder_name", 400);
  return { name, nameKey: name.toLowerCase() };
}

function isUniqueViolation(error: unknown): boolean {
  return (
    error instanceof Error && /UNIQUE constraint failed/iu.test(error.message)
  );
}

/** The chain of folders from the scope's root down to (and including) `id`. */
function pathTo(
  folders: FolderRow[],
  folderId: string,
): { folder_id: string; name: string }[] {
  const byId = new Map(folders.map((folder) => [folder.folder_id, folder]));
  const path: { folder_id: string; name: string }[] = [];
  let current = byId.get(folderId);
  // Bounded walk: a well-formed tree cannot be deeper than the limit, and a
  // corrupted parent chain must not loop forever.
  for (let step = 0; current && step < EXPLORER_MAX_FOLDER_DEPTH + 1; step += 1) {
    path.unshift({ folder_id: current.folder_id, name: current.name });
    current = current.parent_id ? byId.get(current.parent_id) : undefined;
  }
  return path;
}

/** Level of `folderId` in its tree; a root folder is level 1. */
function depthOf(folders: FolderRow[], folderId: string): number {
  const byId = new Map(folders.map((folder) => [folder.folder_id, folder]));
  let depth = 0;
  let current: FolderRow | undefined = byId.get(folderId);
  for (let step = 0; current && step < EXPLORER_MAX_FOLDER_DEPTH + 1; step += 1) {
    depth += 1;
    current = current.parent_id ? byId.get(current.parent_id) : undefined;
  }
  return depth;
}

/** `rootId` and every folder below it, by id. */
function subtreeIds(folders: FolderRow[], rootId: string): Set<string> {
  const children = new Map<string | null, FolderRow[]>();
  for (const folder of folders) {
    const siblings = children.get(folder.parent_id) ?? [];
    siblings.push(folder);
    children.set(folder.parent_id, siblings);
  }
  const found = new Set<string>();
  const pending = [rootId];
  while (pending.length) {
    const id = pending.pop()!;
    if (found.has(id)) continue;
    found.add(id);
    for (const child of children.get(id) ?? []) pending.push(child.folder_id);
  }
  return found;
}

/** Height of a subtree: 1 for a leaf folder. */
function subtreeHeight(folders: FolderRow[], rootId: string): number {
  const children = new Map<string | null, FolderRow[]>();
  for (const folder of folders) {
    const siblings = children.get(folder.parent_id) ?? [];
    siblings.push(folder);
    children.set(folder.parent_id, siblings);
  }
  let height = 0;
  const pending: [string, number][] = [[rootId, 1]];
  while (pending.length) {
    const [id, level] = pending.pop()!;
    height = Math.max(height, level);
    for (const child of children.get(id) ?? []) pending.push([child.folder_id, level + 1]);
  }
  return height;
}

/** The account's display name, by the exact rule the listing names an owner. */
export async function explorerAccountName(
  db: D1Database,
  userId: string,
): Promise<string> {
  const row = await db
    .prepare(
      `SELECT CASE WHEN TRIM(COALESCE(name,''))<>'' AND LOWER(TRIM(name))<>LOWER(COALESCE(email,''))
          THEN name
          WHEN instr(COALESCE(email,''),'@')>0 THEN substr(email,1,instr(email,'@')-1)
          ELSE '' END AS name
        FROM user WHERE id=?`,
    )
    .bind(userId)
    .first<{ name: string }>();
  return row?.name ?? "";
}

type MembershipRow = { id: string; name: string; role: string };

async function actorMemberships(
  db: D1Database,
  userId: string,
): Promise<MembershipRow[]> {
  return (
    await db
      .prepare(
        `SELECT o.id,o.name,m.role FROM member m JOIN organization o ON o.id=m.organizationId
          WHERE m.userId=? ORDER BY o.name COLLATE NOCASE,o.id`,
      )
      .bind(userId)
      .all<MembershipRow>()
  ).results;
}

/**
 * GET /roots: the actor's own root, one per current organization membership,
 * then the virtual 共有データ view.
 */
export async function explorerRoots(db: D1Database, actor: ResourceActor) {
  const [name, memberships] = await Promise.all([
    explorerAccountName(db, actor.userId),
    actorMemberships(db, actor.userId),
  ]);
  const manageable = (role: string) => role === "owner" || role === "admin";
  return {
    roots: [
      {
        scope: "user:" + actor.userId,
        kind: "user" as const,
        name,
        can_manage: true,
      },
      ...memberships.map((membership) => ({
        scope: "organization:" + membership.id,
        kind: "organization" as const,
        name: membership.name,
        can_manage: manageable(membership.role),
      })),
      {
        scope: "shared",
        kind: "shared" as const,
        name: "Shared",
        can_manage: false,
      },
    ],
  };
}

/** GET /folders: every folder of one scope, flat. */
export async function explorerListFolders(
  db: D1Database,
  actor: ResourceActor,
  rawScope: string,
) {
  const scope = parseExplorerScope(rawScope);
  const access = await requireScopeView(db, actor, scope);
  return {
    scope: explorerScopeValue(scope),
    can_manage: access.manage,
    folders: (await scopeFolders(db, scope)).map(folderItem),
  };
}

/** The parent named by a request, resolved inside the SAME scope. */
async function targetFolder(
  db: D1Database,
  scope: ExplorerScope,
  folders: FolderRow[],
  folderId: string,
): Promise<FolderRow & { depth: number }> {
  const folder = folders.find((row) => row.folder_id === folderId);
  if (folder) return { ...folder, depth: depthOf(folders, folder.folder_id) };
  const elsewhere = await folderAnywhere(db, folderId);
  if (elsewhere) throw new DataResourceError("folder_scope_mismatch", 409);
  throw new DataResourceError("folder_not_found", 404);
}

/** POST /folders */
export async function explorerCreateFolder(
  db: D1Database,
  actor: ResourceActor,
  input: { scope: string; parent_id: string | null; name: string },
) {
  const scope = parseExplorerScope(input.scope);
  if (scope.kind === "shared")
    throw new DataResourceError("invalid_scope", 400);
  const access = await requireScopeManage(db, actor, scope);
  const { name, nameKey } = normalizedFolderName(input.name);
  const folders = await scopeFolders(db, scope);
  const parentId = input.parent_id ?? null;
  const depth = parentId
    ? (await targetFolder(db, scope, folders, parentId)).depth + 1
    : 1;
  if (depth > EXPLORER_MAX_FOLDER_DEPTH)
    throw new DataResourceError("folder_depth_exceeded", 409);
  if (
    folders.some(
      (folder) =>
        (folder.parent_id ?? null) === parentId && folder.name_key === nameKey,
    )
  )
    throw new DataResourceError("folder_name_taken", 409);
  const id = "dfol_" + ulid();
  try {
    await db
      .prepare(
        `INSERT INTO data_explorer_folders(id,scope_kind,scope_id,parent_id,name,name_key,created_by,created_at,updated_at)
         VALUES(?,?,?,?,?,?,?,datetime('now'),datetime('now'))`,
      )
      .bind(id, scope.kind, scope.id, parentId, name, nameKey, actor.userId)
      .run();
  } catch (error) {
    if (isUniqueViolation(error))
      throw new DataResourceError("folder_name_taken", 409);
    throw error;
  }
  const created = (await scopeFolders(db, scope)).find(
    (folder) => folder.folder_id === id,
  );
  return {
    scope: explorerScopeValue(scope),
    can_manage: access.manage,
    folder: created ? folderItem(created) : null,
  };
}

/**
 * PATCH /folders/:folderId: rename and/or move inside the same scope. A move
 * never crosses scopes, never enters the folder itself or a descendant, and
 * never pushes the resulting depth past the limit.
 */
export async function explorerUpdateFolder(
  db: D1Database,
  actor: ResourceActor,
  folderId: string,
  input: { name?: string; parent_id?: string | null },
) {
  const folder = await folderAnywhere(db, folderId);
  if (!folder) throw new DataResourceError("folder_not_found", 404);
  const scope: ExplorerScope = {
    kind: folder.scope_kind,
    id: folder.scope_id,
  };
  const access = await requireScopeManage(db, actor, scope);
  const folders = await scopeFolders(db, scope);
  const current = folders.find((row) => row.folder_id === folder.folder_id);
  if (!current) throw new DataResourceError("folder_not_found", 404);
  const name = input.name === undefined
    ? { name: current.name, nameKey: current.name_key }
    : normalizedFolderName(input.name);
  const parentId =
    input.parent_id === undefined ? current.parent_id : input.parent_id;
  if (parentId !== null) {
    if (parentId === folder.folder_id)
      throw new DataResourceError("folder_cycle", 409);
    const target = await targetFolder(db, scope, folders, parentId);
    if (subtreeIds(folders, folder.folder_id).has(parentId))
      throw new DataResourceError("folder_cycle", 409);
    const deepest =
      target.depth + subtreeHeight(folders, folder.folder_id);
    if (deepest > EXPLORER_MAX_FOLDER_DEPTH)
      throw new DataResourceError("folder_depth_exceeded", 409);
  }
  if (
    folders.some(
      (row) =>
        row.folder_id !== folder.folder_id &&
        (row.parent_id ?? null) === parentId &&
        row.name_key === name.nameKey,
    )
  )
    throw new DataResourceError("folder_name_taken", 409);
  try {
    await db
      .prepare(
        `UPDATE data_explorer_folders SET name=?,name_key=?,parent_id=?,updated_at=datetime('now')
          WHERE id=? AND scope_kind=? AND scope_id=?`,
      )
      .bind(
        name.name,
        name.nameKey,
        parentId,
        folder.folder_id,
        folder.scope_kind,
        folder.scope_id,
      )
      .run();
  } catch (error) {
    if (isUniqueViolation(error))
      throw new DataResourceError("folder_name_taken", 409);
    throw error;
  }
  const updated = (await scopeFolders(db, scope)).find(
    (row) => row.folder_id === folder.folder_id,
  );
  return {
    scope: explorerScopeValue(scope),
    can_manage: access.manage,
    folder: updated ? folderItem(updated) : null,
  };
}

/**
 * DELETE /folders/:folderId: the folder and its descendants go; the Resources
 * inside move to the deleted folder's parent (or to the root, where the
 * placement row is removed). One batch, so a reader never sees a Resource in a
 * folder that is already gone.
 */
export async function explorerDeleteFolder(
  db: D1Database,
  actor: ResourceActor,
  folderId: string,
) {
  const folder = await folderAnywhere(db, folderId);
  if (!folder) throw new DataResourceError("folder_not_found", 404);
  const scope: ExplorerScope = {
    kind: folder.scope_kind,
    id: folder.scope_id,
  };
  await requireScopeManage(db, actor, scope);
  const folders = await scopeFolders(db, scope);
  const deleted = subtreeIds(folders, folder.folder_id);
  const parentId = folder.parent_id;
  // The subtree is selected by the root id inside SQLite, so the statement
  // stays below D1's bound-parameter limit however large the tree is.
  const subtree = (alias: string) =>
    `(WITH RECURSIVE ${alias}(id) AS (
        SELECT id FROM data_explorer_folders WHERE id=? AND scope_kind=? AND scope_id=?
        UNION ALL
        SELECT f.id FROM data_explorer_folders f JOIN ${alias} ON f.parent_id=${alias}.id
         WHERE f.scope_kind=? AND f.scope_id=?)
      SELECT id FROM ${alias})`;
  const statements = parentId
    ? [
        db
          .prepare(
            `UPDATE data_explorer_placements SET folder_id=?,placed_by=?,updated_at=datetime('now')
              WHERE folder_id IN ${subtree("sub")}`,
          )
          .bind(
            parentId,
            actor.userId,
            folder.folder_id,
            folder.scope_kind,
            folder.scope_id,
            folder.scope_kind,
            folder.scope_id,
          ),
        db
          .prepare("DELETE FROM data_explorer_folders WHERE id=?")
          .bind(folder.folder_id),
      ]
    : [
        db
          .prepare(
            `DELETE FROM data_explorer_placements WHERE folder_id IN ${subtree("sub")}`,
          )
          .bind(
            folder.folder_id,
            folder.scope_kind,
            folder.scope_id,
            folder.scope_kind,
            folder.scope_id,
          ),
        db
          .prepare("DELETE FROM data_explorer_folders WHERE id=?")
          .bind(folder.folder_id),
      ];
  const [placements] = await db.batch(statements);
  return {
    deleted_folders: deleted.size,
    moved_resources: placements.meta?.changes ?? 0,
    moved_to: parentId,
  };
}

type ContentsOptions = {
  scope: string;
  folder: string | null;
  after?: string;
  limit?: number;
  sort?: DataResourceListSort;
};

/** The scope's listing options for `listDataResources`. */
function explorerListScope(
  scope: ExplorerScope,
): DataResourceExplorerScope {
  if (scope.kind === "shared") return { kind: "shared" };
  if (scope.kind === "user") return { kind: "user" };
  return { kind: "organization", organizationId: scope.id };
}

/** GET /contents */
export async function explorerContents(
  db: D1Database,
  actor: ResourceActor,
  input: ContentsOptions,
) {
  const scope = parseExplorerScope(input.scope);
  const access = await requireScopeView(db, actor, scope);
  if (scope.kind === "shared") {
    if (input.folder)
      throw new DataResourceError("folder_not_found", 404);
    const page = await listDataResources(db, actor, {
      after: input.after,
      limit: input.limit,
      sort: input.sort,
      explorerScope: { kind: "shared" },
      explorerFolder: null,
    });
    return {
      scope: "shared",
      folder: null,
      path: [],
      can_manage: false,
      folders: [],
      resources: page.resources,
      next_cursor: page.next_cursor,
    };
  }
  const folders = await scopeFolders(db, scope);
  const current = input.folder
    ? (folders.find((row) => row.folder_id === input.folder) ?? null)
    : null;
  if (input.folder && !current)
    throw new DataResourceError("folder_not_found", 404);
  const parentId = current ? current.folder_id : null;
  const children = folders
    .filter((row) => (row.parent_id ?? null) === parentId)
    .map(folderItem);
  const page = await listDataResources(db, actor, {
    after: input.after,
    limit: input.limit,
    sort: input.sort,
    explorerScope: explorerListScope(scope),
    explorerFolder: parentId,
  });
  return {
    scope: explorerScopeValue(scope),
    folder: current
      ? { folder_id: current.folder_id, name: current.name }
      : null,
    path: current ? pathTo(folders, current.folder_id) : [],
    can_manage: access.manage,
    folders: children,
    resources: page.resources,
    next_cursor: page.next_cursor,
  };
}

/** Where each of these Resources is placed, and in which scope that folder is. */
async function placementsFor(
  db: D1Database,
  resourceIds: string[],
): Promise<
  Map<string, { folder_id: string; scope_kind: "user" | "organization"; scope_id: string }>
> {
  const placements = new Map<
    string,
    { folder_id: string; scope_kind: "user" | "organization"; scope_id: string }
  >();
  const ids = [...new Set(resourceIds)];
  for (let index = 0; index < ids.length; index += 90) {
    const chunk = ids.slice(index, index + 90);
    const rows = (
      await db
        .prepare(
          `SELECT p.resource_id,p.folder_id,f.scope_kind,f.scope_id
             FROM data_explorer_placements p JOIN data_explorer_folders f ON f.id=p.folder_id
            WHERE p.resource_id IN (${chunk.map(() => "?").join(",")})`,
        )
        .bind(...chunk)
        .all<{
          resource_id: string;
          folder_id: string;
          scope_kind: "user" | "organization";
          scope_id: string;
        }>()
    ).results;
    for (const row of rows)
      placements.set(row.resource_id, {
        folder_id: row.folder_id,
        scope_kind: row.scope_kind,
        scope_id: row.scope_id,
      });
  }
  return placements;
}

type ListedResource = Record<string, unknown> & {
  resource_id: string;
  display_name: string | null;
  folder_id?: string | null;
  owner: { kind: string; display_name: string | null };
};

/**
 * GET /search: folders (in every scope the actor may look at) and Resources
 * (through the existing listing's `q`), each carrying its scope and path.
 */
export async function explorerSearch(
  db: D1Database,
  actor: ResourceActor,
  rawQuery: string,
) {
  const query = rawQuery.trim();
  if (query.length < 1 || query.length > MAX_SEARCH_QUERY_LENGTH)
    throw new DataResourceError("invalid_search_query", 400);
  const nameKey = query.toLowerCase();
  const escaped = nameKey.replace(/[\\%_]/gu, (character) => "\\" + character);
  const memberships = await actorMemberships(db, actor.userId);
  type FolderScope =
    | { kind: "user"; id: string }
    | { kind: "organization"; id: string };
  const scopes: FolderScope[] = [
    { kind: "user", id: actor.userId },
    ...memberships.map(
      (membership): FolderScope => ({
        kind: "organization",
        id: membership.id,
      }),
    ),
  ];
  const folderMaps = new Map<string, FolderRow[]>();
  const folderMapsFor = async (scope: ExplorerScope) => {
    const key = explorerScopeValue(scope);
    let folders = folderMaps.get(key);
    if (!folders) {
      folders = await scopeFolders(db, scope);
      folderMaps.set(key, folders);
    }
    return folders;
  };
  const matchedFolders: {
    folder_id: string;
    parent_id: string | null;
    name: string;
    updated_at: string;
    scope: string;
    path: { folder_id: string; name: string }[];
  }[] = [];
  for (const scope of scopes) {
    const rows = (
      await db
        .prepare(
          `SELECT id AS folder_id,parent_id,name,updated_at FROM data_explorer_folders
            WHERE scope_kind=? AND scope_id=? AND name_key LIKE ? ESCAPE '\\'
            ORDER BY name_key,id LIMIT ${MAX_SEARCH_RESULTS}`,
        )
        .bind(scope.kind, scope.id, "%" + escaped + "%")
        .all<{
          folder_id: string;
          parent_id: string | null;
          name: string;
          updated_at: string;
        }>()
    ).results;
    if (!rows.length) continue;
    const folders = await folderMapsFor(scope);
    for (const row of rows)
      matchedFolders.push({
        ...row,
        scope: explorerScopeValue(scope),
        path: pathTo(folders, row.folder_id),
      });
  }
  matchedFolders.sort(
    (left, right) =>
      left.name.localeCompare(right.name) ||
      left.folder_id.localeCompare(right.folder_id),
  );
  // The existing listing's q, once as the person's own/organization view and
  // once as 共有データ, so "all readable" includes what another person shared.
  const [owned, shared] = await Promise.all([
    listDataResources(db, actor, { q: query, limit: MAX_SEARCH_RESULTS }),
    listDataResources(db, actor, {
      q: query,
      limit: MAX_SEARCH_RESULTS,
      owner: "shared",
    }),
  ]);
  const resources: ListedResource[] = [];
  const seen = new Set<string>();
  for (const row of [...owned.resources, ...shared.resources] as ListedResource[]) {
    if (seen.has(row.resource_id)) continue;
    seen.add(row.resource_id);
    const owner = row.owner ?? { kind: "user", display_name: null };
    let scopeValue = "shared";
    if (owner.kind === "personal") scopeValue = "user:" + actor.userId;
    else if (owner.kind === "organization" && typeof row.owner_id === "string")
      scopeValue = "organization:" + row.owner_id;
    resources.push({
      ...row,
      scope: scopeValue,
      path: [],
      folder_id: null,
    });
  }
  const placements = await placementsFor(
    db,
    resources.map((row) => row.resource_id),
  );
  for (const row of resources) {
    const placement = placements.get(row.resource_id);
    if (!placement) continue;
    if (placement.scope_kind + ":" + placement.scope_id !== row.scope)
      continue;
    const folders = await folderMapsFor({
      kind: placement.scope_kind,
      id: placement.scope_id,
    });
    row.folder_id = placement.folder_id;
    row.path = pathTo(folders, placement.folder_id);
  }
  return {
    folders: matchedFolders.slice(0, MAX_SEARCH_RESULTS),
    resources: resources.slice(0, MAX_SEARCH_RESULTS),
  };
}

/** The Resource's reported owner scope (the Explorer's notion of who owns it). */
async function resourceScope(
  db: D1Database,
  resourceId: string,
): Promise<ExplorerScope> {
  const row = await db
    .prepare(
      `SELECT r.id,r.owner_kind,r.owner_id,r.billing_user_id,oo.organization_id
         FROM data_resources r
         LEFT JOIN data_resource_organization_owners oo ON oo.resource_id=r.id
        WHERE r.id=? AND r.status='active'`,
    )
    .bind(resourceId)
    .first<{
      id: string;
      owner_kind: "user" | "instance";
      owner_id: string;
      billing_user_id: string;
      organization_id: string | null;
    }>();
  if (!row) throw new DataResourceError("data_resource_unavailable", 404);
  // The REPORTED owner: the hosted relation first, then the relation a
  // self-hosted installation records (installed as a policy there).
  if (row.organization_id !== null)
    return { kind: "organization", id: row.organization_id };
  const owners = await selfhostOrganizationOwners(db, [row.id]);
  const organizationId = owners.get(row.id);
  if (organizationId !== undefined)
    return { kind: "organization", id: organizationId };
  const ownerId =
    row.owner_kind === "instance" ? row.billing_user_id : row.owner_id;
  return { kind: "user", id: ownerId };
}

/**
 * PUT /placements/:resourceId: place (or unplace) a Resource. The Resource has
 * to be one the actor may MANAGE, and the destination has to be in that same
 * scope; nothing about the Resource, its Bindings or its Grants changes.
 */
export async function explorerPlaceResource(
  db: D1Database,
  actor: ResourceActor,
  resourceId: string,
  folderId: string | null,
) {
  const scope = await resourceScope(db, resourceId);
  const access = await scopeAccess(db, actor, scope);
  if (!access.view) throw new DataResourceError("folder_not_found", 404);
  if (!access.manage) throw new DataResourceError("folder_forbidden", 403);
  const context: ResourceContext = {
    ...actor,
    resourceId,
    kind: "resource",
  };
  await authorizeResource(db, context, "manage");
  if (folderId !== null) {
    const folder = await folderAnywhere(db, folderId);
    if (!folder) throw new DataResourceError("folder_not_found", 404);
    if (folder.scope_kind !== scope.kind || folder.scope_id !== scope.id)
      throw new DataResourceError("folder_scope_mismatch", 409);
    await db
      .prepare(
        `INSERT INTO data_explorer_placements(resource_id,folder_id,placed_by,updated_at)
         VALUES(?,?,?,datetime('now'))
         ON CONFLICT(resource_id) DO UPDATE SET
           folder_id=excluded.folder_id,placed_by=excluded.placed_by,updated_at=excluded.updated_at`,
      )
      .bind(resourceId, folderId, actor.userId)
      .run();
  } else {
    await db
      .prepare("DELETE FROM data_explorer_placements WHERE resource_id=?")
      .bind(resourceId)
      .run();
  }
  return { resource_id: resourceId, folder_id: folderId };
}

/** The Resource, if the actor may read it or manage it. */
async function readableResource(
  db: D1Database,
  actor: ResourceActor,
  resourceId: string,
) {
  const context: ResourceContext = {
    ...actor,
    resourceId,
    kind: "resource",
  };
  try {
    return await authorizeResource(db, context, "read");
  } catch (error) {
    if (!(error instanceof DataResourceError) || error.status !== 404)
      throw error;
    return authorizeResource(db, context, "manage");
  }
}

type CandidateRow = {
  instance_id: string;
  owner_user_id: string;
  listing_title: string | null;
  listing_icon_url: string | null;
  compute_id: string;
  compute_display_name: string;
  personal_display_name: string | null;
  personal_icon_color: string | null;
  personal_icon_glyph: string | null;
  personal_icon_image_key: string | null;
  personal_icon_image_type: string | null;
  personal_icon_image_digest: string | null;
  owner_icon_color: string | null;
  owner_icon_glyph: string | null;
  owner_icon_image_key: string | null;
  owner_icon_image_type: string | null;
  owner_icon_image_digest: string | null;
  connected: number;
};

/**
 * The Apps that can open this Resource: one already bound to it that the actor
 * may use, or one whose current App declares a Data Port with the Resource's
 * Protocol. "May use" is the shared Instance rule (owner/editor, or an
 * organization the Instance is shared with on a self-hosted installation).
 * The Explorer opens a candidate; it creates no Binding and no Grant.
 */
async function appCandidates(
  db: D1Database,
  actor: ResourceActor,
  resource: { resource_id: string; protocol_ref: string },
) {
  const rows = (
    await db
      .prepare(
        `SELECT ci.id AS instance_id,ci.owner_user_id,ci.listing_title,ci.listing_icon_url,
  c.id AS compute_id,c.display_name AS compute_display_name,
  pp.display_name AS personal_display_name,
  pp.icon_color AS personal_icon_color,pp.icon_glyph AS personal_icon_glyph,
  pp.icon_image_key AS personal_icon_image_key,pp.icon_image_type AS personal_icon_image_type,
  pp.icon_image_digest AS personal_icon_image_digest,
  op.icon_color AS owner_icon_color,op.icon_glyph AS owner_icon_glyph,
  op.icon_image_key AS owner_icon_image_key,op.icon_image_type AS owner_icon_image_type,
  op.icon_image_digest AS owner_icon_image_digest,
  CASE WHEN EXISTS (SELECT 1 FROM instance_data_bindings b
    WHERE b.instance_id=ci.id AND b.resource_id=?5 AND b.status='active') THEN 1 ELSE 0 END AS connected
FROM compute_instances ci
JOIN computes c ON c.id=ci.compute_id
LEFT JOIN compute_personalizations pp ON pp.compute_id=c.id AND pp.user_id=?2
LEFT JOIN compute_personalizations op ON op.compute_id=c.id AND op.user_id=ci.owner_user_id AND ci.owner_user_id<>?3
WHERE ci.status='active' AND ${instanceUseSql("ci.id", "?1")}
  AND (EXISTS (SELECT 1 FROM instance_data_bindings b
         WHERE b.instance_id=ci.id AND b.resource_id=?5 AND b.status='active')
    OR EXISTS (SELECT 1 FROM compute_schema_data_ports p
         WHERE p.schema_id=ci.current_schema_id AND p.protocol_ref=?4))
ORDER BY connected DESC,LOWER(COALESCE(pp.display_name,ci.listing_title,c.display_name,'')) ASC,ci.id ASC`,
      )
      .bind(
        actor.userId,
        actor.userId,
        actor.userId,
        resource.protocol_ref,
        resource.resource_id,
      )
      .all<CandidateRow>()
  ).results;
  return rows.map((row) => {
    // The Library's identity rule: the person's own personalization wins; one
    // that has no icon at all inherits the owner's (the App a teammate shared).
    const inherits =
      !row.personal_icon_image_key &&
      !row.personal_icon_color &&
      !row.personal_icon_glyph;
    const icon = inherits
      ? {
          color: row.owner_icon_color,
          glyph: row.owner_icon_glyph,
          key: row.owner_icon_image_key,
          type: row.owner_icon_image_type,
          digest: row.owner_icon_image_digest,
        }
      : {
          color: row.personal_icon_color,
          glyph: row.personal_icon_glyph,
          key: row.personal_icon_image_key,
          type: row.personal_icon_image_type,
          digest: row.personal_icon_image_digest,
        };
    const presentation = resolveAppPresentation({
      computeDisplayName: row.compute_display_name,
      listingTitle: row.listing_title,
      personalDisplayName: row.personal_display_name,
      iconColor: icon.color,
      iconGlyph: icon.glyph,
      iconImageKey: icon.key,
      iconImageType: icon.type,
      iconImageDigest: icon.digest,
      seed: row.compute_id,
      listingIconUrl: row.listing_icon_url,
    });
    const uploaded =
      presentation.icon.kind === "uploaded" ? presentation.icon : null;
    return {
      instance_id: row.instance_id,
      display_name: presentation.title,
      icon_color: icon.color ?? null,
      icon_glyph: icon.glyph ?? null,
      icon_image_path: uploaded
        ? inherits
          ? "/v1/compute-instances/" + row.instance_id + "/owner-icon?v=" + uploaded.digest
          : "/v1/computes/" + row.compute_id + "/icon?v=" + uploaded.digest
        : null,
      listing_icon_url: row.listing_icon_url?.trim() || null,
      connected: row.connected === 1,
      can_use: true,
    };
  });
}

/** GET /resources/:resourceId/apps */
export async function explorerResourceApps(
  db: D1Database,
  actor: ResourceActor,
  resourceId: string,
) {
  const resource = await readableResource(db, actor, resourceId);
  const candidates = await appCandidates(db, actor, {
    resource_id: resource.id,
    protocol_ref: resource.protocol_ref,
  });
  const stored = await db
    .prepare(
      "SELECT instance_id FROM data_explorer_default_apps WHERE user_id=? AND resource_id=?",
    )
    .bind(actor.userId, resourceId)
    .first<{ instance_id: string }>();
  const defaultInstanceId =
    stored &&
    candidates.some(
      (candidate) => candidate.instance_id === stored.instance_id,
    )
      ? stored.instance_id
      : null;
  return { default_instance_id: defaultInstanceId, candidates };
}

/**
 * PUT /resources/:resourceId/default-app: only one of the actual candidates may
 * be the default, and `null` clears it. The row is the person's own; it grants
 * the App nothing.
 */
export async function explorerSetDefaultApp(
  db: D1Database,
  actor: ResourceActor,
  resourceId: string,
  instanceId: string | null,
) {
  const resource = await readableResource(db, actor, resourceId);
  const candidates = await appCandidates(db, actor, {
    resource_id: resource.id,
    protocol_ref: resource.protocol_ref,
  });
  if (
    instanceId !== null &&
    !candidates.some((candidate) => candidate.instance_id === instanceId)
  )
    throw new DataResourceError("app_not_candidate", 409);
  if (instanceId === null) {
    await db
      .prepare(
        "DELETE FROM data_explorer_default_apps WHERE user_id=? AND resource_id=?",
      )
      .bind(actor.userId, resourceId)
      .run();
  } else {
    await db
      .prepare(
        `INSERT INTO data_explorer_default_apps(user_id,resource_id,instance_id,updated_at)
         VALUES(?,?,?,datetime('now'))
         ON CONFLICT(user_id,resource_id) DO UPDATE SET
           instance_id=excluded.instance_id,updated_at=excluded.updated_at`,
      )
      .bind(actor.userId, resourceId, instanceId)
      .run();
  }
  return { default_instance_id: instanceId };
}
