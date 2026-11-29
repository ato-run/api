/**
 * The workspace's built-in app presets.
 *
 * The workspace shows Library, Data Explorer and Settings as built-in tabs; Ato
 * Mail is an ordinary Library App whose Instance the host administrator picks
 * once for the installation. The PWA reads the stored Instance id from
 * /v1/selfhost/info for a signed-in person and resolves it against that
 * person's own Library, so the setting names an App without granting access to
 * it.
 *
 * One module owns the stored shape, so the CLI and the info route cannot
 * disagree about it. A fresh installation has no row and every preset unset.
 */

/** The preset names this installation knows. Adding one is a PWA change too. */
export const WORKSPACE_PRESETS = Object.freeze(["mail"]);

/** What an installation has before the administrator sets anything. */
export function emptyWorkspacePresets() {
  return { mail: null };
}

function plainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * One stored preset map, validated. Unknown names are refused rather than
 * kept, so a value a later release does not understand cannot ride along.
 */
export function validateWorkspacePresets(value) {
  if (!plainObject(value))
    throw new Error("Workspace presets must be a JSON object");
  const presets = emptyWorkspacePresets();
  for (const name of Object.keys(value)) {
    if (!WORKSPACE_PRESETS.includes(name))
      throw new Error("Unknown workspace preset " + JSON.stringify(name));
    const instanceId = value[name];
    if (instanceId === null) continue;
    if (typeof instanceId !== "string" || !instanceId.trim())
      throw new Error(
        "Workspace preset " + name + " must be an Instance id or null",
      );
    presets[name] = instanceId;
  }
  return presets;
}

/** The stored presets, or every preset unset when none was stored. */
export async function readWorkspacePresets(db) {
  const row = await db
    .prepare("SELECT presets_json FROM selfhost_workspace_presets WHERE id=1")
    .first();
  if (!row || typeof row.presets_json !== "string") return emptyWorkspacePresets();
  try {
    return validateWorkspacePresets(JSON.parse(row.presets_json));
  } catch {
    // Only validated maps are written, so this is a damaged row: the safe
    // answer is "unset" rather than an unreadable setting.
    return emptyWorkspacePresets();
  }
}

/** Set one preset (`null` unsets it); the stored row is the whole map. */
export async function setWorkspacePreset(db, name, instanceId) {
  if (!WORKSPACE_PRESETS.includes(name))
    throw new Error("Unknown workspace preset " + JSON.stringify(name));
  const presets = { ...(await readWorkspacePresets(db)), [name]: instanceId };
  await db
    .prepare(
      "INSERT INTO selfhost_workspace_presets(id,presets_json,updated_at) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET presets_json=excluded.presets_json, updated_at=excluded.updated_at",
    )
    .bind(JSON.stringify(presets), Date.now())
    .run();
  return presets;
}

/** The exact JSON shape /v1/selfhost/info publishes under `workspace`. */
export function describeWorkspacePresets(presets) {
  return { presets };
}
