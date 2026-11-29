// Types for the plain-JavaScript workspace-preset module, which the info
// route in app.ts imports. The module is shared with the host CLI, so it stays
// .mjs.
export const WORKSPACE_PRESETS: readonly string[];

/** Every preset, with an unset one as null. */
export type WorkspacePresets = { mail: string | null };

export function emptyWorkspacePresets(): WorkspacePresets;
export function validateWorkspacePresets(value: unknown): WorkspacePresets;
export function readWorkspacePresets(db: D1Database): Promise<WorkspacePresets>;
export function setWorkspacePreset(
  db: D1Database,
  name: string,
  instanceId: string | null,
): Promise<WorkspacePresets>;
export function describeWorkspacePresets(presets: WorkspacePresets): {
  presets: WorkspacePresets;
};
