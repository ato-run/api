/**
 * Home Widgets — user-owned placements.
 *
 * Two objects, never mixed:
 *
 *   WidgetDefinition  owned by the Application (its presentation metadata).
 *   HomeWidgetPlacement owned by the USER (their Home arrangement).
 *
 * A placement binds `(instance_id, widget_id)`: the Instance matters, not
 * just the Capsule/Compute, because one person may run the same Application
 * with two different data sets and each Widget looks at its own Instance's
 * data. A Widget adds NO authority: rendering and operating go through the
 * existing Instance permission, Operation Bridge and data-access checks, and
 * no secret is ever injected into a Widget frame.
 */
import { and, eq } from "drizzle-orm";
import { ulid } from "ulid";

import { createDb } from "../../db";
import { homeWidgetPlacements } from "../../db/schema";
import {
  getComputeInstance,
  withRuntimeState,
} from "../compute_instances/instances";
import {
  resolveWidgetUrl,
  widgetsForSchema,
  type WidgetDefinition,
  type WidgetSize,
} from "./presentation";

export type WidgetSourceKind = "app" | "system";

export interface HomeWidgetInstanceView {
  instance_id: string;
  compute_id: string;
  schema_id: string;
  display_name: string;
  app_url: string;
  role: string;
  status: string;
  runtime_state: string;
  execution_class: string | null;
  execution_provider: "managed_cloud" | "personal_runner" | null;
}

export interface HomeWidgetProjection {
  placement_id: string;
  instance_id: string;
  widget_id: string;
  size: WidgetSize;
  position: number;
  created_at: string;
  updated_at: string;
  /** Phase 1-2 only ever produces `app`. Reserved for Ato-owned Widgets. */
  source_kind: WidgetSourceKind;
  /** Null when this App version no longer declares the widget. Never retargeted. */
  definition: WidgetDefinition | null;
  unavailable_reason: "widget_removed" | null;
  /** `instance.app_url + definition.path`, or null when unavailable/unsafe. */
  url: string | null;
  /** Null when the Instance is gone or no longer visible to this user. */
  instance: HomeWidgetInstanceView | null;
}

export type PlacementError =
  | "widget_placement_not_found"
  | "compute_instance_not_found"
  | "widget_not_found"
  | "widget_unavailable"
  | "widget_size_unsupported";

async function projectOne(
  db: ReturnType<typeof createDb>,
  baseHost: string,
  viewerUserId: string,
  row: typeof homeWidgetPlacements.$inferSelect,
): Promise<HomeWidgetProjection | null> {
  const instance = await getComputeInstance(db, {
    instanceId: row.instanceId,
    viewerUserId,
    baseHost,
  });
  if (!instance) return null;
  const [state, definitions] = await Promise.all([
    withRuntimeState(db, instance),
    widgetsForSchema(db, instance.schema_id),
  ]);
  const definition = definitions.find((d) => d.id === row.widgetId) ?? null;
  return {
    placement_id: row.id,
    instance_id: row.instanceId,
    widget_id: row.widgetId,
    size: (row.size === "medium" ? "medium" : "small") as WidgetSize,
    position: row.position,
    created_at: row.createdAt,
    updated_at: row.updatedAt,
    source_kind: "app",
    definition,
    unavailable_reason: definition ? null : "widget_removed",
    url: definition ? resolveWidgetUrl(instance.app_url, definition.path) : null,
    instance: {
      instance_id: instance.instance_id,
      compute_id: instance.compute_id,
      schema_id: instance.schema_id,
      display_name: instance.display_name,
      app_url: instance.app_url,
      role: instance.role,
      status: instance.status,
      runtime_state: state.runtime_state,
      execution_class: state.execution_class,
      execution_provider: state.execution_provider,
    },
  };
}

/**
 * The user's Home, most recently arranged last. Placements whose Instance
 * vanished (or is no longer visible) are omitted — removal deletes them, so
 * a surviving row that cannot be resolved is stale, never content.
 */
export async function listHomeWidgets(
  db: ReturnType<typeof createDb>,
  input: { userId: string; baseHost: string },
): Promise<HomeWidgetProjection[]> {
  const rows = await db
    .select()
    .from(homeWidgetPlacements)
    .where(eq(homeWidgetPlacements.userId, input.userId))
    .orderBy(homeWidgetPlacements.position, homeWidgetPlacements.id);
  const projections = await Promise.all(
    rows.map((row) => projectOne(db, input.baseHost, input.userId, row)),
  );
  return projections.filter(
    (p): p is HomeWidgetProjection => p !== null,
  );
}

/**
 * Pin part of an App to Home. Idempotent: pinning what is already pinned
 * returns the existing placement, so retries and double-taps are safe.
 * Creates NO new Instance and starts NO Run.
 */
export async function createHomeWidget(
  db: ReturnType<typeof createDb>,
  input: {
    userId: string;
    baseHost: string;
    instanceId: string;
    widgetId: string;
    size?: WidgetSize;
  },
): Promise<{ ok: true; placement: HomeWidgetProjection } | { ok: false; error: PlacementError }> {
  const instance = await getComputeInstance(db, {
    instanceId: input.instanceId,
    viewerUserId: input.userId,
    baseHost: input.baseHost,
  });
  if (!instance) return { ok: false, error: "compute_instance_not_found" };
  const definitions = await widgetsForSchema(db, instance.schema_id);
  const definition = definitions.find((d) => d.id === input.widgetId) ?? null;
  if (!definition) return { ok: false, error: "widget_not_found" };
  const size = input.size ?? definition.defaultSize;
  if (!definition.sizes.includes(size))
    return { ok: false, error: "widget_size_unsupported" };

  const [existing] = await db
    .select()
    .from(homeWidgetPlacements)
    .where(
      and(
        eq(homeWidgetPlacements.userId, input.userId),
        eq(homeWidgetPlacements.instanceId, input.instanceId),
        eq(homeWidgetPlacements.widgetId, input.widgetId),
      ),
    )
    .limit(1);
  if (existing) {
    const placement = await projectOne(db, input.baseHost, input.userId, existing);
    if (placement) return { ok: true, placement };
  }
  // Append: one Home, arranged in the order things were pinned.
  const siblings = await db
    .select({ position: homeWidgetPlacements.position })
    .from(homeWidgetPlacements)
    .where(eq(homeWidgetPlacements.userId, input.userId));
  const position =
    siblings.length === 0
      ? 0
      : Math.max(...siblings.map((s) => s.position)) + 1;
  const id = `hwp_${ulid()}`;
  await db
    .insert(homeWidgetPlacements)
    .values({
      id,
      userId: input.userId,
      instanceId: input.instanceId,
      widgetId: input.widgetId,
      size,
      position,
    })
    .onConflictDoNothing();
  const [row] = await db
    .select()
    .from(homeWidgetPlacements)
    .where(eq(homeWidgetPlacements.id, id))
    .limit(1);
  const resolved =
    row ??
    (
      await db
        .select()
        .from(homeWidgetPlacements)
        .where(
          and(
            eq(homeWidgetPlacements.userId, input.userId),
            eq(homeWidgetPlacements.instanceId, input.instanceId),
            eq(homeWidgetPlacements.widgetId, input.widgetId),
          ),
        )
        .limit(1)
    )[0];
  if (!resolved) return { ok: false, error: "widget_not_found" };
  const placement = await projectOne(db, input.baseHost, input.userId, resolved);
  if (!placement) return { ok: false, error: "compute_instance_not_found" };
  return { ok: true, placement };
}

/** Resize or reorder within the grid. Edit-mode only on screen. */
export async function updateHomeWidget(
  db: ReturnType<typeof createDb>,
  input: {
    userId: string;
    baseHost: string;
    placementId: string;
    size?: WidgetSize;
    position?: number;
  },
): Promise<{ ok: true; placement: HomeWidgetProjection } | { ok: false; error: PlacementError }> {
  const [row] = await db
    .select()
    .from(homeWidgetPlacements)
    .where(
      and(
        eq(homeWidgetPlacements.id, input.placementId),
        eq(homeWidgetPlacements.userId, input.userId),
      ),
    )
    .limit(1);
  if (!row) return { ok: false, error: "widget_placement_not_found" };

  const patch: Partial<{ size: WidgetSize; position: number }> = {};
  if (input.position !== undefined) {
    if (!Number.isInteger(input.position) || input.position < 0)
      return { ok: false, error: "widget_size_unsupported" };
    patch.position = input.position;
  }
  if (input.size !== undefined) {
    if (input.size !== "small" && input.size !== "medium")
      return { ok: false, error: "widget_size_unsupported" };
    // A size change is a promise the current App version must keep: an
    // unsupported size is refused, and a widget the new version dropped
    // cannot be resized — only reordered or removed.
    const instance = await getComputeInstance(db, {
      instanceId: row.instanceId,
      viewerUserId: input.userId,
      baseHost: input.baseHost,
    });
    if (!instance) return { ok: false, error: "compute_instance_not_found" };
    const definitions = await widgetsForSchema(db, instance.schema_id);
    const definition = definitions.find((d) => d.id === row.widgetId) ?? null;
    if (!definition) return { ok: false, error: "widget_unavailable" };
    if (!definition.sizes.includes(input.size))
      return { ok: false, error: "widget_size_unsupported" };
    patch.size = input.size;
  }
  if (Object.keys(patch).length > 0) {
    await db
      .update(homeWidgetPlacements)
      .set({ ...patch, updatedAt: new Date().toISOString() })
      .where(eq(homeWidgetPlacements.id, row.id));
  }
  const [updated] = await db
    .select()
    .from(homeWidgetPlacements)
    .where(eq(homeWidgetPlacements.id, row.id))
    .limit(1);
  const placement = await projectOne(db, input.baseHost, input.userId, updated);
  if (!placement) return { ok: false, error: "compute_instance_not_found" };
  return { ok: true, placement };
}

/**
 * Unpin from Home. Removes Home content ONLY — the App and its data stay
 * exactly where they were. `remove Widget != remove App != delete Data`.
 */
export async function deleteHomeWidget(
  db: ReturnType<typeof createDb>,
  input: { userId: string; placementId: string },
): Promise<boolean> {
  const result = await db
    .delete(homeWidgetPlacements)
    .where(
      and(
        eq(homeWidgetPlacements.id, input.placementId),
        eq(homeWidgetPlacements.userId, input.userId),
      ),
    );
  return ((result as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0) > 0;
}

/**
 * Application-level cascade for Instance removal. Called from
 * `deleteComputeInstance`, so both single-Instance and whole-App removal end
 * every placement that looked at the removed Instance. Placements carry no
 * data of their own, so nothing else needs to follow them.
 */
export async function deleteHomeWidgetsForInstance(
  db: ReturnType<typeof createDb>,
  instanceId: string,
): Promise<void> {
  await db
    .delete(homeWidgetPlacements)
    .where(eq(homeWidgetPlacements.instanceId, instanceId));
}
