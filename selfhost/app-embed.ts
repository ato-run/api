/**
 * The host administrator's embedding decision for one Instance.
 *
 * The self-hosted workspace opens an App in a tab's iframe. By default (`app`)
 * the App's own framing headers are respected: an App that refuses to be
 * framed is shown as a refusal in the tab, never by relaxing its headers. When
 * the administrator chooses `allow`, the gateway lets this installation's own
 * management origin frame the App instead, because the App's header cannot
 * name that origin (\`frame-ancestors\` could, \`X-Frame-Options\` cannot).
 *
 * Nothing here caches: a changed decision takes effect on the next request.
 */

export type AppEmbedMode = "app" | "allow";

/** What an Instance has with no row: respect the App's own headers. */
export const DEFAULT_APP_EMBED: AppEmbedMode = "app";

/** The values `set-app-embed` accepts, in the order the usage line names them. */
export const APP_EMBED_MODES: readonly AppEmbedMode[] = ["app", "allow"];

/** The Instance's embedding decision, or `app` when it has no row. */
export async function readAppEmbedMode(
  db: D1Database,
  instanceId: string,
): Promise<AppEmbedMode> {
  const row = await db
    .prepare("SELECT mode FROM selfhost_app_embed WHERE instance_id=?")
    .bind(instanceId)
    .first<{ mode: string }>();
  return row?.mode === "allow" ? "allow" : DEFAULT_APP_EMBED;
}

/**
 * Whether this installation's management origin may frame one Instance's App,
 * as its own last forwarded HTML document answered. `null` means the gateway
 * has not seen such a document yet.
 *
 * The workspace asks this before it opens a tab's frame: an App whose own
 * headers refuse the management origin is offered in the browser instead of a
 * frame the browser would show as blocked. Nothing here guesses: the row is
 * written from the App's own headers, before the shared proxy replaces them
 * with the hosted platform's framing.
 */
export async function readAppFrameObserved(
  db: D1Database,
  instanceId: string,
): Promise<boolean | null> {
  const row = await db
    .prepare(
      "SELECT frameable FROM selfhost_app_frame_observed WHERE instance_id=?",
    )
    .bind(instanceId)
    .first<{ frameable: number }>();
  return row ? row.frameable === 1 : null;
}

/**
 * Remember what one forwarded document said about being framed.
 *
 * Only a changed answer is written: the observation is a fact about the App,
 * not a per-request record, and a navigation that answers the same thing again
 * leaves the row — and its `observed_at` — alone.
 */
export async function rememberAppFrameObserved(
  db: D1Database,
  instanceId: string,
  frameable: boolean,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO selfhost_app_frame_observed(instance_id,frameable,observed_at)
       VALUES(?,?,?)
       ON CONFLICT(instance_id) DO UPDATE
         SET frameable=excluded.frameable, observed_at=excluded.observed_at
         WHERE selfhost_app_frame_observed.frameable <> excluded.frameable`,
    )
    .bind(instanceId, frameable ? 1 : 0, Date.now())
    .run();
}
