import { platformPorts } from "../core/platform_ports";

import { ulid } from "ulid";

import type { Database } from "../db";
import { guestAppViewTokens } from "../db/schema";
import { sha256Hex } from "./runner_tokens";

export const APP_VIEW_TOKEN_QUERY = "app_view_token";
export const APP_VIEW_COOKIE = "__Host-ato_app_view";
export const APP_VIEW_REFRESH_PATH = "/__ato/app-view/refresh";
export const APP_VIEW_LEASE_MS = 60 * 60_000;

function randomTokenBody(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function appViewCookie(token: string, maxAgeSeconds: number): string {
  const maxAge = Math.max(1, Math.floor(maxAgeSeconds));
  return `${APP_VIEW_COOKIE}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}

export async function mintGuestAppViewToken(
  db: Database,
  params: {
    bindingId: string;
    guestId: string;
    expiresAt: string;
    trialLimitSeconds?: number | null;
    instanceId?: string;
  },
): Promise<string> {
  const token = `ato_av_${randomTokenBody()}`;
  await db.insert(guestAppViewTokens).values({
    id: ulid(),
    bindingId: params.bindingId,
    guestId: params.guestId,
    instanceId: params.instanceId ?? null,
    tokenHash: await sha256Hex(token),
    expiresAt: params.expiresAt,
    trialLimitSeconds: params.trialLimitSeconds ?? null,
    createdAt: new Date().toISOString(),
  });
  return token;
}

export async function consumeGuestAppViewToken(
  d1: D1Database,
  params: {
    bindingId: string;
    rawToken: string;
    nowIso: string;
  },
): Promise<
  | { ok: true; guestId: string; cookie: string; expiresAt: string }
  | { ok: false }
> {
  const cookie = `ato_avc_${randomTokenBody()}`;
  const row = await d1
    .prepare(
      `UPDATE guest_app_view_tokens
       SET consumed_at = ?, cookie_hash = ?
       WHERE binding_id = ?
         AND token_hash = ?
         AND consumed_at IS NULL
         AND expires_at > ?
       RETURNING guest_id, expires_at`,
    )
    .bind(
      params.nowIso,
      await sha256Hex(cookie),
      params.bindingId,
      await sha256Hex(params.rawToken),
      params.nowIso,
    )
    .first<{ guest_id: string; expires_at: string }>();
  return row
    ? {
        ok: true,
        guestId: row.guest_id,
        cookie,
        expiresAt: row.expires_at,
      }
    : { ok: false };
}

export async function guestForAppViewCookie(
  d1: D1Database,
  params: {
    bindingId: string;
    cookie: string;
    nowIso: string;
  },
): Promise<string | null> {
  const row = await d1
    .prepare(
      `SELECT guest_id
       FROM guest_app_view_tokens
       WHERE binding_id = ?
         AND cookie_hash = ?
         AND consumed_at IS NOT NULL
         AND expires_at > ?
       LIMIT 1`,
    )
    .bind(params.bindingId, await sha256Hex(params.cookie), params.nowIso)
    .first<{ guest_id: string }>();
  return row?.guest_id ?? null;
}

/**
 * Consume the one-time credential derived from a Personal App invite.
 *
 * `binding_id` is the capability scope, not a foreign key. Public
 * Participation scopes it to an app-proxy binding; a Personal App invite
 * scopes it to the invite id. Joining back through `app_invites` keeps revoke
 * and expiry authoritative on every exchange without adding a second guest
 * credential store.
 */
export async function consumeGuestInviteAppViewToken(
  d1: D1Database,
  params: {
    instanceId: string;
    rawToken: string;
    nowIso: string;
  },
): Promise<
  | { ok: true; guestId: string; cookie: string; expiresAt: string }
  | { ok: false }
> {
  const cookie = `ato_avc_${randomTokenBody()}`;
  const invitePredicate =
    await platformPorts().listing.publicInvitePredicate("app_invites");
  const row = await d1
    .prepare(
      `UPDATE guest_app_view_tokens
       SET consumed_at = ?, cookie_hash = ?
       WHERE token_hash = ?
         AND consumed_at IS NULL
         AND expires_at > ?
         AND EXISTS (
           SELECT 1
           FROM app_invites
           WHERE app_invites.id = guest_app_view_tokens.binding_id
             AND (app_invites.access_model IN ('public', 'public_link') OR (
                  app_invites.access_model IS NULL
                  AND app_invites.mode = 'shared_instance'))
             AND (
               (app_invites.mode = 'shared_instance'
                AND app_invites.source_instance_id = ?)
               OR
               (app_invites.access_model IN ('public', 'public_link')
                AND app_invites.mode = 'separate_copy'
                AND EXISTS (
                  SELECT 1 FROM public_invite_instances public_instance
                  WHERE public_instance.invite_id = app_invites.id
                    AND public_instance.principal_id = guest_app_view_tokens.guest_id
                    AND (guest_app_view_tokens.instance_id = public_instance.instance_id OR
                         (guest_app_view_tokens.instance_id IS NULL AND public_instance.session_id = ''))
                    AND public_instance.instance_id = ?
                ))
             )
             AND ${invitePredicate}
             AND app_invites.revoked_at IS NULL
             AND (app_invites.expires_at IS NULL OR (
                  julianday(app_invites.expires_at) IS NOT NULL
                  AND julianday(?) < julianday(app_invites.expires_at)))
         )
       RETURNING guest_id, expires_at`,
    )
    .bind(
      params.nowIso,
      await sha256Hex(cookie),
      await sha256Hex(params.rawToken),
      params.nowIso,
      params.instanceId,
      params.instanceId,
      params.nowIso,
    )
    .first<{ guest_id: string; expires_at: string }>();
  return row
    ? {
        ok: true,
        guestId: row.guest_id,
        cookie,
        expiresAt: row.expires_at,
      }
    : { ok: false };
}

export interface GuestInviteAppAuthority {
  guestId: string;
  inviteId: string;
  permission: "can_use" | "can_edit";
  credentialExpiresAt: string;
  inviteExpiresAt: string | null;
  /** Present only for a temporary process Instance; never grants app admin. */
  executionOwnerUserId: string | null;
  /** What the App info chip describes. Presentation only, never authority. */
  inviteMode: string;
  inviteCreatedByUserId: string;
  inviteHidesAtoBranding: boolean;
}

/**
 * Revalidate one server-derived Public authority at a commit/admission edge.
 * The instance/principal relation is checked for separate_copy; a caller
 * cannot use a live Invite id to authorize a different temporary Instance.
 */
export async function publicInviteAuthorityIsLive(
  d1: D1Database,
  params: {
    instanceId: string;
    inviteId: string;
    guestId: string;
    nowIso: string;
  },
): Promise<boolean> {
  const invitePredicate =
    await platformPorts().listing.publicInvitePredicate("invite");
  const row = await d1
    .prepare(
      `SELECT 1 AS live
       FROM app_invites invite
       WHERE invite.id = ?
         AND (invite.access_model IN ('public', 'public_link') OR (
              invite.access_model IS NULL
              AND invite.mode = 'shared_instance'))
         AND (
           (invite.mode = 'shared_instance' AND invite.source_instance_id = ?)
           OR
           (invite.access_model IN ('public', 'public_link')
            AND invite.mode = 'separate_copy'
            AND EXISTS (
              SELECT 1 FROM public_invite_instances public_instance
              WHERE public_instance.invite_id = invite.id
                AND public_instance.principal_id = ?
                AND public_instance.instance_id = ?
            ))
         )
         AND ${invitePredicate}
         AND invite.revoked_at IS NULL
         AND (invite.expires_at IS NULL OR (
              julianday(invite.expires_at) IS NOT NULL
              AND julianday(?) < julianday(invite.expires_at)))
       LIMIT 1`,
    )
    .bind(
      params.inviteId,
      params.instanceId,
      params.guestId,
      params.instanceId,
      params.nowIso,
    )
    .first<{ live: number }>();
  return row?.live === 1;
}

/**
 * Resolve a consumed app-view cookie back to its still-live invite.
 *
 * The join is intentional: the derived cookie is not permanent membership.
 * Revoking or expiring the invite removes state and Presence authority on the
 * very next request/reconnect, while the raw invite token is never replayed.
 */
export async function guestInviteAuthorityForAppViewCookie(
  d1: D1Database,
  params: {
    instanceId: string;
    cookie: string;
    nowIso: string;
  },
): Promise<GuestInviteAppAuthority | null> {
  return guestInviteAuthorityForAppViewHash(d1, {
    instanceId: params.instanceId,
    cookieHash: await sha256Hex(params.cookie),
    nowIso: params.nowIso,
  });
}

/** Trusted server-side callers may resolve a stored capability hash. Never
 * accept this hash directly from an HTTP request. Publication/expiry checks
 * are identical to the cookie lane. */
export async function guestInviteAuthorityForAppViewHash(
  d1: D1Database,
  params: { instanceId: string; cookieHash: string; nowIso: string },
): Promise<GuestInviteAppAuthority | null> {
  const invitePredicate =
    await platformPorts().listing.publicInvitePredicate("invite");
  const row = await d1
    .prepare(
      `SELECT token.guest_id, invite.id AS invite_id, invite.permission,
              token.expires_at AS credential_expires_at,
              token.created_at AS credential_created_at,
              token.public_trial_limit_seconds AS trial_limit_seconds,
              invite.expires_at AS invite_expires_at,
              invite.mode AS invite_mode,
              invite.created_by_user_id AS invite_created_by_user_id,
              invite.hide_ato_branding AS invite_hide_ato_branding,
              (SELECT public_instance.execution_owner_user_id
               FROM public_invite_instances public_instance
               WHERE public_instance.invite_id = invite.id
                 AND public_instance.principal_id = token.guest_id
                    AND (token.instance_id = public_instance.instance_id OR
                         (token.instance_id IS NULL AND public_instance.session_id = ''))
                 AND public_instance.instance_id = ?
               LIMIT 1) AS execution_owner_user_id
       FROM guest_app_view_tokens token
       JOIN app_invites invite ON invite.id = token.binding_id
       JOIN guest_principals guest ON guest.id = token.guest_id
         WHERE (invite.access_model IN ('public', 'public_link') OR (
              invite.access_model IS NULL
              AND invite.mode = 'shared_instance'))
         AND (
           (invite.mode = 'shared_instance' AND invite.source_instance_id = ?)
           OR
           (invite.access_model IN ('public', 'public_link')
            AND invite.mode = 'separate_copy'
            AND EXISTS (
              SELECT 1 FROM public_invite_instances public_instance
              WHERE public_instance.invite_id = invite.id
                AND public_instance.principal_id = token.guest_id
                    AND (token.instance_id = public_instance.instance_id OR
                         (token.instance_id IS NULL AND public_instance.session_id = ''))
                AND public_instance.instance_id = ?
            ))
         )
         AND ${invitePredicate}
         AND invite.revoked_at IS NULL
         AND (invite.expires_at IS NULL OR (
              julianday(invite.expires_at) IS NOT NULL
              AND julianday(?) < julianday(invite.expires_at)))
         AND token.cookie_hash = ?
         AND token.consumed_at IS NOT NULL
         AND token.expires_at > ?
         AND guest.revoked_at IS NULL
       LIMIT 1`,
    )
    .bind(
      params.instanceId,
      params.instanceId,
      params.instanceId,
      params.nowIso,
      params.cookieHash,
      params.nowIso,
    )
    .first<{
      guest_id: string;
      invite_id: string;
      credential_expires_at: string;
      credential_created_at: string;
      trial_limit_seconds: number | null;
      permission: string;
      invite_expires_at: string | null;
      execution_owner_user_id: string | null;
      invite_mode: string;
      invite_created_by_user_id: string;
      invite_hide_ato_branding: number;
    }>();
  if (!row || (row.permission !== "can_use" && row.permission !== "can_edit")) {
    return null;
  }
  const inviteExpiryMs =
    row.invite_expires_at === null
      ? Number.POSITIVE_INFINITY
      : Date.parse(row.invite_expires_at);
  if (row.invite_expires_at !== null && !Number.isFinite(inviteExpiryMs)) {
    return null;
  }
  const trial = await platformPorts().anonymousTrial.inviteIsTrial(
    row.invite_id,
  );
  const createdAt = row.credential_created_at.includes("T")
    ? row.credential_created_at : `${row.credential_created_at.replace(" ", "T")}Z`;
  const limit =
    row.trial_limit_seconds ??
    (await platformPorts().anonymousTrial.defaultLimitSeconds());
  const deadline = trial && limit !== 0
    ? Math.min(Date.parse(row.credential_expires_at), Date.parse(createdAt) + limit * 1_000)
    : Date.now() + APP_VIEW_LEASE_MS;
  if (!Number.isFinite(deadline) || deadline <= Date.parse(params.nowIso)) return null;
  const credentialExpiresAt = new Date(Math.min(inviteExpiryMs, deadline)).toISOString();
  const renewed = await d1
    .prepare(
      `UPDATE guest_app_view_tokens
       SET expires_at = ?
       WHERE binding_id = ?
         AND cookie_hash = ?
         AND consumed_at IS NOT NULL
         AND expires_at > ?
         AND EXISTS (
           SELECT 1 FROM app_invites invite
           WHERE invite.id = guest_app_view_tokens.binding_id
             AND (invite.access_model IN ('public', 'public_link') OR (
                  invite.access_model IS NULL
                  AND invite.mode = 'shared_instance'))
             AND (
               (invite.mode = 'shared_instance' AND invite.source_instance_id = ?)
               OR
               (invite.access_model IN ('public', 'public_link')
                AND invite.mode = 'separate_copy'
                AND EXISTS (
                  SELECT 1 FROM public_invite_instances public_instance
                  WHERE public_instance.invite_id = invite.id
                    AND public_instance.principal_id = guest_app_view_tokens.guest_id
                    AND (guest_app_view_tokens.instance_id = public_instance.instance_id OR
                         (guest_app_view_tokens.instance_id IS NULL AND public_instance.session_id = ''))
                    AND public_instance.instance_id = ?
                ))
             )
             AND ${invitePredicate}
             AND invite.revoked_at IS NULL
             AND (invite.expires_at IS NULL OR (
                  julianday(invite.expires_at) IS NOT NULL
                  AND julianday(?) < julianday(invite.expires_at)))
         )
       RETURNING id`,
    )
    .bind(
      credentialExpiresAt,
      row.invite_id,
      params.cookieHash,
      params.nowIso,
      params.instanceId,
      params.instanceId,
      params.nowIso,
    )
    .first<{ id: string }>();
  if (!renewed) return null;
  return {
    guestId: row.guest_id,
    inviteId: row.invite_id,
    permission: row.permission,
    credentialExpiresAt,
    inviteExpiresAt: row.invite_expires_at,
    executionOwnerUserId: row.execution_owner_user_id,
    inviteMode: row.invite_mode,
    inviteCreatedByUserId: row.invite_created_by_user_id,
    inviteHidesAtoBranding: row.invite_hide_ato_branding === 1,
  };
}
