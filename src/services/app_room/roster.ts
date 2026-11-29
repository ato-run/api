/**
 * App Room v0 — the aggregate presence read for My Apps tiles.
 *
 * This is a PROJECTION, deliberately bounded: counts and pseudonymous
 * participants only (animal identity, role). Never the ops log, never
 * account identity — the same discipline the coop presence plane's roster
 * follows. It exists so the home screen can show "who is in here" without
 * opening a socket per tile and without becoming a publisher in rooms it
 * merely wants to glance at.
 */
import type { Bindings } from "../../bindings";

export interface AppRoomRoster {
  online: number;
  /** The coop tile projection's shape, verbatim — the My Apps client renders one. */
  participants: Array<{
    participant_session_id: string;
    display: string;
    animalEmoji: string;
    color: string;
    role: string;
  }>;
}

/** Best-effort: an unreachable or empty room is "nobody shown", never an error. */
export async function appRoomRosterFor(
  env: Bindings,
  instanceId: string,
): Promise<AppRoomRoster | null> {
  if (!env.APP_ROOM) return null;
  try {
    const stub = env.APP_ROOM.get(env.APP_ROOM.idFromName(instanceId));
    const response = await stub.fetch("https://app-room.internal/roster", {
      headers: { "x-app-room-roster": "1" },
    });
    if (!response.ok) return null;
    const payload = (await response.json()) as {
      online?: number;
      participants?: AppRoomRoster["participants"];
    };
    if (!payload.participants?.length) return null;
    return {
      online: payload.online ?? payload.participants.length,
      participants: payload.participants,
    };
  } catch {
    return null;
  }
}
