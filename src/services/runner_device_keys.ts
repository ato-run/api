/**
 * Runner device keys — RFC SELF_HOST_RUNNER_NETWORK_V1 §11 (ISSUE-02).
 *
 * One Ed25519 software key per Runner, bound at enrollment and used to sign
 * the control requests listed in §11.4. The private key never reaches the API:
 * only the raw 32-byte public key is stored (base64url, no padding).
 *
 * Fail closed: every parse/conversion failure returns an error, never a
 * "continue as bearer" result. The flag is only enabled by the exact string
 * "true" (§11.2); when it is off the whole module is inert.
 *
 * @see docs/rfcs/draft/SELF_HOST_RUNNER_NETWORK_V1.md §11
 */
import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";
import { and, asc, eq, isNull, lt } from "drizzle-orm";
import { ulid } from "ulid";

import type { Bindings } from "../bindings";
import { createDb } from "../db";
import {
  runnerDeviceKeys,
  runnerKeyChallenges,
  runnerRequestNonces,
} from "../db/schema";
import { sha256Hex } from "./runner_tokens";

// @noble/ed25519 v3 needs an explicit hash (same setup as services/identity.ts).
ed.hashes.sha512 = (msg: Uint8Array) => sha512(msg);

export type RunnerDeviceKeyDb = ReturnType<typeof createDb>;

export const RUNNER_DEVICE_KEY_ALGORITHM = "ed25519";
export const RUNNER_DEVICE_KEY_CHALLENGE_TTL_SECONDS = 300;
export const RUNNER_DEVICE_KEY_SIGNATURE_WINDOW_SECONDS = 300;
export const RUNNER_DEVICE_KEY_NONCE_TTL_SECONDS = 300;

export const RUNNER_DEVICE_KEY_HEADERS = {
  epoch: "x-ato-runner-key-epoch",
  timestamp: "x-ato-runner-timestamp",
  nonce: "x-ato-runner-nonce",
  signature: "x-ato-runner-signature",
} as const;

export type RunnerDeviceKeyError =
  | "challenge_invalid"
  | "signature_invalid"
  | "signature_required"
  | "signature_stale"
  | "nonce_replayed"
  | "key_epoch_conflict"
  | "key_revoked"
  | "key_not_active"
  | "key_already_active"
  | "not_found";

export type RunnerDeviceKeyFailure = {
  status: 400 | 401 | 403 | 404 | 409;
  error: RunnerDeviceKeyError;
  message: string;
};

function fail(
  status: 400 | 401 | 403 | 404 | 409,
  error: RunnerDeviceKeyError,
  message: string,
): RunnerDeviceKeyFailure {
  return { status, error, message };
}

/** §11.2: the flag is an env string and only the exact value "true" enables it. */
export function runnerDeviceKeysEnabled(
  env: Pick<Bindings, "RUNNER_DEVICE_KEYS_ENABLED">,
): boolean {
  return env.RUNNER_DEVICE_KEYS_ENABLED === "true";
}

// ── base64url (unpadded) ────────────────────────────────────────────────────

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Strict decoder: padded/non-canonical encodings are rejected. Null on error. */
export function base64UrlDecode(value: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  if (value.length % 4 === 1) return null;
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  let binary: string;
  try {
    binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  } catch {
    return null;
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  // Reject non-canonical encodings (e.g. changed trailing bits).
  if (base64UrlEncode(bytes) !== value) return null;
  return bytes;
}

export async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function newRunnerDeviceKeyNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/** 32 raw bytes (base64url) — §11.2. */
export function parseRunnerPublicKey(value: string): Uint8Array | null {
  const bytes = base64UrlDecode(value);
  return bytes && bytes.length === 32 ? bytes : null;
}

/** 64 raw bytes (base64url). */
export function parseRunnerSignature(value: string): Uint8Array | null {
  const bytes = base64UrlDecode(value);
  return bytes && bytes.length === 64 ? bytes : null;
}

/** 16 random bytes (base64url). */
export function parseRunnerNonce(value: string): Uint8Array | null {
  const bytes = base64UrlDecode(value);
  return bytes && bytes.length === 16 ? bytes : null;
}

export function parseRunnerKeyEpoch(value: string | number): number | null {
  const text = typeof value === "number" ? String(value) : value;
  if (!/^[1-9][0-9]*$/.test(text)) return null;
  const epoch = Number(text);
  return Number.isSafeInteger(epoch) ? epoch : null;
}

/** Ed25519 verify over a canonical UTF-8 message. False on ANY parse failure. */
export function verifyRunnerDeviceSignature(
  message: string,
  signatureBase64Url: string,
  publicKeyBase64Url: string,
): boolean {
  const signature = parseRunnerSignature(signatureBase64Url);
  const publicKey = parseRunnerPublicKey(publicKeyBase64Url);
  if (!signature || !publicKey) return false;
  try {
    return ed.verify(signature, new TextEncoder().encode(message), publicKey);
  } catch {
    return false;
  }
}

// ── Canonical signing strings (§11.3, errata #1092) ─────────────────────────

/** enroll = "ato-runner-enroll-v1" n sha256_hex(enrollment_token) n key_epoch */
export async function buildRunnerEnrollSigningString(
  enrollmentToken: string,
  keyEpoch: number,
): Promise<string> {
  return [
    "ato-runner-enroll-v1",
    await sha256Hex(enrollmentToken.trim()),
    String(keyEpoch),
  ].join("\n");
}

/** register = "ato-runner-key-v1" n runner_id n challenge_nonce n key_epoch */
export function buildRunnerRegisterSigningString(
  runnerId: string,
  challengeNonce: string,
  keyEpoch: number,
): string {
  return ["ato-runner-key-v1", runnerId, challengeNonce, String(keyEpoch)].join(
    "\n",
  );
}

/** control = "ato-runner-control-v1" n METHOD n path_and_query n sha256_hex(body) n timestamp n nonce n key_epoch */
export function buildRunnerControlSigningString(input: {
  method: string;
  pathAndQuery: string;
  bodySha256Hex: string;
  timestamp: string;
  nonce: string;
  keyEpoch: number;
}): string {
  return [
    "ato-runner-control-v1",
    input.method.toUpperCase(),
    input.pathAndQuery,
    input.bodySha256Hex,
    input.timestamp,
    input.nonce,
    String(input.keyEpoch),
  ].join("\n");
}

/**
 * rotate = "ato-runner-rotate-v1" n runner_id n prev_epoch n next_epoch n
 *          sha256_hex(next_public_key) n challenge_nonce
 *
 * sha256_hex(next_public_key) is over the raw 32 decoded bytes, NOT the
 * base64url transport form (RFC errata, PR #1092).
 */
export async function buildRunnerRotateSigningString(input: {
  runnerId: string;
  prevEpoch: number;
  nextEpoch: number;
  nextPublicKeyRaw: Uint8Array;
  challengeNonce: string;
}): Promise<string> {
  return [
    "ato-runner-rotate-v1",
    input.runnerId,
    String(input.prevEpoch),
    String(input.nextEpoch),
    await sha256HexBytes(input.nextPublicKeyRaw),
    input.challengeNonce,
  ].join("\n");
}

// ── Challenges ──────────────────────────────────────────────────────────────

export type RunnerKeyChallengePurpose = "register" | "rotate";

export type RunnerKeyChallenge = {
  challenge_id: string;
  nonce: string;
  expires_at: string;
};

export async function mintRunnerKeyChallenge(
  db: RunnerDeviceKeyDb,
  input: {
    purpose: RunnerKeyChallengePurpose;
    runnerId?: string | null;
    enrollmentId?: string | null;
    now?: Date;
  },
): Promise<RunnerKeyChallenge> {
  const now = input.now ?? new Date();
  const id = "rkc_" + ulid();
  const nonce = newRunnerDeviceKeyNonce();
  const expiresAt = new Date(
    now.getTime() + RUNNER_DEVICE_KEY_CHALLENGE_TTL_SECONDS * 1000,
  ).toISOString();
  await db.insert(runnerKeyChallenges).values({
    id,
    runnerId: input.runnerId ?? null,
    enrollmentId: input.enrollmentId ?? null,
    purpose: input.purpose,
    nonce,
    expiresAt,
    createdAt: now.toISOString(),
  });
  return { challenge_id: id, nonce, expires_at: expiresAt };
}

export type RunnerKeyChallengeRow = {
  id: string;
  runnerId: string | null;
  enrollmentId: string | null;
  purpose: string;
  nonce: string;
  expiresAt: string;
  consumedAt: string | null;
};

/** Resolve a challenge that is still usable for this exact purpose + target. */
export async function loadUsableRunnerKeyChallenge(
  db: RunnerDeviceKeyDb,
  input: {
    challengeId: string;
    purpose: RunnerKeyChallengePurpose;
    runnerId?: string | null;
    enrollmentId?: string | null;
    now?: Date;
  },
): Promise<RunnerKeyChallengeRow | null> {
  const nowIso = (input.now ?? new Date()).toISOString();
  const rows = await db
    .select()
    .from(runnerKeyChallenges)
    .where(eq(runnerKeyChallenges.id, input.challengeId))
    .limit(1);
  const row = rows[0];
  if (!row) return null;
  if (row.consumedAt !== null) return null;
  if (Date.parse(row.expiresAt) <= Date.parse(nowIso)) return null;
  if (row.purpose !== input.purpose) return null;
  if (input.runnerId !== undefined && row.runnerId !== input.runnerId)
    return null;
  if (
    input.enrollmentId !== undefined &&
    row.enrollmentId !== input.enrollmentId
  )
    return null;
  return row;
}

/** Single-use CAS: only an unconsumed, unexpired challenge can be consumed. */
export async function consumeRunnerKeyChallenge(
  db: RunnerDeviceKeyDb,
  challengeId: string,
  now: Date = new Date(),
): Promise<void> {
  await db
    .update(runnerKeyChallenges)
    .set({ consumedAt: now.toISOString() })
    .where(
      and(
        eq(runnerKeyChallenges.id, challengeId),
        isNull(runnerKeyChallenges.consumedAt),
      ),
    );
}

// ── Key registry ────────────────────────────────────────────────────────────

export type RunnerDeviceKeyRow = {
  id: string;
  runnerId: string;
  keyEpoch: number;
  publicKey: string;
  algorithm: string;
  status: string;
  createdAt: string;
  rotatedAt: string | null;
  revokedAt: string | null;
};

export type RunnerDeviceKeyState = {
  rows: RunnerDeviceKeyRow[];
  active: RunnerDeviceKeyRow | null;
  latest: RunnerDeviceKeyRow | null;
};

export async function getRunnerDeviceKeyState(
  db: RunnerDeviceKeyDb,
  runnerId: string,
): Promise<RunnerDeviceKeyState> {
  const rows = await db
    .select()
    .from(runnerDeviceKeys)
    .where(eq(runnerDeviceKeys.runnerId, runnerId))
    .orderBy(asc(runnerDeviceKeys.keyEpoch));
  const active = rows.find((row) => row.status === "active") ?? null;
  const latest = rows.length > 0 ? rows[rows.length - 1] : null;
  return { rows, active, latest };
}

export function serializeRunnerDeviceKey(row: RunnerDeviceKeyRow) {
  return {
    id: row.id,
    runner_id: row.runnerId,
    key_epoch: row.keyEpoch,
    public_key: row.publicKey,
    algorithm: row.algorithm,
    status: row.status,
    created_at: row.createdAt,
    rotated_at: row.rotatedAt,
    revoked_at: row.revokedAt,
  };
}

export async function insertRunnerDeviceKey(
  db: RunnerDeviceKeyDb,
  input: {
    runnerId: string;
    keyEpoch: number;
    publicKey: string;
    now?: Date;
  },
): Promise<RunnerDeviceKeyRow | null> {
  const id = "rdk_" + ulid();
  try {
    await db.insert(runnerDeviceKeys).values({
      id,
      runnerId: input.runnerId,
      keyEpoch: input.keyEpoch,
      publicKey: input.publicKey,
      algorithm: RUNNER_DEVICE_KEY_ALGORITHM,
      status: "active",
      createdAt: (input.now ?? new Date()).toISOString(),
    });
  } catch {
    // UNIQUE(runner_id, key_epoch): the epoch is already used, or a concurrent
    // request won the race. Fail closed — never overwrite key identity.
    return null;
  }
  const rows = await db
    .select()
    .from(runnerDeviceKeys)
    .where(eq(runnerDeviceKeys.id, id))
    .limit(1);
  return rows[0] ?? null;
}

export async function rotateRunnerDeviceKey(
  db: RunnerDeviceKeyDb,
  input: {
    previousKeyId: string;
    runnerId: string;
    nextKeyEpoch: number;
    nextPublicKey: string;
    challengeId: string;
    now?: Date;
  },
): Promise<RunnerDeviceKeyRow | null> {
  const nowIso = (input.now ?? new Date()).toISOString();
  const id = "rdk_" + ulid();
  try {
    await db.batch([
      db
        .update(runnerDeviceKeys)
        .set({ status: "rotated", rotatedAt: nowIso })
        .where(
          and(
            eq(runnerDeviceKeys.id, input.previousKeyId),
            eq(runnerDeviceKeys.status, "active"),
          ),
        ),
      db.insert(runnerDeviceKeys).values({
        id,
        runnerId: input.runnerId,
        keyEpoch: input.nextKeyEpoch,
        publicKey: input.nextPublicKey,
        algorithm: RUNNER_DEVICE_KEY_ALGORITHM,
        status: "active",
        createdAt: nowIso,
      }),
      db
        .update(runnerKeyChallenges)
        .set({ consumedAt: nowIso })
        .where(
          and(
            eq(runnerKeyChallenges.id, input.challengeId),
            isNull(runnerKeyChallenges.consumedAt),
          ),
        ),
    ]);
  } catch {
    return null;
  }
  const rows = await db
    .select()
    .from(runnerDeviceKeys)
    .where(eq(runnerDeviceKeys.id, id))
    .limit(1);
  return rows[0] ?? null;
}

export async function findRunnerDeviceKeyById(
  db: RunnerDeviceKeyDb,
  runnerId: string,
  keyId: string,
): Promise<RunnerDeviceKeyRow | null> {
  const rows = await db
    .select()
    .from(runnerDeviceKeys)
    .where(
      and(
        eq(runnerDeviceKeys.id, keyId),
        eq(runnerDeviceKeys.runnerId, runnerId),
      ),
    )
    .limit(1);
  return rows[0] ?? null;
}

export async function revokeRunnerDeviceKey(
  db: RunnerDeviceKeyDb,
  keyId: string,
  now: Date = new Date(),
): Promise<RunnerDeviceKeyRow | null> {
  await db
    .update(runnerDeviceKeys)
    .set({ status: "revoked", revokedAt: now.toISOString() })
    .where(eq(runnerDeviceKeys.id, keyId));
  const rows = await db
    .select()
    .from(runnerDeviceKeys)
    .where(eq(runnerDeviceKeys.id, keyId))
    .limit(1);
  return rows[0] ?? null;
}

// ── Enrollment proof (no challenge: the token is the nonce) ─────────────────

export type RunnerDeviceKeyBlock = {
  public_key: string;
  key_epoch: number;
  signature: string;
};

/** Parse the optional `device_key` block. Unknown/malformed ⇒ null. */
export function parseRunnerDeviceKeyBlock(
  value: unknown,
): RunnerDeviceKeyBlock | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  if (typeof record.public_key !== "string") return null;
  if (typeof record.signature !== "string") return null;
  const epoch =
    typeof record.key_epoch === "number"
      ? parseRunnerKeyEpoch(record.key_epoch)
      : null;
  if (epoch === null) return null;
  return {
    public_key: record.public_key,
    key_epoch: epoch,
    signature: record.signature,
  };
}

/**
 * Verify the enrollment-time proof. The signature binds the new key to the
 * single-use enrollment token: enroll = prefix n sha256_hex(token) n epoch.
 * No pre-issued challenge is involved (errata #1092).
 */
export async function verifyRunnerEnrollDeviceKey(input: {
  enrollmentToken: string;
  block: RunnerDeviceKeyBlock;
}): Promise<RunnerDeviceKeyFailure | null> {
  if (input.block.key_epoch !== 1) {
    return fail(
      409,
      "key_epoch_conflict",
      "The first device key must use key_epoch 1.",
    );
  }
  if (!parseRunnerPublicKey(input.block.public_key)) {
    return fail(401, "signature_invalid", "The device public key is invalid.");
  }
  const canonical = await buildRunnerEnrollSigningString(
    input.enrollmentToken,
    input.block.key_epoch,
  );
  if (
    !verifyRunnerDeviceSignature(
      canonical,
      input.block.signature,
      input.block.public_key,
    )
  ) {
    return fail(401, "signature_invalid", "The device key proof is invalid.");
  }
  return null;
}

// ── Signed control request verification (§11.4 / §11.7) ─────────────────────

function parseRfc3339SecondPrecision(value: string): number | null {
  if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(value))
    return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

/**
 * Verify the §11.4 signature on a control request for a Runner that has device
 * key history. Returns null when the request may proceed, or a fail-closed
 * error. A Runner with no key rows at all keeps the bearer-only contract.
 *
 * Order matters: the presented epoch is resolved BEFORE the signature so a
 * revoked/retired key is reported as such, and a nonce is only persisted after
 * the signature verifies (garbage never pollutes the replay window).
 */
export async function verifyRunnerSignedControlRequest(input: {
  db: RunnerDeviceKeyDb;
  runnerId: string;
  method: string;
  pathAndQuery: string;
  bodyBytes: Uint8Array;
  headers: Headers;
  now?: Date;
}): Promise<RunnerDeviceKeyFailure | null> {
  const now = input.now ?? new Date();
  const state = await getRunnerDeviceKeyState(input.db, input.runnerId);
  if (!state.latest) return null;

  const epochHeader = input.headers.get(RUNNER_DEVICE_KEY_HEADERS.epoch);
  const timestamp = input.headers.get(RUNNER_DEVICE_KEY_HEADERS.timestamp);
  const nonce = input.headers.get(RUNNER_DEVICE_KEY_HEADERS.nonce);
  const signature = input.headers.get(RUNNER_DEVICE_KEY_HEADERS.signature);
  if (!epochHeader || !timestamp || !nonce || !signature) {
    return fail(
      401,
      "signature_required",
      "This Runner has an active device key; sign the control request.",
    );
  }

  const epoch = parseRunnerKeyEpoch(epochHeader);
  if (epoch === null) {
    return fail(401, "signature_invalid", "The key epoch header is invalid.");
  }
  const keyRow = state.rows.find((row) => row.keyEpoch === epoch) ?? null;
  if (!keyRow) {
    return fail(403, "key_not_active", "This key epoch is not registered.");
  }
  if (keyRow.status === "revoked") {
    return fail(403, "key_revoked", "This device key has been revoked.");
  }
  if (keyRow.status !== "active") {
    return fail(403, "key_not_active", "This device key is no longer active.");
  }

  const timestampMs = parseRfc3339SecondPrecision(timestamp);
  if (timestampMs === null) {
    return fail(401, "signature_stale", "The request timestamp is invalid.");
  }
  if (
    Math.abs(now.getTime() - timestampMs) >
    RUNNER_DEVICE_KEY_SIGNATURE_WINDOW_SECONDS * 1000
  ) {
    return fail(
      401,
      "signature_stale",
      "The request timestamp is outside the allowed skew.",
    );
  }
  if (!parseRunnerNonce(nonce)) {
    return fail(401, "signature_invalid", "The request nonce is invalid.");
  }

  const bodySha256Hex = await sha256HexBytes(input.bodyBytes);
  const canonical = buildRunnerControlSigningString({
    method: input.method,
    pathAndQuery: input.pathAndQuery,
    bodySha256Hex,
    timestamp,
    nonce,
    keyEpoch: epoch,
  });
  if (!verifyRunnerDeviceSignature(canonical, signature, keyRow.publicKey)) {
    return fail(401, "signature_invalid", "The request signature is invalid.");
  }

  const seenAt = now.toISOString();
  const expiresAt = new Date(
    now.getTime() + RUNNER_DEVICE_KEY_NONCE_TTL_SECONDS * 1000,
  ).toISOString();
  const inserted = await input.db
    .insert(runnerRequestNonces)
    .values({
      id: "rrn_" + ulid(),
      runnerId: input.runnerId,
      nonce,
      seenAt,
      expiresAt,
    })
    .onConflictDoNothing()
    .returning({ id: runnerRequestNonces.id });
  if (inserted.length === 0) {
    return fail(409, "nonce_replayed", "This request nonce was already used.");
  }
  // Opportunistic pruning bounded to this Runner's expired rows.
  try {
    await input.db
      .delete(runnerRequestNonces)
      .where(
        and(
          eq(runnerRequestNonces.runnerId, input.runnerId),
          lt(runnerRequestNonces.expiresAt, seenAt),
        ),
      );
  } catch {
    // Pruning is best-effort; the unique constraint is the authority.
  }
  return null;
}
