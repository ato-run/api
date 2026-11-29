/**
 * Composition boundary for the API-to-runner Surface assertion keyring.
 *
 * Both API and Runner consume the same rotation-ready JSON shape:
 * `{ "kid": "UTF-8 secret" }`. Raw keys are never returned, persisted, or
 * logged. Invalid configuration returns `null`, allowing the app-proxy Surface
 * path to fail closed with its stable 503 response.
 */

import type { Bindings } from "../bindings";
import {
  hmacSurfaceAssertionSigner,
  validateSurfaceAssertion,
  type SurfaceAssertionSigner,
  type SurfaceAssertionValidation,
  type SurfaceAssertionValidator,
} from "./session_surface";

const MIN_SURFACE_ASSERTION_KEY_BYTES = 32;
const MAX_SURFACE_ASSERTION_KID_LENGTH = 128;
const MAX_SURFACE_ASSERTION_BYTES = 8 * 1024;

type SurfaceAssertionBindings = Pick<
  Bindings,
  "SURFACE_ASSERTION_KEYS_JSON" | "SURFACE_ASSERTION_ACTIVE_KID"
>;

export interface SurfaceAssertionCodec {
  signer: SurfaceAssertionSigner;
  validator: SurfaceAssertionValidator;
  kid: string;
}

function validKid(kid: string): boolean {
  return (
    kid.trim().length > 0 && kid.length <= MAX_SURFACE_ASSERTION_KID_LENGTH
  );
}

function assertionKid(
  token: string,
):
  | { ok: true; kid: string }
  | { ok: false; reason: "invalid_format" | "invalid_payload" } {
  if (token.length > MAX_SURFACE_ASSERTION_BYTES) {
    return { ok: false, reason: "invalid_format" };
  }
  const dot = token.indexOf(".");
  if (dot <= 0 || dot !== token.lastIndexOf(".")) {
    return { ok: false, reason: "invalid_format" };
  }
  try {
    const encoded = token.slice(0, dot);
    const base64 = encoded.replace(/-/g, "+").replace(/_/g, "/");
    const padding = "=".repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(`${base64}${padding}`);
    const payload = JSON.parse(
      new TextDecoder().decode(
        Uint8Array.from(binary, (character) => character.charCodeAt(0)),
      ),
    ) as unknown;
    if (
      payload === null ||
      typeof payload !== "object" ||
      !("kid" in payload) ||
      typeof payload.kid !== "string" ||
      !validKid(payload.kid)
    ) {
      return { ok: false, reason: "invalid_payload" };
    }
    return { ok: true, kid: payload.kid };
  } catch {
    return { ok: false, reason: "invalid_payload" };
  }
}

function keyringValidator(
  keys: ReadonlyMap<string, string>,
): SurfaceAssertionValidator {
  return {
    async validate(params): Promise<SurfaceAssertionValidation> {
      // `kid` is read only to select a candidate key. Trust starts after the
      // complete envelope has been authenticated and its claims validated.
      const selected = assertionKid(params.token);
      if (!selected.ok) return selected;
      const secret = keys.get(selected.kid);
      if (!secret) return { ok: false, reason: "invalid_signature" };
      return validateSurfaceAssertion({ secret, ...params });
    },
  };
}

/**
 * Parse and validate the optional Worker bindings. `null` is deliberately the
 * only failure result so callers cannot accidentally expose secret material in
 * an error or log line.
 */
export function buildSurfaceAssertionCodec(
  bindings: SurfaceAssertionBindings,
): SurfaceAssertionCodec | null {
  const raw = bindings.SURFACE_ASSERTION_KEYS_JSON;
  const activeKid = bindings.SURFACE_ASSERTION_ACTIVE_KID;
  if (!raw || !activeKid || !validKid(activeKid)) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }

  const entries = Object.entries(parsed as Record<string, unknown>);
  if (entries.length === 0) return null;
  const keys = new Map<string, string>();
  const encoder = new TextEncoder();
  for (const [kid, secret] of entries) {
    if (
      !validKid(kid) ||
      typeof secret !== "string" ||
      encoder.encode(secret).byteLength < MIN_SURFACE_ASSERTION_KEY_BYTES
    ) {
      return null;
    }
    keys.set(kid, secret);
  }

  const activeSecret = keys.get(activeKid);
  if (!activeSecret) return null;
  return {
    kid: activeKid,
    signer: hmacSurfaceAssertionSigner({ secret: activeSecret }),
    validator: keyringValidator(keys),
  };
}
