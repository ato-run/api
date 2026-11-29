/**
 * The cookie that ties an identity-enabled app's own cookies to one viewer.
 *
 * An app that accepts Ato's verified account headers (Gitea's X-WEBAUTH-USER,
 * Grafana's auth.proxy, patched webmail) still creates its OWN session cookie
 * after the first header sign-in. Ato cannot see inside that cookie, so when
 * the host turns delivery off, unlinks the account, or a second Ato person
 * signs in on the same browser, the app's cookie would keep the previous
 * account signed in.
 *
 * The gateway therefore remembers, in its own host-only cookie, which
 * (Instance, viewer, app account) the app's cookies currently belong to, and
 * clears every app cookie in that browser whenever the answer changes. The
 * binding is a keyed digest, never a credential: it carries no viewer identity
 * and is never forwarded to the app.
 *
 * Pure apart from Web Crypto: no database, no request. The gateway and its
 * tests share exactly this code.
 */

/** The gateway's own cookie; never forwarded to an app. */
export const APP_BINDING_COOKIE = "__Host-ato_app_binding";

/**
 * Key derivation follows the run-control keys (src/services/run_control_keys.ts):
 * one installation secret, one label of its own, so a binding can never be
 * mistaken for another value signed from that secret.
 */
const KEY_CONTEXT = "ato.selfhost.app-binding.key@1\n";
/** Versioned message prefix: a new format is a new binding, never a mix. */
const BINDING_CONTEXT = "ato-app-binding/1|";

/** RFC 9110 token: the characters a cookie name may use. */
const COOKIE_NAME_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const encoder = new TextEncoder();

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/**
 * The HMAC key for one installation's app bindings.
 *
 * Derived from the control secret with a label of its own; the root secret is
 * only read here and is never logged, stored or sent anywhere.
 */
export async function deriveAppBindingKey(
  rootSecret: string,
): Promise<CryptoKey> {
  if (rootSecret.length < 32)
    throw new Error("App cookie binding is unavailable: no server secret");
  const root = await crypto.subtle.importKey(
    "raw",
    encoder.encode(rootSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const derived = await crypto.subtle.sign(
    "HMAC",
    root,
    encoder.encode(KEY_CONTEXT),
  );
  return crypto.subtle.importKey(
    "raw",
    derived,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

export interface AppBindingInput {
  instanceId: string;
  userId: string;
  /** The resolved app account, or "" when the app shows its own sign-in. */
  account: string;
}

/**
 * base64url(HMAC-SHA256(key, "ato-app-binding/1|" + instance + "|" +
 * viewer + "|" + account or "")).
 *
 * The digest name-checks the pair who may hold the app's cookies; it does not
 * authenticate the browser, and it is not derived from anything the app could
 * read.
 */
export async function computeAppBinding(
  rootSecret: string,
  input: AppBindingInput,
): Promise<string> {
  const key = await deriveAppBindingKey(rootSecret);
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(
      `${BINDING_CONTEXT}${input.instanceId}|${input.userId}|${input.account}`,
    ),
  );
  return base64Url(new Uint8Array(signature));
}

/** The host-only cookie carrying one binding, good for the grant's lifetime. */
export function appBindingCookie(value: string, maxAgeSeconds: number): string {
  const maxAge = Math.max(1, Math.floor(maxAgeSeconds));
  return `${APP_BINDING_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}

/** Expire one app cookie the gateway is dropping from this browser's jar. */
export function expiredAppCookie(name: string): string {
  return `${name}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax`;
}

/** Can this name be echoed back in a Set-Cookie header without corrupting it? */
export function isCookieNameToken(name: string): boolean {
  return COOKIE_NAME_TOKEN.test(name) && name.length <= 256;
}
