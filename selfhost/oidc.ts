/**
 * The Coordinator as its apps' OpenID Provider.
 *
 * A self-hosted administrator can let an app that speaks OpenID Connect
 * (Nextcloud's user_oidc, BookStack) sign people in through Ato instead of
 * keeping a second password. Each Instance gets one client; the issuer is a
 * path on the management origin, and the only redirect targets accepted are
 * the Instance's own app origin. The person authorizing is whoever the normal
 * self-host session names — the session cookie a browser holds, or the same
 * session token an account operating through an HTTP client presents as a
 * Bearer — and the account the app receives is exactly the one header
 * delivery would deliver for that person (its per-Instance link, or the
 * client's automatic assignment) — never an app account matched by address.
 *
 * Everything here is per-request against the installation's SQLite: the CLI
 * writes a client, the gateway reads it, and the endpoints revoke on the next
 * request because they re-read the membership and the mapping instead of
 * trusting a cached answer.
 *
 * Only hashes are stored: authorization codes, bearer tokens and client
 * secrets are persisted as SHA-256 and compared in constant time. The one
 * RS256 key is generated on first use and reused; its private half never
 * leaves this database.
 */
import { Hono } from "hono";
import type { Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import type { AppEnv, Bindings } from "../src/bindings";
import { withSessionCookieFromBearer } from "../src/middleware/auth";
import { randomTokenBody, sha256Hex } from "../src/services/runner_tokens";
import {
  readAppIdentityConfig,
  resolveAppAccount,
  type AppAutoAccount,
} from "./app-identity";
import { PERSON_MAY_USE_INSTANCE_SQL } from "./instance-access";
import { isSuspended } from "./accounts";
import { OIDC_ISSUER_PATH } from "../src/services/network_authorization";

// The issuer path is shared with the lease builder in
// src/services/network_authorization.ts, so the route an App receives and the
// issuer this Provider serves can never drift apart.
export { OIDC_ISSUER_PATH };
/** An authorization code is a 60-second, single-use value. */
export const OIDC_CODE_SECONDS = 60;
/** A bearer access token lives ten minutes; there are no refresh tokens. */
export const OIDC_ACCESS_TOKEN_SECONDS = 10 * 60;
/** The id_token is a proof of the sign-in, not a session: five minutes. */
export const OIDC_ID_TOKEN_SECONDS = 5 * 60;

/** The accounts a client may derive when no account is linked yet. */
const AUTO_ACCOUNT_POLICIES: readonly AppAutoAccount[] = [
  "none",
  "email",
  "email_local",
];
const SUPPORTED_SCOPES: readonly string[] = ["openid", "profile", "email"];
const CLAIMS_SUPPORTED: readonly string[] = [
  "iss",
  "sub",
  "aud",
  "exp",
  "iat",
  "auth_time",
  "nonce",
  "name",
  "preferred_username",
  "email",
  "email_verified",
];
/** An Instance's host label, exactly as the gateway accepts it. */
const APP_HOST_SLUG = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** RFC 7636 S256 challenge, or the verifier it is computed from. */
const PKCE_CHALLENGE = /^[A-Za-z0-9_-]{43,128}$/;
const PKCE_VERIFIER = /^[A-Za-z0-9\-._~]{43,128}$/;
/** The subject is keyed from the installation secret with its own label. */
const SUB_CONTEXT = "ato.selfhost.oidc.sub@1\n";
/** A client id is stable for the lifetime of its Instance. */
const CLIENT_PREFIX = "ato-";

const encoder = new TextEncoder();
const importedKeys = new Map<string, CryptoKey>();

// ── Small encoding and comparison helpers ─────────────────────────────────

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function base64UrlText(text: string): string {
  return base64Url(encoder.encode(text));
}

async function sha256Base64Url(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(text));
  return base64Url(new Uint8Array(digest));
}

function pkcs8Pem(der: Uint8Array): string {
  let binary = "";
  for (const byte of der) binary += String.fromCharCode(byte);
  const lines = btoa(binary).match(/.{1,64}/g) ?? [];
  return (
    "-----BEGIN PRIVATE KEY-----\n" +
    lines.join("\n") +
    "\n-----END PRIVATE KEY-----\n"
  );
}

function pemDer(pem: string): Uint8Array {
  const body = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++)
    bytes[index] = binary.charCodeAt(index);
  return bytes;
}

/**
 * Compare two equal-purpose strings without an early exit. Every value this
 * guards is a fixed-length hash, so a length mismatch can only be a malformed
 * input and is refused without comparing.
 */
function constantTimeEqual(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index++)
    difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return difference === 0;
}

// ── Issuer, endpoints and the Instance's app origin ───────────────────────

export interface OidcEndpoints {
  issuer: string;
  authorization: string;
  token: string;
  userinfo: string;
  jwks: string;
  discovery: string;
}

/** The endpoints below one public origin, from the one issuer definition. */
export function oidcEndpoints(publicOrigin: string): OidcEndpoints {
  const origin = new URL(publicOrigin).origin;
  const issuer = origin + OIDC_ISSUER_PATH;
  return {
    issuer,
    authorization: issuer + "/authorize",
    token: issuer + "/token",
    userinfo: issuer + "/userinfo",
    jwks: issuer + "/jwks",
    discovery: issuer + "/.well-known/openid-configuration",
  };
}

function publicOrigin(env: Bindings): string {
  const value = (env.PUBLIC_API_ORIGIN ?? "").trim();
  if (!value) throw new Error("The public origin is not configured");
  return new URL(value).origin;
}

function appHost(env: Bindings): string {
  const value = (env.APP_PROXY_BASE_HOST ?? "").trim();
  if (!value) throw new Error("The application host is not configured");
  return value;
}

/**
 * The one origin an Instance's app is served from, derived the way the
 * gateway derives it: the Instance's host label under the installation's app
 * base host, over HTTPS.
 */
export function oidcAppOrigin(hostSlug: string, appsHost: string): string {
  if (!APP_HOST_SLUG.test(hostSlug ?? ""))
    throw new Error("The Instance has no valid application host label");
  if (!appsHost) throw new Error("The application host is not configured");
  return new URL("https://" + hostSlug + "." + appsHost).origin;
}

/** The stable client id one Instance is known by. */
export function oidcClientId(instanceId: string): string {
  return CLIENT_PREFIX + instanceId;
}

// ── The per-Instance client ───────────────────────────────────────────────

export interface OidcClient {
  instanceId: string;
  clientId: string;
  autoAccount: AppAutoAccount;
  deliverEmail: boolean;
}

interface OidcClientRecord extends OidcClient {
  secretHash: string;
  createdAt: number;
  updatedAt: number;
}

interface OidcClientRow {
  instance_id: string;
  client_id: string;
  secret_hash: string;
  auto_account: string;
  deliver_email: number;
  created_at: number;
  updated_at: number;
}

function autoAccountOf(value: string): AppAutoAccount {
  return AUTO_ACCOUNT_POLICIES.includes(value as AppAutoAccount)
    ? (value as AppAutoAccount)
    : "none";
}

function toClientRecord(row: OidcClientRow | null): OidcClientRecord | null {
  if (!row) return null;
  return {
    instanceId: row.instance_id,
    clientId: row.client_id,
    secretHash: row.secret_hash,
    autoAccount: autoAccountOf(row.auto_account),
    deliverEmail: row.deliver_email === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

const CLIENT_COLUMNS =
  "instance_id, client_id, secret_hash, auto_account, deliver_email, " +
  "created_at, updated_at";

async function readOidcClientRecord(
  db: D1Database,
  instanceId: string,
): Promise<OidcClientRecord | null> {
  return toClientRecord(
    await db
      .prepare(
        "SELECT " +
          CLIENT_COLUMNS +
          " FROM selfhost_oidc_clients WHERE instance_id=?",
      )
      .bind(instanceId)
      .first<OidcClientRow>(),
  );
}

async function readOidcClientRecordByClientId(
  db: D1Database,
  clientId: string,
): Promise<OidcClientRecord | null> {
  return toClientRecord(
    await db
      .prepare(
        "SELECT " +
          CLIENT_COLUMNS +
          " FROM selfhost_oidc_clients WHERE client_id=?",
      )
      .bind(clientId)
      .first<OidcClientRow>(),
  );
}

/**
 * The client one Instance has, or null when the administrator never enabled
 * OpenID Connect for it. Read on every app request and on every endpoint
 * request: disabling the client takes effect on the next one.
 */
export async function readOidcClient(
  db: D1Database,
  instanceId: string,
): Promise<OidcClient | null> {
  const record = await readOidcClientRecord(db, instanceId);
  if (!record) return null;
  return {
    instanceId: record.instanceId,
    clientId: record.clientId,
    autoAccount: record.autoAccount,
    deliverEmail: record.deliverEmail,
  };
}

/** What the host administrator is shown; never a secret, not even its hash. */
export interface OidcClientDescription {
  instance_id: string;
  client_id: string;
  issuer: string;
  discovery_url: string;
  redirect_origin: string;
  auto_account: AppAutoAccount;
  deliver_email: boolean;
  created_at: number;
  updated_at: number;
}

function describe(
  record: OidcClientRecord,
  input: { hostSlug: string; appsHost: string; publicOrigin: string },
): OidcClientDescription {
  const endpoints = oidcEndpoints(input.publicOrigin);
  return {
    instance_id: record.instanceId,
    client_id: record.clientId,
    issuer: endpoints.issuer,
    discovery_url: endpoints.discovery,
    redirect_origin: oidcAppOrigin(input.hostSlug, input.appsHost),
    auto_account: record.autoAccount,
    deliver_email: record.deliverEmail,
    created_at: record.createdAt,
    updated_at: record.updatedAt,
  };
}

export interface OidcClientSettings {
  instanceId: string;
  /** The Instance's host label, to derive the one accepted redirect origin. */
  hostSlug: string;
  appsHost: string;
  publicOrigin: string;
  /** The client secret, plaintext here and hashed before it is stored. */
  secret: string;
  /** Omitted keeps the stored policy (or none for a new client). */
  autoAccount?: AppAutoAccount;
  /** Omitted keeps the stored choice (or off for a new client). */
  deliverEmail?: boolean;
  /**
   * The client id the app is configured with. An app's client id usually has
   * to be known before the Instance exists (it is a Binding of the import), so
   * the operator may choose it. Omitted keeps the stored id, or `ato-<id>`.
   */
  clientId?: string;
}

/** A client id an operator may choose: a short token, unique in this installation. */
const CLIENT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$/;

/**
 * Create or replace one Instance's client. The client id is stable, the secret
 * is replaced with the one on stdin, and the account policy and email delivery
 * follow the flags. This never touches identity delivery: the CLI refuses to
 * enable a client for an Instance that delivers headers, and this function
 * writes nothing but the client row.
 */
export async function configureOidcClient(
  db: D1Database,
  input: OidcClientSettings,
): Promise<OidcClientDescription> {
  if (typeof input.secret !== "string" || input.secret.length < 32)
    throw new Error("The client secret must be at least 32 characters");
  const previous = await readOidcClientRecord(db, input.instanceId);
  const autoAccount = input.autoAccount ?? previous?.autoAccount ?? "none";
  if (!AUTO_ACCOUNT_POLICIES.includes(autoAccount))
    throw new Error("The account policy must be none, email or email_local");
  const deliverEmail = input.deliverEmail ?? previous?.deliverEmail ?? false;
  // Refuse an Instance that cannot have a valid redirect origin before
  // writing anything.
  oidcAppOrigin(input.hostSlug, input.appsHost);
  const clientId =
    input.clientId ?? previous?.clientId ?? oidcClientId(input.instanceId);
  if (!CLIENT_ID_PATTERN.test(clientId))
    throw new Error(
      "The client id must be 3-128 letters, digits, '.', '_' or '-'",
    );
  const taken = await readOidcClientRecordByClientId(db, clientId);
  if (taken && taken.instanceId !== input.instanceId)
    throw new Error("Another Instance already uses that client id");
  const secretHash = await sha256Hex(input.secret);
  const now = Date.now();
  await db
    .prepare(
      "INSERT INTO selfhost_oidc_clients" +
        "(instance_id,client_id,secret_hash,auto_account,deliver_email,created_at,updated_at)" +
        " VALUES(?,?,?,?,?,?,?) ON CONFLICT(instance_id) DO UPDATE SET" +
        " client_id=excluded.client_id," +
        " secret_hash=excluded.secret_hash, auto_account=excluded.auto_account," +
        " deliver_email=excluded.deliver_email, updated_at=excluded.updated_at",
    )
    .bind(
      input.instanceId,
      clientId,
      secretHash,
      autoAccount,
      deliverEmail ? 1 : 0,
      now,
      now,
    )
    .run();
  const stored = await readOidcClientRecord(db, input.instanceId);
  if (!stored) throw new Error("The OIDC client could not be stored");
  return describe(stored, input);
}

/** The client one Instance has, or a refusal; never a secret. */
export async function describeOidcClient(
  db: D1Database,
  input: { instanceId: string; hostSlug: string; appsHost: string; publicOrigin: string },
): Promise<OidcClientDescription> {
  const record = await readOidcClientRecord(db, input.instanceId);
  if (!record)
    throw new Error("Instance " + input.instanceId + " has no OIDC client");
  return describe(record, input);
}

/**
 * Delete one Instance's client together with every code and token it issued.
 * A token that was already handed to an app stops working immediately: the
 * token row is gone and the client that authenticated it is gone.
 */
export async function disableOidcClient(
  db: D1Database,
  instanceId: string,
): Promise<{ instance_id: string; client_id: string; disabled: true }> {
  const record = await readOidcClientRecord(db, instanceId);
  if (!record)
    throw new Error("Instance " + instanceId + " has no OIDC client");
  await db.batch([
    db
      .prepare("DELETE FROM selfhost_oidc_tokens WHERE instance_id=?")
      .bind(instanceId),
    db
      .prepare("DELETE FROM selfhost_oidc_codes WHERE instance_id=?")
      .bind(instanceId),
    db
      .prepare("DELETE FROM selfhost_oidc_clients WHERE instance_id=?")
      .bind(instanceId),
  ]);
  return {
    instance_id: instanceId,
    client_id: record.clientId,
    disabled: true,
  };
}

// ── The one signing key ───────────────────────────────────────────────────

interface OidcSigningKey {
  kid: string;
  privateKey: string;
  publicJwk: string;
  createdAt: number;
}

interface OidcSigningKeyRow {
  kid: string;
  private_key: string;
  public_jwk: string;
  created_at: number;
}

const SIGNING_KEY_COLUMNS = "kid, private_key, public_jwk, created_at";

async function generateSigningKey(): Promise<OidcSigningKey> {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const der = new Uint8Array(
    (await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer,
  );
  const jwk = (await crypto.subtle.exportKey(
    "jwk",
    pair.publicKey,
  )) as JsonWebKey;
  const modulus = jwk.n ?? "";
  const exponent = jwk.e ?? "";
  const kid = await sha256Base64Url("RSA." + modulus + "." + exponent);
  return {
    kid,
    privateKey: pkcs8Pem(der),
    publicJwk: JSON.stringify({
      kty: "RSA",
      n: modulus,
      e: exponent,
      kid,
      use: "sig",
      alg: "RS256",
    }),
    createdAt: Date.now(),
  };
}

/**
 * The installation's one RS256 key, generated the first time it is needed and
 * reused from then on. A concurrent first request may generate two; the lowest
 * key is the installation's, so every reader agrees on the same one.
 */
async function readSigningKey(db: D1Database): Promise<OidcSigningKey> {
  const read = () =>
    db
      .prepare(
        "SELECT " +
          SIGNING_KEY_COLUMNS +
          " FROM selfhost_oidc_keys ORDER BY created_at, kid LIMIT 1",
      )
      .first<OidcSigningKeyRow>();
  const existing = await read();
  if (existing)
    return {
      kid: existing.kid,
      privateKey: existing.private_key,
      publicJwk: existing.public_jwk,
      createdAt: existing.created_at,
    };
  const generated = await generateSigningKey();
  await db
    .prepare(
      "INSERT OR IGNORE INTO selfhost_oidc_keys" +
        "(kid,private_key,public_jwk,created_at) VALUES(?,?,?,?)",
    )
    .bind(
      generated.kid,
      generated.privateKey,
      generated.publicJwk,
      generated.createdAt,
    )
    .run();
  const stored = await read();
  if (!stored) throw new Error("The OIDC signing key could not be stored");
  return {
    kid: stored.kid,
    privateKey: stored.private_key,
    publicJwk: stored.public_jwk,
    createdAt: stored.created_at,
  };
}

async function signJwt(
  signingKey: OidcSigningKey,
  claims: Record<string, unknown>,
): Promise<string> {
  const header = { alg: "RS256", typ: "JWT", kid: signingKey.kid };
  const signingInput =
    base64UrlText(JSON.stringify(header)) +
    "." +
    base64UrlText(JSON.stringify(claims));
  let key = importedKeys.get(signingKey.kid);
  if (!key) {
    key = await crypto.subtle.importKey(
      "pkcs8",
      pemDer(signingKey.privateKey),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["sign"],
    );
    importedKeys.set(signingKey.kid, key);
  }
  const signature = new Uint8Array(
    await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      key,
      encoder.encode(signingInput),
    ),
  );
  return signingInput + "." + base64Url(signature);
}

/**
 * The stable subject for one person on one Instance. Keyed from the same
 * installation secret the app binding cookie uses, with its own label, over
 * the Instance and the person — never the address, so renaming the address
 * keeps the subject.
 */
export async function oidcSubject(
  rootSecret: string,
  instanceId: string,
  userId: string,
): Promise<string> {
  if (!rootSecret || rootSecret.length < 32)
    throw new Error("OpenID subjects are unavailable: no server secret");
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(rootSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(SUB_CONTEXT + instanceId + "\n" + userId),
  );
  return base64Url(new Uint8Array(signature));
}

// ── Admission and account resolution, shared by every endpoint ────────────

/** May this person use this Instance, by exactly the gateway's rule? */
async function personMayUseInstance(
  db: D1Database,
  instanceId: string,
  userId: string,
): Promise<boolean> {
  const row = await db
    .prepare(
      "SELECT i.id AS id FROM compute_instances i WHERE i.id=?" +
        " AND i.status='active' AND i.library_removed_at IS NULL AND " +
        PERSON_MAY_USE_INSTANCE_SQL,
    )
    .bind(instanceId, userId, userId, userId)
    .first<{ id: string }>();
  return row !== null;
}

/** The address the person's account policy resolves against, fresh. */
async function personEmail(
  db: D1Database,
  userId: string,
): Promise<string | null> {
  const row = await db
    .prepare("SELECT email FROM user WHERE id=?")
    .bind(userId)
    .first<{ email: string }>();
  return row?.email ?? null;
}

/**
 * The app account this person holds on this Instance through the client's
 * policy: the same resolution header delivery uses — an existing link first,
 * then the automatic policy — and nothing else. There is deliberately no
 * "account whose name equals the email" fallback: that would hand one
 * person's app data to whoever controls a matching address.
 */
async function resolveClientAccount(
  db: D1Database,
  instanceId: string,
  client: { autoAccount: AppAutoAccount },
  userId: string,
  email: string,
): Promise<string | null> {
  const identity = await readAppIdentityConfig(db, instanceId);
  const resolved = await resolveAppAccount(db, {
    instanceId,
    userId,
    email,
    config: { ...identity, autoAccount: client.autoAccount },
  });
  return resolved?.account ?? null;
}

// ── HTTP helpers ──────────────────────────────────────────────────────────

function browserRedirect(location: string): Response {
  return new Response(null, {
    status: 302,
    headers: {
      location,
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
    },
  });
}

/** A request that names no usable client or redirect: never redirect it. */
function badRequestPage(): Response {
  return new Response(
    "<!doctype html><meta charset=utf-8><title>Invalid request</title>" +
      "<p>The OpenID Connect request is not valid.</p>",
    {
      status: 400,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      },
    },
  );
}

function errorRedirect(
  target: URL,
  issuer: string,
  error: string,
  state: string | null,
  description?: string,
): Response {
  const location = new URL(target.href);
  location.searchParams.set("error", error);
  if (description) location.searchParams.set("error_description", description);
  if (state !== null) location.searchParams.set("state", state);
  location.searchParams.set("iss", issuer);
  return browserRedirect(location.href);
}

function oauthError(
  c: Context<AppEnv>,
  status: 400 | 401,
  error: string,
  description?: string,
) {
  c.header("Cache-Control", "no-store");
  c.header("Pragma", "no-cache");
  return c.json(
    description
      ? { error, error_description: description }
      : { error },
    status,
  );
}

function invalidClient(c: Context<AppEnv>, basic: boolean) {
  if (basic) c.header("WWW-Authenticate", 'Basic realm="ato"');
  return oauthError(c, 401, "invalid_client", "Client authentication failed");
}

function unauthorized(c: Context<AppEnv>) {
  c.header("WWW-Authenticate", 'Bearer error="invalid_token"');
  c.header("Cache-Control", "no-store");
  return c.json({ error: "invalid_token" }, 401);
}

/**
 * The one redirect target this client may use: its Instance's app origin,
 * over HTTPS (HTTP only for a loopback host in tests), no credentials and no
 * fragment. Any other origin — including another Instance's — is refused
 * before a redirect happens.
 */
function validRedirectUri(
  value: string,
  hostSlug: string,
  appsHost: string,
): URL | null {
  let target: URL;
  try {
    target = new URL(value);
  } catch {
    return null;
  }
  if (target.username || target.password || target.hash) return null;
  const expected = new URL(oidcAppOrigin(hostSlug, appsHost));
  if (target.host.toLowerCase() !== expected.host) return null;
  if (target.protocol === "https:") return target;
  if (target.protocol !== "http:") return null;
  const host = target.hostname.toLowerCase();
  const loopback =
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "[::1]" ||
    host.endsWith(".localhost") ||
    /^127\./.test(host);
  return loopback ? target : null;
}

function basicCredentials(
  authorization: string,
): { clientId: string; clientSecret: string } | null {
  const match = /^basic\s+(.+)$/i.exec(authorization);
  if (!match) return null;
  let decoded: string;
  try {
    decoded = atob(match[1].trim());
  } catch {
    return null;
  }
  const separator = decoded.indexOf(":");
  if (separator < 0) return null;
  const decode = (raw: string) => {
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  };
  return {
    clientId: decode(decoded.slice(0, separator)),
    clientSecret: decode(decoded.slice(separator + 1)),
  };
}

function bearerToken(authorization: string | undefined): string {
  const match = /^bearer\s+(.+)$/i.exec(authorization ?? "");
  return match ? match[1].trim() : "";
}

// ── The routes ────────────────────────────────────────────────────────────

/** The session the ordinary self-host sign-in established. */
export interface OidcSession {
  user: { id: string; email: string };
  /** When the browser signed in; the id_token's auth_time. */
  session: { id: string; createdAt: number };
}

export interface SelfhostOidcOptions {
  /**
   * The session these headers present: this environment's session cookie, or
   * a Bearer session token the authorize route has already re-presented as
   * that cookie.
   */
  getSession: (headers: Headers) => Promise<OidcSession | null>;
}

interface AuthorizeClient {
  instanceId: string;
  clientId: string;
  autoAccount: AppAutoAccount;
  deliverEmail: boolean;
  hostSlug: string;
}

interface AuthorizeClientRow {
  instance_id: string;
  client_id: string;
  auto_account: string;
  deliver_email: number;
  host_slug: string;
}

async function readAuthorizeClient(
  db: D1Database,
  clientId: string,
): Promise<AuthorizeClient | null> {
  const row = await db
    .prepare(
      "SELECT c.instance_id AS instance_id, c.client_id AS client_id," +
        " c.auto_account AS auto_account, c.deliver_email AS deliver_email," +
        " i.host_slug AS host_slug" +
        " FROM selfhost_oidc_clients c" +
        " JOIN compute_instances i ON i.id=c.instance_id WHERE c.client_id=?",
    )
    .bind(clientId)
    .first<AuthorizeClientRow>();
  if (!row) return null;
  return {
    instanceId: row.instance_id,
    clientId: row.client_id,
    autoAccount: autoAccountOf(row.auto_account),
    deliverEmail: row.deliver_email === 1,
    hostSlug: row.host_slug,
  };
}

interface CodeRow {
  client_id: string;
  instance_id: string;
  user_id: string;
  account: string;
  redirect_uri: string;
  nonce: string | null;
  code_challenge: string | null;
  scope: string;
  expires_at: number;
  used: number;
}

interface TokenRow {
  client_id: string;
  instance_id: string;
  user_id: string;
  account: string;
  scope: string;
  expires_at: number;
}

const CODE_COLUMNS =
  "client_id, instance_id, user_id, account, redirect_uri, nonce, " +
  "code_challenge, scope, expires_at, used";
const TOKEN_COLUMNS =
  "client_id, instance_id, user_id, account, scope, expires_at";

export function selfhostOidc(
  env: Bindings,
  options: SelfhostOidcOptions,
): Hono<AppEnv> {
  const app = new Hono<AppEnv>();
  const endpoints = oidcEndpoints(publicOrigin(env));
  const issuer = endpoints.issuer;

  // RFC 8414 discovery. The endpoint set is fixed and every comparison an app
  // makes against it is exact: code flow only, RS256 only, S256 PKCE only.
  app.get("/.well-known/openid-configuration", (c) => {
    c.header("Cache-Control", "no-store");
    return c.json({
      issuer,
      authorization_endpoint: endpoints.authorization,
      token_endpoint: endpoints.token,
      userinfo_endpoint: endpoints.userinfo,
      jwks_uri: endpoints.jwks,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"],
      token_endpoint_auth_methods_supported: [
        "client_secret_basic",
        "client_secret_post",
      ],
      code_challenge_methods_supported: ["S256"],
      scopes_supported: [...SUPPORTED_SCOPES],
      claims_supported: [...CLAIMS_SUPPORTED],
    });
  });

  app.get("/jwks", async (c) => {
    const signingKey = await readSigningKey(c.env.DB);
    c.header("Cache-Control", "no-store");
    return c.body("{\"keys\":[" + signingKey.publicJwk + "]}", 200, {
      "content-type": "application/jwk-set+json; charset=utf-8",
    });
  });

  /**
   * The browser step: the person signed in to this installation says yes by
   * loading this URL. No consent screen — the administrator enabling the
   * client on this Instance is the decision.
   */
  app.get("/authorize", async (c) => {
    const requestUrl = new URL(c.req.url);
    const query = requestUrl.searchParams;
    const clientId = query.get("client_id") ?? "";
    const redirectUri = query.get("redirect_uri") ?? "";
    const state = query.get("state");
    const client = clientId ? await readAuthorizeClient(c.env.DB, clientId) : null;
    // A request naming no client, or no target, has no safe answer but a page:
    // redirecting it anywhere would hand an unknown caller a redirector.
    if (!client || !redirectUri) return badRequestPage();
    const target = validRedirectUri(
      redirectUri,
      client.hostSlug,
      appHost(c.env),
    );
    if (!target) return badRequestPage();
    const deny = (error: string, description?: string) =>
      errorRedirect(target, issuer, error, state, description);

    if (query.get("response_type") !== "code")
      return deny("unsupported_response_type", "Only the code flow is supported");
    const requestedScope = (query.get("scope") ?? "").trim();
    const scopes = requestedScope ? requestedScope.split(/\s+/) : [];
    if (!scopes.includes("openid"))
      return deny("invalid_scope", "The openid scope is required");
    if (scopes.some((scope) => !SUPPORTED_SCOPES.includes(scope)))
      return deny("invalid_scope", "Unsupported scope requested");
    if (requestedScope.length > 512)
      return deny("invalid_request", "The scope is too long");
    const nonce = query.get("nonce");
    if (nonce !== null && nonce.length > 512)
      return deny("invalid_request", "The nonce is too long");
    if (state !== null && state.length > 2048)
      return deny("invalid_request", "The state is too long");
    const codeChallenge = query.get("code_challenge");
    const challengeMethod = query.get("code_challenge_method");
    if (codeChallenge !== null) {
      // S256 is the only proof this provider accepts; an omitted method means
      // "plain" by RFC 7636 and is refused here rather than downgraded.
      if (challengeMethod !== "S256" || !PKCE_CHALLENGE.test(codeChallenge))
        return deny("invalid_request", "Only S256 PKCE is supported");
    } else if (challengeMethod !== null) {
      return deny("invalid_request", "A PKCE challenge is required with a method");
    }
    const prompt = query.get("prompt");
    const noInteraction = prompt !== null && prompt.split(/\s+/).includes("none");
    if (noInteraction && prompt.trim() !== "none")
      return deny("invalid_request", "prompt=none cannot be combined");
    // The person is whoever this request's session names: the browser's
    // session cookie, or the same session token an account operating through
    // an HTTP client presents as a Bearer (the REST and MCP routes' one
    // credential form, re-presented as this environment's session cookie for
    // this one read). Only this endpoint reads a session at all — the token
    // and userinfo endpoints authenticate the app and its access tokens — and
    // nothing here sets a cookie on the response.
    const session = await options.getSession(
      withSessionCookieFromBearer(c.req.raw.headers, c.env),
    );
    if (!session) {
      if (noInteraction) return deny("login_required");
      // The ordinary sign-in screen, and back to this exact authorization
      // request. The screen takes its return target as `next`, the same
      // parameter the app proxy's auth recovery hands it; only a path on this
      // origin travels, never a full URL.
      const signInOrigin = (env.PUBLIC_APP_ORIGIN ?? env.PUBLIC_API_ORIGIN ?? "").trim();
      if (!signInOrigin) throw new Error("The application origin is not configured");
      const signIn = new URL("/sign-in", signInOrigin);
      signIn.searchParams.set(
        "next",
        requestUrl.pathname + requestUrl.search,
      );
      return browserRedirect(signIn.href);
    }
    const userId = session.user.id;
    // A suspended person is refused even if a session lingered: the rule is
    // read from the installation on every request.
    if (await isSuspended(c.env.DB, userId)) return deny("access_denied");
    if (!(await personMayUseInstance(c.env.DB, client.instanceId, userId)))
      return deny("access_denied");
    const email = await personEmail(c.env.DB, userId);
    if (!email) return deny("access_denied");
    let account: string | null;
    try {
      account = await resolveClientAccount(
        c.env.DB,
        client.instanceId,
        client,
        userId,
        email,
      );
    } catch {
      console.error(
        "App identity link failed for Instance " + client.instanceId,
      );
      return deny("server_error");
    }
    // No link and no automatic policy: this person has no app account, so the
    // app must not be told they are anybody.
    if (!account) return deny("access_denied");

    const now = Date.now();
    const code = randomTokenBody();
    const codeHash = await sha256Hex(code);
    await c.env.DB.prepare("DELETE FROM selfhost_oidc_codes WHERE expires_at<=?")
      .bind(now)
      .run();
    await c.env.DB.prepare(
      "INSERT INTO selfhost_oidc_codes" +
        "(code_hash,client_id,instance_id,user_id,account,redirect_uri,nonce," +
        "code_challenge,scope,expires_at,used) VALUES(?,?,?,?,?,?,?,?,?,?,0)",
    )
      .bind(
        codeHash,
        client.clientId,
        client.instanceId,
        userId,
        account,
        redirectUri,
        nonce,
        codeChallenge,
        scopes.join(" "),
        now + OIDC_CODE_SECONDS * 1000,
      )
      .run();
    target.searchParams.set("code", code);
    if (state !== null) target.searchParams.set("state", state);
    target.searchParams.set("iss", issuer);
    return browserRedirect(target.href);
  });

  app.post("/token", bodyLimit({ maxSize: 16 * 1024 }), async (c) => {
    const mediaType = (c.req.header("content-type") ?? "")
      .split(";")[0]
      .trim()
      .toLowerCase();
    if (mediaType !== "application/x-www-form-urlencoded")
      return oauthError(
        c,
        400,
        "invalid_request",
        "Expected application/x-www-form-urlencoded",
      );
    const form = new URLSearchParams(await c.req.text());

    // Client authentication: Basic first, else the two body fields. A request
    // that presents both is refused rather than guessing which one is the app.
    const authorization = c.req.header("authorization");
    let clientId = "";
    let clientSecret = "";
    let basic = false;
    if (authorization !== undefined) {
      const credentials = basicCredentials(authorization);
      if (!credentials) return invalidClient(c, true);
      if (form.has("client_id") || form.has("client_secret"))
        return oauthError(
          c,
          400,
          "invalid_request",
          "Use one client authentication method",
        );
      basic = true;
      clientId = credentials.clientId;
      clientSecret = credentials.clientSecret;
    } else {
      clientId = form.get("client_id") ?? "";
      clientSecret = form.get("client_secret") ?? "";
    }
    const client = clientId
      ? await readOidcClientRecordByClientId(c.env.DB, clientId)
      : null;
    if (!client || !clientSecret) return invalidClient(c, basic);
    const presented = await sha256Hex(clientSecret);
    if (!constantTimeEqual(presented, client.secretHash))
      return invalidClient(c, basic);

    const grantType = form.get("grant_type") ?? "";
    if (!grantType)
      return oauthError(c, 400, "invalid_request", "grant_type is required");
    if (grantType !== "authorization_code")
      return oauthError(c, 400, "unsupported_grant_type");
    const code = form.get("code") ?? "";
    if (!code)
      return oauthError(c, 400, "invalid_request", "code is required");
    const codeHash = await sha256Hex(code);
    const row = await c.env.DB.prepare(
      "SELECT " + CODE_COLUMNS + " FROM selfhost_oidc_codes WHERE code_hash=?",
    )
      .bind(codeHash)
      .first<CodeRow>();
    // Every answer below is the same RFC 6749 invalid_grant: a code that does
    // not exist, belonged to another client, expired, was already spent, was
    // issued for another redirect, or lost its PKCE proof tells the caller
    // nothing it does not already know.
    if (!row) return oauthError(c, 400, "invalid_grant");
    const now = Date.now();
    if (row.client_id !== client.clientId)
      return oauthError(c, 400, "invalid_grant");
    if (row.used !== 0 || row.expires_at <= now)
      return oauthError(c, 400, "invalid_grant");
    const redirectUri = form.get("redirect_uri") ?? "";
    if (redirectUri !== row.redirect_uri)
      return oauthError(c, 400, "invalid_grant");
    // Suspension refuses the exchange as well as the browser step; the code is
    // not spent, so resuming restores a still-valid code's meaning.
    if (await isSuspended(c.env.DB, row.user_id))
      return oauthError(c, 400, "invalid_grant");
    const verifier = form.get("code_verifier");
    if (row.code_challenge !== null) {
      if (!verifier || !PKCE_VERIFIER.test(verifier))
        return oauthError(c, 400, "invalid_grant");
      const computed = await sha256Base64Url(verifier);
      if (!constantTimeEqual(computed, row.code_challenge))
        return oauthError(c, 400, "invalid_grant");
    } else if (verifier !== null) {
      return oauthError(c, 400, "invalid_grant");
    }
    if (!(await personMayUseInstance(c.env.DB, row.instance_id, row.user_id)))
      return oauthError(c, 400, "invalid_grant");
    // Spend the code in one statement: of two racing token requests exactly
    // one changes the row, and the other gets invalid_grant.
    const claimed = await c.env.DB.prepare(
      "UPDATE selfhost_oidc_codes SET used=1" +
        " WHERE code_hash=? AND used=0 AND expires_at>?",
    )
      .bind(codeHash, now)
      .run();
    if (claimed.meta.changes !== 1)
      return oauthError(c, 400, "invalid_grant");

    const email = await personEmail(c.env.DB, row.user_id);
    if (!email) return oauthError(c, 400, "invalid_grant");
    const secret = env.RUN_CONTROL_SESSION_ROOT_SECRET ?? "";
    const subject = await oidcSubject(secret, row.instance_id, row.user_id);
    const signingKey = await readSigningKey(c.env.DB);
    const issuedAt = Math.floor(now / 1000);
    const claims: Record<string, unknown> = {
      iss: issuer,
      sub: subject,
      aud: client.clientId,
      exp: issuedAt + OIDC_ID_TOKEN_SECONDS,
      iat: issuedAt,
      // No session is carried through the code row, so the code's own issue
      // time is the authentication time this token can honestly name.
      auth_time: issuedAt,
      preferred_username: row.account,
      name: row.account,
    };
    if (row.nonce !== null) claims.nonce = row.nonce;
    if (client.deliverEmail) {
      claims.email = email;
      claims.email_verified = true;
    }
    const idToken = await signJwt(signingKey, claims);

    const accessToken = randomTokenBody();
    const tokenHash = await sha256Hex(accessToken);
    await c.env.DB.prepare("DELETE FROM selfhost_oidc_tokens WHERE expires_at<=?")
      .bind(now)
      .run();
    await c.env.DB.prepare(
      "INSERT INTO selfhost_oidc_tokens" +
        "(token_hash,client_id,instance_id,user_id,account,scope,expires_at)" +
        " VALUES(?,?,?,?,?,?,?)",
    )
      .bind(
        tokenHash,
        row.client_id,
        row.instance_id,
        row.user_id,
        row.account,
        row.scope,
        now + OIDC_ACCESS_TOKEN_SECONDS * 1000,
      )
      .run();

    c.header("Cache-Control", "no-store");
    c.header("Pragma", "no-cache");
    return c.json({
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: OIDC_ACCESS_TOKEN_SECONDS,
      id_token: idToken,
      scope: row.scope,
    });
  });

  const userinfo = async (c: Context<AppEnv>) => {
    const token = bearerToken(c.req.header("authorization"));
    if (!token) return unauthorized(c);
    const tokenHash = await sha256Hex(token);
    const row = await c.env.DB.prepare(
      "SELECT " + TOKEN_COLUMNS + " FROM selfhost_oidc_tokens WHERE token_hash=?",
    )
      .bind(tokenHash)
      .first<TokenRow>();
    if (!row || row.expires_at <= Date.now()) return unauthorized(c);
    if (await isSuspended(c.env.DB, row.user_id)) return unauthorized(c);
    // The client must still exist and still be the one the token was issued
    // for; disabling and re-enabling the Instance's client invalidates the
    // tokens issued before.
    const client = await readOidcClientRecord(c.env.DB, row.instance_id);
    if (!client || client.clientId !== row.client_id) return unauthorized(c);
    if (!(await personMayUseInstance(c.env.DB, row.instance_id, row.user_id)))
      return unauthorized(c);
    const email = await personEmail(c.env.DB, row.user_id);
    if (!email) return unauthorized(c);
    let account: string | null;
    try {
      account = await resolveClientAccount(
        c.env.DB,
        row.instance_id,
        { autoAccount: client.autoAccount },
        row.user_id,
        email,
      );
    } catch {
      return unauthorized(c);
    }
    // The mapping this token was issued under is gone: a removed link, a
    // changed policy or a different derived account is a new person.
    if (account === null || account !== row.account) return unauthorized(c);
    const subject = await oidcSubject(
      env.RUN_CONTROL_SESSION_ROOT_SECRET ?? "",
      row.instance_id,
      row.user_id,
    );
    const body: Record<string, unknown> = {
      sub: subject,
      preferred_username: row.account,
      name: row.account,
    };
    if (client.deliverEmail) {
      body.email = email;
      body.email_verified = true;
    }
    c.header("Cache-Control", "no-store");
    return c.json(body);
  };
  app.on(["GET", "POST"], "/userinfo", userinfo);

  return app;
}