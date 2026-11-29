/**
 * The Coordinator as its apps' OpenID Provider.
 *
 * The flow is exercised end to end over the real listening sockets: a real
 * Coordinator process, a real Better Auth sign-in, the discovery and JWKS
 * documents an app reads, the browser authorization, the code exchange with
 * client authentication and PKCE, and the userinfo call. The id_token is
 * verified against the JWKS with node:crypto — a signature the test checks
 * itself, not one the implementation claims.
 *
 * The gateway test drives the real app request path in this process (the
 * app-view grant, the admission, handleAppProxy and the outbound builder) with
 * only the final Runner dial captured, exactly as the identity-delivery tests
 * do, and checks that an OIDC Instance's app cookies are bound to one viewer.
 */
import assert from "node:assert/strict";
import {
  createHash,
  createHmac,
  createPublicKey,
  randomBytes,
  verify as verifySignature,
} from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { request as httpRequest } from "node:http";
import test from "node:test";
import { buildSelfhost } from "./build.mjs";
import { installation } from "./auth-harness.mjs";

const root = resolve(".");
const coordinatorScript = resolve("dist/selfhost/server.mjs");
const APP_VIEW_COOKIE = "__Host-ato_app_view";
const BASE_HOST = "apps.control.example.invalid";
const INGRESS = "https://runner.example.invalid";
const ISSUER_PATH = "/v1/selfhost/oidc";
const INSTANCE_ID = "cinst-oidc";
const HOST_SLUG = "cinst-cloud";
const APP_ORIGIN = "https://" + HOST_SLUG + "." + BASE_HOST;
const REDIRECT_URI = APP_ORIGIN + "/apps/user_oidc/code";
const MEMBER_EMAIL = "member@example.invalid";
const OUTSIDER_EMAIL = "outsider@example.invalid";
const CLIENT_SECRET = randomBytes(32).toString("base64url");
const VERIFIER = randomBytes(48).toString("base64url");
const s256 = (verifier) =>
  createHash("sha256").update(verifier).digest("base64url");
const sha256Hex = (value) =>
  createHash("sha256").update(value).digest("hex");

/** The gateway source, bundled so a test can drive the real app handlers. */
async function gatewayBundle() {
  await mkdir(join(root, ".tmp"), { recursive: true });
  const directory = await mkdtemp(join(root, ".tmp/oidc-gateway-"));
  const entry = join(directory, "oidc-entry.mjs");
  await writeFile(
    entry,
    [
      "export { selfhostSurfaces } from " +
        JSON.stringify(join(root, "selfhost/surfaces.ts")) +
        ";",
      "export { openStorage, localDatabase } from " +
        JSON.stringify(join(root, "selfhost/sqlite.mjs")) +
        ";",
      "export { APP_BINDING_COOKIE, computeAppBinding } from " +
        JSON.stringify(join(root, "selfhost/app-binding.ts")) +
        ";",
    ].join("\n"),
  );
  const output = join(directory, "bundle");
  await buildSelfhost({
    entryPoint: entry,
    outputDir: output,
    metafilePath: undefined,
  });
  const bundle = await import(
    pathToFileURL(join(output, "oidc-entry.mjs")).href
  );
  return { bundle, directory };
}

/** A refusal is non-zero, one line of explanation, and no throw site. */
function assertRefused(result, pattern) {
  assert.notEqual(result.status, 0, result.stdout || result.stderr);
  assert.match(result.stderr, pattern);
  assert.doesNotMatch(result.stderr, /^\s+at\s/m);
  const lines = result.stderr
    .split("\n")
    .filter((line) => line.trim())
    .filter((line) => !/ExperimentalWarning|--trace-warnings/.test(line));
  assert.equal(
    lines.length,
    1,
    "expected one line: " + JSON.stringify(result.stderr),
  );
}

/** One HTTP request against a Coordinator's loopback listener. */
function request(site, path, { method = "GET", headers = {}, body } = {}) {
  return new Promise((accept, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port: site.port,
        path,
        method,
        headers: { host: site.host, ...headers },
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {}
          accept({ status: res.statusCode, headers: res.headers, text, json });
        });
      },
    );
    req.on("error", reject);
    req.end(body === undefined ? undefined : body);
  });
}

/** A password sign-in; the three-per-window limit gets one patient retry. */
async function signIn(site, email, password) {
  const attempt = () =>
    request(site, "/api/auth/sign-in/email", {
      method: "POST",
      headers: { origin: site.origin, "content-type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
  let response = await attempt();
  if (response.status === 429) {
    await new Promise((done) => setTimeout(done, 10_500));
    response = await attempt();
  }
  assert.equal(response.status, 200, response.text);
  return (response.headers["set-cookie"] ?? [])
    .map((line) => line.split(";")[0])
    .join("; ");
}

function authorizationRequest(clientId, overrides = {}) {
  const params = {
    response_type: "code",
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    scope: "openid profile email",
    state: "state-" + randomBytes(8).toString("hex"),
    nonce: "nonce-" + randomBytes(8).toString("hex"),
    code_challenge: s256(VERIFIER),
    code_challenge_method: "S256",
    ...overrides,
  };
  // An undefined override means "do not send this parameter" (a null would be
  // sent as the four-letter string "null" by URLSearchParams).
  for (const key of Object.keys(params))
    if (params[key] === undefined) delete params[key];
  return params;
}

function authorizePath(params) {
  return ISSUER_PATH + "/authorize?" + new URLSearchParams(params).toString();
}

function authorize(site, params, cookie) {
  const headers = { accept: "text/html" };
  if (cookie) headers.cookie = cookie;
  return request(site, authorizePath(params), { headers });
}

/** The session token a `Cookie` header carries, as a Bearer would send it. */
function sessionToken(site, cookie) {
  const pair = cookie
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(site.cookiePrefix + ".session_token="));
  assert.ok(pair, "the sign-in issued a session cookie");
  return pair.slice(pair.indexOf("=") + 1);
}

/** The browser step as an account operating through an HTTP client makes it. */
function authorizeWithBearer(site, params, token) {
  return request(site, authorizePath(params), {
    headers: { accept: "text/html", authorization: "Bearer " + token },
  });
}

/** The Bearer responses are credential reads: they never issue a cookie. */
function assertNoSetCookie(response) {
  assert.equal(
    response.headers["set-cookie"],
    undefined,
    "a Bearer authorize response set a cookie",
  );
}

function tokenRequest(site, fields, auth) {
  const headers = { "content-type": "application/x-www-form-urlencoded" };
  if (auth) {
    headers.authorization =
      "Basic " +
      Buffer.from(auth.clientId + ":" + auth.secret).toString("base64");
  }
  return request(site, ISSUER_PATH + "/token", {
    method: "POST",
    headers,
    body: new URLSearchParams(fields).toString(),
  });
}

function userinfoRequest(site, accessToken, method = "GET") {
  return request(site, ISSUER_PATH + "/userinfo", {
    method,
    headers: { authorization: "Bearer " + accessToken },
  });
}

/** Verify one id_token the way an app would, and return its claims. */
function verifyIdToken(idToken, jwks, audience) {
  const parts = idToken.split(".");
  assert.equal(parts.length, 3, "an id_token has three parts");
  const header = JSON.parse(
    Buffer.from(parts[0], "base64url").toString("utf8"),
  );
  assert.equal(header.alg, "RS256");
  assert.equal(header.typ, "JWT");
  const jwk = jwks.keys.find((key) => key.kid === header.kid);
  assert.ok(jwk, "the id_token names a published key");
  const publicKey = createPublicKey({ key: jwk, format: "jwk" });
  assert.equal(
    verifySignature(
      "RSA-SHA256",
      Buffer.from(parts[0] + "." + parts[1]),
      publicKey,
      Buffer.from(parts[2], "base64url"),
    ),
    true,
    "the id_token signature verifies against the JWKS",
  );
  const claims = JSON.parse(
    Buffer.from(parts[1], "base64url").toString("utf8"),
  );
  assert.equal(claims.aud, audience);
  return claims;
}

function assertRedirectError(response, { redirectUri, error, state }) {
  assert.equal(response.status, 302, response.text);
  const location = new URL(response.headers.location);
  const expected = new URL(redirectUri);
  assert.equal(location.origin, expected.origin);
  assert.equal(location.pathname, expected.pathname);
  assert.equal(location.searchParams.get("error"), error);
  if (state !== undefined)
    assert.equal(location.searchParams.get("state"), state);
}

/** One Instance row, written as the import pipeline would have written it. */
function seedInstance(site, instanceId, hostSlug, ownerId) {
  const appId = "app-" + instanceId;
  const schemaId = "schema-" + instanceId;
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload',?)",
    appId,
    ownerId,
    "App",
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)",
    schemaId,
    appId,
    "revision-" + instanceId,
    "materialization-" + instanceId,
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)",
    instanceId,
    ownerId,
    appId,
    schemaId,
    hostSlug,
  );
}

/** Issue one authorization code through the real browser step. */
async function issueCode(site, clientId, cookie, overrides = {}) {
  const params = authorizationRequest(clientId, overrides);
  const response = await authorize(site, params, cookie);
  assert.equal(response.status, 302, response.text);
  const location = new URL(response.headers.location);
  const code = location.searchParams.get("code");
  assert.ok(
    code,
    "the authorization returned a code from " + response.headers.location,
  );
  return { params, code };
}

// ── Cookie helpers for the gateway test ───────────────────────────────────

function setCookies(response) {
  const headers = response.headers;
  if (typeof headers.getSetCookie === "function") return headers.getSetCookie();
  const joined = headers.get("set-cookie");
  return joined ? [joined] : [];
}

function cookieLine(response, name) {
  return setCookies(response).find((line) => line.startsWith(name + "="));
}

function lineName(line) {
  return line.slice(0, line.indexOf("="));
}

function lineValue(line) {
  const at = line.indexOf("=");
  const end = line.indexOf(";");
  return line.slice(at + 1, end === -1 ? undefined : end);
}

function parseCookieHeader(header) {
  const cookies = new Map();
  for (const part of (header ?? "").split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const at = trimmed.indexOf("=");
    if (at < 1) continue;
    cookies.set(trimmed.slice(0, at).trim(), trimmed.slice(at + 1).trim());
  }
  return cookies;
}

/** Cookies a browser would hold for one app host. */
function cookieJar() {
  const values = new Map();
  return {
    store(response) {
      for (const line of setCookies(response)) {
        const pair = line.split(";")[0];
        const at = pair.indexOf("=");
        if (at < 1) continue;
        const name = pair.slice(0, at).trim();
        const value = pair.slice(at + 1).trim();
        const expiry = line
          .split(";")
          .slice(1)
          .find((attribute) => /^\s*max-age\s*=/i.test(attribute));
        const maxAge = expiry ? Number(expiry.split("=")[1]) : null;
        if (maxAge === 0 || value === "") values.delete(name);
        else values.set(name, value);
      }
      return this;
    },
    header() {
      return [...values]
        .map(([name, value]) => name + "=" + value)
        .join("; ");
    },
    has: (name) => values.has(name),
    get: (name) => values.get(name),
    set(name, value) {
      values.set(name, value);
      return this;
    },
    delete(name) {
      values.delete(name);
      return this;
    },
  };
}

test(
  "the Coordinator signs an app's people in through OpenID Connect",
  { timeout: 300000 },
  async (t) => {
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    const memberPassword = randomBytes(24).toString("hex");
    const outsiderPassword = randomBytes(24).toString("hex");
    site.secrets.add(memberPassword);
    site.secrets.add(outsiderPassword);
    site.secrets.add(CLIENT_SECRET);
    for (const [email, password] of [
      [MEMBER_EMAIL, memberPassword],
      [OUTSIDER_EMAIL, outsiderPassword],
    ]) {
      const created = await site.cli(["create-user", email], password + "\n");
      assert.equal(created.status, 0, created.stderr);
    }
    const owner = site.sql(
      "SELECT id, email FROM user WHERE email=?",
      site.email,
    )[0];
    const member = site.sql(
      "SELECT id FROM user WHERE email=?",
      MEMBER_EMAIL,
    )[0];
    const outsider = site.sql(
      "SELECT id FROM user WHERE email=?",
      OUTSIDER_EMAIL,
    )[0];
    assert.ok(owner && member && outsider);
    seedInstance(site, INSTANCE_ID, HOST_SLUG, owner.id);
    // A second Instance, so a redirect on another Instance's origin is tested
    // against a real app origin rather than a made-up one.
    seedInstance(site, "cinst-other", "other", owner.id);

    await site.start();
    const configured = await site.cli(
      ["set-app-oidc", INSTANCE_ID, "--auto", "email", "--email"],
      CLIENT_SECRET + "\n",
    );
    assert.equal(configured.status, 0, configured.stderr);
    assert.equal(
      configured.stdout.includes(CLIENT_SECRET),
      false,
      "the client secret is never printed",
    );
    const set = JSON.parse(configured.stdout);
    assert.deepEqual(Object.keys(set).sort(), [
      "client_id",
      "discovery_url",
      "instance_id",
      "issuer",
      "redirect_origin",
    ]);
    assert.equal(set.instance_id, INSTANCE_ID);
    assert.equal(set.client_id, "ato-" + INSTANCE_ID);
    assert.equal(set.issuer, site.origin + ISSUER_PATH);
    assert.equal(
      set.discovery_url,
      site.origin + ISSUER_PATH + "/.well-known/openid-configuration",
    );
    assert.equal(set.redirect_origin, APP_ORIGIN);
    const clientId = set.client_id;

    const ownerCookie = await signIn(site, site.email, site.password);
    const memberCookie = await signIn(site, MEMBER_EMAIL, memberPassword);
    const outsiderCookie = await signIn(site, OUTSIDER_EMAIL, outsiderPassword);
    const added = await site.cli([
      "add-app-member",
      INSTANCE_ID,
      "--user",
      MEMBER_EMAIL,
    ]);
    assert.equal(added.status, 0, added.stderr);

    const rootSecret = site.sql(
      "SELECT control_secret FROM selfhost_install",
    )[0].control_secret;
    const expectedSub = (userId) =>
      createHmac("sha256", rootSecret)
        .update("ato.selfhost.oidc.sub@1\n" + INSTANCE_ID + "\n" + userId)
        .digest("base64url");

    let jwks;
    let ownerSub;
    let ownerAccessToken;
    let memberAccessToken;
    let renamedCookie;
    let pendingCodeForDisable;

    await t.test(
      "discovery and JWKS describe exactly the code flow this provider offers",
      async () => {
        const discovery = await request(
          site,
          ISSUER_PATH + "/.well-known/openid-configuration",
        );
        assert.equal(discovery.status, 200, discovery.text);
        assert.equal(discovery.headers["cache-control"], "no-store");
        assert.equal(discovery.json.issuer, site.origin + ISSUER_PATH);
        assert.equal(
          discovery.json.authorization_endpoint,
          site.origin + ISSUER_PATH + "/authorize",
        );
        assert.equal(
          discovery.json.token_endpoint,
          site.origin + ISSUER_PATH + "/token",
        );
        assert.equal(
          discovery.json.userinfo_endpoint,
          site.origin + ISSUER_PATH + "/userinfo",
        );
        assert.equal(
          discovery.json.jwks_uri,
          site.origin + ISSUER_PATH + "/jwks",
        );
        assert.deepEqual(discovery.json.response_types_supported, ["code"]);
        assert.deepEqual(discovery.json.grant_types_supported, [
          "authorization_code",
        ]);
        assert.deepEqual(discovery.json.subject_types_supported, ["public"]);
        assert.deepEqual(
          discovery.json.id_token_signing_alg_values_supported,
          ["RS256"],
        );
        assert.deepEqual(
          discovery.json.token_endpoint_auth_methods_supported,
          ["client_secret_basic", "client_secret_post"],
        );
        assert.deepEqual(discovery.json.code_challenge_methods_supported, [
          "S256",
        ]);
        assert.deepEqual(discovery.json.scopes_supported, [
          "openid",
          "profile",
          "email",
        ]);
        for (const claim of [
          "sub",
          "iss",
          "aud",
          "exp",
          "iat",
          "auth_time",
          "nonce",
          "preferred_username",
          "name",
          "email",
          "email_verified",
        ])
          assert.ok(
            discovery.json.claims_supported.includes(claim),
            claim + " is advertised",
          );

        const response = await request(site, ISSUER_PATH + "/jwks");
        assert.equal(response.status, 200, response.text);
        assert.match(
          response.headers["content-type"],
          /^application\/jwk-set\+json/,
        );
        jwks = response.json;
        assert.equal(jwks.keys.length, 1);
        const jwk = jwks.keys[0];
        assert.equal(jwk.kty, "RSA");
        assert.equal(jwk.alg, "RS256");
        assert.equal(jwk.use, "sig");
        assert.equal(typeof jwk.kid, "string");
        assert.equal(jwk.d, undefined, "no private exponent is published");
        assert.equal(jwk.p, undefined, "no prime factor is published");
      },
    );

    await t.test(
      "a signed-in person authorizes, exchanges and is returned as themselves",
      async () => {
        const params = authorizationRequest(clientId);
        const response = await authorize(site, params, ownerCookie);
        assert.equal(response.status, 302, response.text);
        assert.equal(response.headers["cache-control"], "no-store");
        assert.equal(response.headers["referrer-policy"], "no-referrer");
        const location = new URL(response.headers.location);
        assert.equal(location.origin + location.pathname, REDIRECT_URI);
        assert.equal(location.searchParams.get("state"), params.state);
        assert.equal(location.searchParams.get("iss"), site.origin + ISSUER_PATH);
        const code = location.searchParams.get("code");
        assert.match(code, /^[A-Za-z0-9_-]{43}$/);

        // The code exists in the database only as its hash, and it is bound to
        // the client, the redirect, the person and the nonce.
        const stored = site.sql(
          "SELECT code_hash, client_id, user_id, account, redirect_uri, nonce, code_challenge, scope, expires_at, used FROM selfhost_oidc_codes WHERE client_id=?",
          clientId,
        )[0];
        assert.equal(stored.code_hash, sha256Hex(code));
        assert.notEqual(stored.code_hash, code);
        assert.equal(stored.client_id, clientId);
        assert.equal(stored.user_id, owner.id);
        assert.equal(stored.account, site.email.toLowerCase());
        assert.equal(stored.redirect_uri, REDIRECT_URI);
        assert.equal(stored.nonce, params.nonce);
        assert.equal(stored.code_challenge, s256(VERIFIER));
        assert.equal(stored.scope, "openid profile email");
        assert.equal(stored.used, 0);
        assert.ok(stored.expires_at > Date.now());
        assert.ok(stored.expires_at <= Date.now() + 61_000);

        const exchanged = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: REDIRECT_URI,
            code_verifier: VERIFIER,
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(exchanged.status, 200, exchanged.text);
        assert.equal(exchanged.headers["cache-control"], "no-store");
        assert.equal(exchanged.json.token_type, "Bearer");
        assert.equal(exchanged.json.expires_in, 600);
        assert.equal(exchanged.json.scope, "openid profile email");
        assert.match(exchanged.json.access_token, /^[A-Za-z0-9_-]{43}$/);
        assert.equal(
          site.sql(
            "SELECT used FROM selfhost_oidc_codes WHERE code_hash=?",
            sha256Hex(code),
          )[0].used,
          1,
        );

        // The bearer token is stored only as its hash.
        const tokenRow = site.sql(
          "SELECT token_hash, user_id, account, scope FROM selfhost_oidc_tokens WHERE client_id=?",
          clientId,
        )[0];
        assert.equal(tokenRow.token_hash, sha256Hex(exchanged.json.access_token));
        assert.notEqual(tokenRow.token_hash, exchanged.json.access_token);
        assert.equal(tokenRow.user_id, owner.id);
        assert.equal(tokenRow.account, site.email.toLowerCase());

        const claims = verifyIdToken(exchanged.json.id_token, jwks, clientId);
        assert.equal(claims.iss, site.origin + ISSUER_PATH);
        assert.equal(claims.sub, expectedSub(owner.id));
        assert.equal(claims.nonce, params.nonce);
        assert.equal(claims.preferred_username, site.email.toLowerCase());
        assert.equal(claims.name, site.email.toLowerCase());
        assert.equal(claims.email, site.email.toLowerCase());
        assert.equal(claims.email_verified, true);
        assert.equal(claims.exp - claims.iat, 300);
        assert.equal(claims.auth_time, claims.iat);

        const info = await userinfoRequest(site, exchanged.json.access_token);
        assert.equal(info.status, 200, info.text);
        assert.equal(info.headers["cache-control"], "no-store");
        assert.deepEqual(info.json, {
          sub: claims.sub,
          preferred_username: claims.preferred_username,
          name: claims.name,
          email: claims.email,
          email_verified: true,
        });
        const posted = await userinfoRequest(
          site,
          exchanged.json.access_token,
          "POST",
        );
        assert.equal(posted.status, 200, posted.text);
        assert.equal(posted.json.sub, claims.sub);

        ownerSub = claims.sub;
        ownerAccessToken = exchanged.json.access_token;

        // client_secret_post is the other advertised client authentication.
        const second = await issueCode(site, clientId, ownerCookie);
        const byPost = await tokenRequest(site, {
          grant_type: "authorization_code",
          code: second.code,
          redirect_uri: REDIRECT_URI,
          code_verifier: VERIFIER,
          client_id: clientId,
          client_secret: CLIENT_SECRET,
        });
        assert.equal(byPost.status, 200, byPost.text);
        assert.equal(byPost.json.token_type, "Bearer");
      },
    );

    await t.test("two people get different subjects", async () => {
      const { code } = await issueCode(site, clientId, memberCookie);
      const exchanged = await tokenRequest(
        site,
        {
          grant_type: "authorization_code",
          code,
          redirect_uri: REDIRECT_URI,
          code_verifier: VERIFIER,
        },
        { clientId, secret: CLIENT_SECRET },
      );
      assert.equal(exchanged.status, 200, exchanged.text);
      const claims = verifyIdToken(exchanged.json.id_token, jwks, clientId);
      assert.equal(claims.sub, expectedSub(member.id));
      assert.notEqual(claims.sub, ownerSub);
      assert.equal(claims.preferred_username, MEMBER_EMAIL);
      assert.equal(claims.email, MEMBER_EMAIL);
      const info = await userinfoRequest(site, exchanged.json.access_token);
      assert.equal(info.status, 200, info.text);
      assert.equal(info.json.sub, claims.sub);
      memberAccessToken = exchanged.json.access_token;
    });

    await t.test(
      "a request naming an unknown client or another origin is refused without a redirect",
      async () => {
        const unknown = await authorize(
          site,
          authorizationRequest("ato-missing"),
          ownerCookie,
        );
        assert.equal(unknown.status, 400, unknown.text);
        assert.equal(unknown.headers.location, undefined);

        for (const redirect of [
          "https://evil.invalid/callback",
          "https://other." + BASE_HOST + "/callback",
          "http://" + HOST_SLUG + "." + BASE_HOST + "/callback",
          REDIRECT_URI + "#fragment",
        ]) {
          const refused = await authorize(
            site,
            authorizationRequest(clientId, { redirect_uri: redirect }),
            ownerCookie,
          );
          assert.equal(refused.status, 400, redirect);
          assert.equal(refused.headers.location, undefined, redirect);
          assert.match(refused.headers["content-type"], /^text\/html/);
        }
      },
    );

    await t.test(
      "without a session the browser goes to sign-in, or gets login_required",
      async () => {
        const params = authorizationRequest(clientId);
        const path = authorizePath(params);
        const signedOut = await request(site, path, {
          headers: { accept: "text/html" },
        });
        assert.equal(signedOut.status, 302, signedOut.text);
        const signInUrl = new URL(signedOut.headers.location);
        assert.equal(signInUrl.origin, site.origin);
        assert.equal(signInUrl.pathname, "/sign-in");
        // Only a same-origin path travels: the exact authorization request.
        assert.equal(signInUrl.searchParams.get("next"), path);
        assert.ok(
          signInUrl.searchParams.get("next").startsWith(ISSUER_PATH + "/authorize?"),
        );

        const silent = authorizationRequest(clientId, { prompt: "none" });
        const none = await authorize(site, silent);
        assertRedirectError(none, {
          redirectUri: REDIRECT_URI,
          error: "login_required",
          state: silent.state,
        });
        assert.equal(
          new URL(none.headers.location).searchParams.get("iss"),
          site.origin + ISSUER_PATH,
        );
      },
    );

    await t.test(
      "a person who may not use the Instance is refused with access_denied",
      async () => {
        const params = authorizationRequest(clientId);
        const denied = await authorize(site, params, outsiderCookie);
        assertRedirectError(denied, {
          redirectUri: REDIRECT_URI,
          error: "access_denied",
          state: params.state,
        });
      },
    );

    await t.test(
      "an account signs in with its session token as a Bearer and no cookie",
      async () => {
        const ownerToken = sessionToken(site, ownerCookie);
        const params = authorizationRequest(clientId);
        const response = await authorizeWithBearer(site, params, ownerToken);
        assert.equal(response.status, 302, response.text);
        assertNoSetCookie(response);
        const location = new URL(response.headers.location);
        assert.equal(location.origin + location.pathname, REDIRECT_URI);
        assert.equal(location.searchParams.get("state"), params.state);
        assert.equal(
          location.searchParams.get("iss"),
          site.origin + ISSUER_PATH,
        );
        const code = location.searchParams.get("code");
        assert.match(code, /^[A-Za-z0-9_-]{43}$/);
        // The code names the same person and app account the cookie path names.
        assert.equal(
          site.sql(
            "SELECT user_id FROM selfhost_oidc_codes WHERE code_hash=?",
            sha256Hex(code),
          )[0].user_id,
          owner.id,
        );
        const exchanged = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: REDIRECT_URI,
            code_verifier: VERIFIER,
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(exchanged.status, 200, exchanged.text);
        const claims = verifyIdToken(exchanged.json.id_token, jwks, clientId);
        assert.equal(claims.sub, expectedSub(owner.id));
        assert.equal(claims.preferred_username, site.email.toLowerCase());

        // An invalid Bearer is no session at all: the same sign-in redirect a
        // cookie-less browser gets, and still no cookie issued.
        const invalidParams = authorizationRequest(clientId);
        const invalid = await authorizeWithBearer(
          site,
          invalidParams,
          randomBytes(32).toString("base64url"),
        );
        assert.equal(invalid.status, 302, invalid.text);
        assertNoSetCookie(invalid);
        const signInUrl = new URL(invalid.headers.location);
        assert.equal(signInUrl.origin, site.origin);
        assert.equal(signInUrl.pathname, "/sign-in");
        assert.equal(
          signInUrl.searchParams.get("next"),
          authorizePath(invalidParams),
        );
        const silent = authorizationRequest(clientId, { prompt: "none" });
        const none = await authorizeWithBearer(
          site,
          silent,
          randomBytes(32).toString("base64url"),
        );
        assertNoSetCookie(none);
        assertRedirectError(none, {
          redirectUri: REDIRECT_URI,
          error: "login_required",
          state: silent.state,
        });

        // Being signed in is not being allowed on this Instance: an account
        // the cookie path refuses is refused with the same Bearer.
        const outsiderParams = authorizationRequest(clientId);
        const outsider = await authorizeWithBearer(
          site,
          outsiderParams,
          sessionToken(site, outsiderCookie),
        );
        assertNoSetCookie(outsider);
        assertRedirectError(outsider, {
          redirectUri: REDIRECT_URI,
          error: "access_denied",
          state: outsiderParams.state,
        });

        // A suspended account's session token is refused at the same step.
        site.sql(
          "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
          member.id,
          new Date().toISOString(),
        );
        const suspendedParams = authorizationRequest(clientId);
        const suspended = await authorizeWithBearer(
          site,
          suspendedParams,
          sessionToken(site, memberCookie),
        );
        assertNoSetCookie(suspended);
        assertRedirectError(suspended, {
          redirectUri: REDIRECT_URI,
          error: "access_denied",
          state: suspendedParams.state,
        });
        site.sql(
          "DELETE FROM selfhost_user_suspensions WHERE user_id=?",
          member.id,
        );

        // No other OIDC endpoint takes a session token: the token endpoint
        // authenticates the client, and userinfo its own access token.
        const asClient = await request(site, ISSUER_PATH + "/token", {
          method: "POST",
          headers: {
            authorization: "Bearer " + ownerToken,
            "content-type": "application/x-www-form-urlencoded",
          },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code: "irrelevant",
            redirect_uri: REDIRECT_URI,
            client_id: clientId,
          }).toString(),
        });
        assert.equal(asClient.status, 401, asClient.text);
        assert.equal(asClient.json.error, "invalid_client");
        const asAccessToken = await userinfoRequest(site, ownerToken);
        assert.equal(asAccessToken.status, 401, asAccessToken.text);
        assert.equal(asAccessToken.json.error, "invalid_token");
      },
    );

    await t.test(
      "an unsupported response, scope or PKCE method is an error redirect",
      async () => {
        const cases = [
          [
            { response_type: "token" },
            "unsupported_response_type",
          ],
          [{ scope: "profile email" }, "invalid_scope"],
          [{ scope: "openid unknown" }, "invalid_scope"],
          [
            { code_challenge: VERIFIER, code_challenge_method: "plain" },
            "invalid_request",
          ],
          [
            { code_challenge: undefined, code_challenge_method: "S256" },
            "invalid_request",
          ],
        ];
        for (const [overrides, error] of cases) {
          const params = authorizationRequest(clientId, overrides);
          const response = await authorize(site, params, ownerCookie);
          assertRedirectError(response, {
            redirectUri: REDIRECT_URI,
            error,
            state: params.state,
          });
        }
      },
    );

    await t.test(
      "the token endpoint refuses a wrong secret, a bad proof and a spent code",
      async () => {
        const wrongSecret = await issueCode(site, clientId, ownerCookie);
        const refused = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code: wrongSecret.code,
            redirect_uri: REDIRECT_URI,
            code_verifier: VERIFIER,
          },
          { clientId, secret: randomBytes(32).toString("base64url") },
        );
        assert.equal(refused.status, 401, refused.text);
        assert.equal(refused.json.error, "invalid_client");
        assert.match(refused.headers["www-authenticate"], /^Basic realm=/);

        const mismatch = await issueCode(site, clientId, ownerCookie);
        const badProof = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code: mismatch.code,
            redirect_uri: REDIRECT_URI,
            code_verifier: randomBytes(48).toString("base64url"),
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(badProof.status, 400, badProof.text);
        assert.equal(badProof.json.error, "invalid_grant");

        const noChallenge = await issueCode(site, clientId, ownerCookie, {
          code_challenge: undefined,
          code_challenge_method: undefined,
        });
        const unexpected = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code: noChallenge.code,
            redirect_uri: REDIRECT_URI,
            code_verifier: VERIFIER,
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(unexpected.status, 400, unexpected.text);
        assert.equal(unexpected.json.error, "invalid_grant");

        const spent = await issueCode(site, clientId, ownerCookie);
        const first = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code: spent.code,
            redirect_uri: REDIRECT_URI,
            code_verifier: VERIFIER,
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(first.status, 200, first.text);
        const again = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code: spent.code,
            redirect_uri: REDIRECT_URI,
            code_verifier: VERIFIER,
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(again.status, 400, again.text);
        assert.equal(again.json.error, "invalid_grant");

        const wrongRedirect = await issueCode(site, clientId, ownerCookie);
        const redirectRefused = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code: wrongRedirect.code,
            redirect_uri: APP_ORIGIN + "/another/callback",
            code_verifier: VERIFIER,
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(redirectRefused.status, 400, redirectRefused.text);
        assert.equal(redirectRefused.json.error, "invalid_grant");

        const unsupported = await tokenRequest(
          site,
          { grant_type: "password", username: "x", password: "y" },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(unsupported.status, 400, unsupported.text);
        assert.equal(unsupported.json.error, "unsupported_grant_type");
      },
    );

    await t.test("an expired code cannot be exchanged", async () => {
      const { code } = await issueCode(site, clientId, ownerCookie);
      site.sql(
        "UPDATE selfhost_oidc_codes SET expires_at=? WHERE code_hash=?",
        Date.now() - 1000,
        sha256Hex(code),
      );
      const expired = await tokenRequest(
        site,
        {
          grant_type: "authorization_code",
          code,
          redirect_uri: REDIRECT_URI,
          code_verifier: VERIFIER,
        },
        { clientId, secret: CLIENT_SECRET },
      );
      assert.equal(expired.status, 400, expired.text);
      assert.equal(expired.json.error, "invalid_grant");
    });

    await t.test(
      "an unknown or expired bearer token is refused by userinfo",
      async () => {
        const unknown = await userinfoRequest(
          site,
          randomBytes(32).toString("base64url"),
        );
        assert.equal(unknown.status, 401, unknown.text);
        assert.equal(unknown.json.error, "invalid_token");
        assert.match(
          unknown.headers["www-authenticate"],
          /Bearer error="invalid_token"/,
        );
        const missing = await request(site, ISSUER_PATH + "/userinfo");
        assert.equal(missing.status, 401, missing.text);
      },
    );

    await t.test(
      "an address change keeps the subject and the linked app account",
      async () => {
        const renamed = "renamed@example.invalid";
        const changed = await site.cli(["set-user-email", site.email, renamed]);
        assert.equal(changed.status, 0, changed.stderr);
        const cookie = await signIn(site, renamed, site.password);
        renamedCookie = cookie;
        const { code } = await issueCode(site, clientId, cookie);
        const exchanged = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: REDIRECT_URI,
            code_verifier: VERIFIER,
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(exchanged.status, 200, exchanged.text);
        const claims = verifyIdToken(exchanged.json.id_token, jwks, clientId);
        assert.equal(
          claims.sub,
          ownerSub,
          "the subject is stable across an address change",
        );
        assert.equal(
          claims.preferred_username,
          site.email.toLowerCase(),
          "the app account link is unchanged",
        );
      },
    );

    await t.test(
      "suspension refuses the authorize step, the token exchange and userinfo",
      async () => {
        // A fresh process clears Better Auth's in-memory sign-in limiter and
        // the earlier cookie may have been ended by an earlier step.
        await site.stop();
        await site.start();
        // The owner's address may have been changed by an earlier step; the
        // recorded host owner is the person this test means.
        const [ownerRow] = site.sql(
          "SELECT u.id AS id, u.email AS email FROM user u JOIN selfhost_host_owner h ON h.user_id=u.id",
        );
        const ownerCookieNow = await signIn(site, ownerRow.email, site.password);
        const suspend = () =>
          site.sql(
            "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
            ownerRow.id,
            new Date().toISOString(),
          );
        const resume = () =>
          site.sql("DELETE FROM selfhost_user_suspensions WHERE user_id=?", ownerRow.id);
        // A code is issued (and not spent) before the suspension...
        const { code } = await issueCode(site, clientId, ownerCookieNow);
        suspend();
        // ...and refused at the browser step, at the exchange and at userinfo.
        const params = authorizationRequest(clientId);
        const denied = await authorize(site, params, ownerCookieNow);
        assertRedirectError(denied, {
          redirectUri: REDIRECT_URI,
          error: "access_denied",
          state: params.state,
        });
        const info = await userinfoRequest(site, ownerAccessToken);
        assert.equal(info.status, 401, info.text);
        assert.match(info.headers["www-authenticate"], /Bearer error="invalid_token"/);
        const refused = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: REDIRECT_URI,
            code_verifier: VERIFIER,
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(refused.status, 400, refused.text);
        assert.equal(refused.json.error, "invalid_grant");
        // Resuming restores the same token and the unspent code.
        resume();
        const restored = await userinfoRequest(site, ownerAccessToken);
        assert.equal(restored.status, 200, restored.text);
        const exchanged = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: REDIRECT_URI,
            code_verifier: VERIFIER,
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(exchanged.status, 200, exchanged.text);
      },
    );

    await t.test(
      "a removed app member's token stops working before it expires",
      async () => {
        const removed = await site.cli([
          "remove-app-member",
          INSTANCE_ID,
          "--user",
          MEMBER_EMAIL,
        ]);
        assert.equal(removed.status, 0, removed.stderr);
        const info = await userinfoRequest(site, memberAccessToken);
        assert.equal(info.status, 401, info.text);
        assert.match(
          info.headers["www-authenticate"],
          /Bearer error="invalid_token"/,
        );
        const params = authorizationRequest(clientId);
        const denied = await authorize(site, params, memberCookie);
        assertRedirectError(denied, {
          redirectUri: REDIRECT_URI,
          error: "access_denied",
          state: params.state,
        });
      },
    );

    await t.test(
      "changing the account mapping disables the token issued under the old one",
      async () => {
        const reset = await site.cli(
          ["set-app-oidc", INSTANCE_ID, "--auto", "none"],
          CLIENT_SECRET + "\n",
        );
        assert.equal(reset.status, 0, reset.stderr);
        const unlinked = await site.cli([
          "unlink-app-account",
          INSTANCE_ID,
          "--user",
          "renamed@example.invalid",
        ]);
        assert.equal(unlinked.status, 0, unlinked.stderr);
        const info = await userinfoRequest(site, ownerAccessToken);
        assert.equal(info.status, 401, info.text);
        assert.equal(info.json.error, "invalid_token");
        // A fresh link under a different app account is a different person to
        // the app, so the token issued under the old mapping stays refused.
        const relinked = await site.cli([
          "link-app-account",
          INSTANCE_ID,
          "--user",
          "renamed@example.invalid",
          "--account",
          "renamed-account",
        ]);
        assert.equal(relinked.status, 0, relinked.stderr);
        const stale = await userinfoRequest(site, ownerAccessToken);
        assert.equal(stale.status, 401, stale.text);
        // A code issued now is what the disable test spends after the client
        // is gone.
        pendingCodeForDisable = (
          await issueCode(site, clientId, renamedCookie)
        ).code;
      },
    );

    await t.test(
      "disabling the client refuses every token, code and authorization it issued",
      async () => {
        const disabled = await site.cli(["disable-app-oidc", INSTANCE_ID]);
        assert.equal(disabled.status, 0, disabled.stderr);
        assert.deepEqual(JSON.parse(disabled.stdout), {
          instance_id: INSTANCE_ID,
          client_id: clientId,
          disabled: true,
        });
        assert.equal(
          site.sql(
            "SELECT count(*) AS n FROM selfhost_oidc_clients WHERE instance_id=?",
            INSTANCE_ID,
          )[0].n,
          0,
        );
        assert.equal(
          site.sql(
            "SELECT count(*) AS n FROM selfhost_oidc_codes WHERE instance_id=?",
            INSTANCE_ID,
          )[0].n,
          0,
        );
        assert.equal(
          site.sql(
            "SELECT count(*) AS n FROM selfhost_oidc_tokens WHERE instance_id=?",
            INSTANCE_ID,
          )[0].n,
          0,
        );
        const refused = await tokenRequest(
          site,
          {
            grant_type: "authorization_code",
            code: pendingCodeForDisable,
            redirect_uri: REDIRECT_URI,
            code_verifier: VERIFIER,
          },
          { clientId, secret: CLIENT_SECRET },
        );
        assert.equal(refused.status, 401, refused.text);
        assert.equal(refused.json.error, "invalid_client");
        const info = await userinfoRequest(site, ownerAccessToken);
        assert.equal(info.status, 401, info.text);
        const authorizeAfter = await authorize(
          site,
          authorizationRequest(clientId),
        );
        assert.equal(authorizeAfter.status, 400, authorizeAfter.text);
        assert.equal(authorizeAfter.headers.location, undefined);
      },
    );

    // No command may have leaked a secret into its output or a log line.
    site.assertNoSecretsLogged();
  },
);

test(
  "the host administrator configures the OpenID Provider from the CLI",
  { timeout: 180000 },
  async (t) => {
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    const ownerId = site.sql("SELECT id FROM user")[0].id;
    seedInstance(site, INSTANCE_ID, HOST_SLUG, ownerId);
    seedInstance(site, "cinst-headers", "headers-app", ownerId);
    const secret = randomBytes(32).toString("base64url");
    const rotated = randomBytes(32).toString("base64url");
    const third = randomBytes(32).toString("base64url");
    site.secrets.add(secret);
    site.secrets.add(rotated);
    site.secrets.add(third);
    const run = (args, input) => site.cli(args, input);

    await t.test(
      "set-app-oidc creates the client and show-app-oidc never prints a secret",
      async () => {
        const set = await run(
          ["set-app-oidc", INSTANCE_ID],
          secret + "\n",
        );
        assert.equal(set.status, 0, set.stderr);
        assert.equal(set.stdout.includes(secret), false);
        const described = JSON.parse(set.stdout);
        assert.deepEqual(Object.keys(described).sort(), [
          "client_id",
          "discovery_url",
          "instance_id",
          "issuer",
          "redirect_origin",
        ]);
        assert.equal(described.client_id, "ato-" + INSTANCE_ID);
        assert.equal(described.issuer, site.origin + ISSUER_PATH);
        assert.equal(
          described.discovery_url,
          site.origin + ISSUER_PATH + "/.well-known/openid-configuration",
        );
        assert.equal(described.redirect_origin, APP_ORIGIN);
        const row = site.sql(
          "SELECT client_id, secret_hash, auto_account, deliver_email, created_at, updated_at FROM selfhost_oidc_clients WHERE instance_id=?",
          INSTANCE_ID,
        )[0];
        assert.equal(row.secret_hash, sha256Hex(secret));
        assert.notEqual(row.secret_hash, secret);
        assert.equal(row.auto_account, "none");
        assert.equal(row.deliver_email, 0);
        assert.equal(row.created_at, row.updated_at);

        const shown = await run(["show-app-oidc", INSTANCE_ID]);
        assert.equal(shown.status, 0, shown.stderr);
        assert.equal(shown.stdout.includes(secret), false);
        assert.equal(shown.stdout.includes(sha256Hex(secret)), false);
        const shownJson = JSON.parse(shown.stdout);
        assert.equal(shownJson.instance_id, INSTANCE_ID);
        assert.equal(shownJson.client_id, "ato-" + INSTANCE_ID);
        assert.equal(shownJson.auto_account, "none");
        assert.equal(shownJson.deliver_email, false);
        assert.equal(shownJson.created_at, row.created_at);
      },
    );

    await t.test(
      "replacing the secret keeps the client id, the account policy and the delivery choice",
      async () => {
        const replaced = await run(
          ["set-app-oidc", INSTANCE_ID, "--auto", "email", "--email"],
          rotated + "\n",
        );
        assert.equal(replaced.status, 0, replaced.stderr);
        assert.equal(JSON.parse(replaced.stdout).client_id, "ato-" + INSTANCE_ID);
        let shown = JSON.parse(
          (await run(["show-app-oidc", INSTANCE_ID])).stdout,
        );
        assert.equal(shown.auto_account, "email");
        assert.equal(shown.deliver_email, true);
        assert.equal(
          site.sql(
            "SELECT secret_hash FROM selfhost_oidc_clients WHERE instance_id=?",
            INSTANCE_ID,
          )[0].secret_hash,
          sha256Hex(rotated),
        );
        // Omitted flags keep the stored values.
        const again = await run(["set-app-oidc", INSTANCE_ID], third + "\n");
        assert.equal(again.status, 0, again.stderr);
        shown = JSON.parse((await run(["show-app-oidc", INSTANCE_ID])).stdout);
        assert.equal(shown.auto_account, "email");
        assert.equal(shown.deliver_email, true);
        assert.equal(
          site.sql(
            "SELECT secret_hash FROM selfhost_oidc_clients WHERE instance_id=?",
            INSTANCE_ID,
          )[0].secret_hash,
          sha256Hex(third),
        );
      },
    );

    await t.test(
      "short secrets and every malformed command are one-line refusals",
      async () => {
        assertRefused(
          await run(["set-app-oidc", INSTANCE_ID], "short-secret\n"),
          /at least 32 characters/,
        );
        assertRefused(
          await run(
            ["set-app-oidc", INSTANCE_ID, "--auto", "sometimes"],
            rotated + "\n",
          ),
          /--auto must be/,
        );
        assertRefused(
          await run(["set-app-oidc", INSTANCE_ID, "--colour", "blue"], rotated + "\n"),
          /Unknown option --colour/,
        );
        assertRefused(
          await run(["set-app-oidc", "inst-nowhere"], rotated + "\n"),
          /No Instance inst-nowhere/,
        );
        assertRefused(
          await run(["show-app-oidc", "inst-nowhere"]),
          /No Instance inst-nowhere/,
        );
        assertRefused(
          await run(["set-app-oidc", INSTANCE_ID, "--email", "--email"], rotated + "\n"),
          /Repeated option --email/,
        );
        // Nothing changed: the stored secret is still the one set above.
        assert.equal(
          site.sql(
            "SELECT secret_hash FROM selfhost_oidc_clients WHERE instance_id=?",
            INSTANCE_ID,
          )[0].secret_hash,
          sha256Hex(third),
        );
      },
    );

    await t.test(
      "an operator-chosen client id is kept, validated and unique",
      async () => {
        seedInstance(site, "cinst-second", "second-app", ownerId);
        const chosen = await run(
          ["set-app-oidc", "cinst-second", "--client-id", "nextcloud-e2e"],
          rotated + "\n",
        );
        assert.equal(chosen.status, 0, chosen.stderr);
        assert.equal(JSON.parse(chosen.stdout).client_id, "nextcloud-e2e");
        // Rotating the secret without the flag keeps the chosen id.
        const rotatedAgain = await run(["set-app-oidc", "cinst-second"], third + "\n");
        assert.equal(rotatedAgain.status, 0, rotatedAgain.stderr);
        assert.equal(JSON.parse(rotatedAgain.stdout).client_id, "nextcloud-e2e");
        assertRefused(
          await run(
            ["set-app-oidc", INSTANCE_ID, "--client-id", "nextcloud-e2e"],
            rotated + "\n",
          ),
          /already uses that client id/,
        );
        assertRefused(
          await run(
            ["set-app-oidc", INSTANCE_ID, "--client-id", "bad id!"],
            rotated + "\n",
          ),
          /client id must be/,
        );
        assert.equal(
          site.sql(
            "SELECT client_id FROM selfhost_oidc_clients WHERE instance_id=?",
            INSTANCE_ID,
          )[0].client_id,
          "ato-" + INSTANCE_ID,
        );
        const disabled = await run(["disable-app-oidc", "cinst-second"]);
        assert.equal(disabled.status, 0, disabled.stderr);
      },
    );

    await t.test(
      "header delivery and OpenID Connect exclude each other in both directions",
      async () => {
        const headersMode = await run([
          "set-app-identity",
          "cinst-headers",
          "--mode",
          "headers",
        ]);
        assert.equal(headersMode.status, 0, headersMode.stderr);
        assertRefused(
          await run(["set-app-oidc", "cinst-headers"], rotated + "\n"),
          /identity headers/,
        );
        assert.equal(
          site.sql(
            "SELECT count(*) AS n FROM selfhost_oidc_clients WHERE instance_id='cinst-headers'",
          )[0].n,
          0,
        );
        // ... and the other direction: an OIDC Instance may not start
        // delivering identity headers.
        assertRefused(
          await run([
            "set-app-identity",
            INSTANCE_ID,
            "--mode",
            "headers",
          ]),
          /OpenID Connect/,
        );
        // Turning delivery off is not enabling it: allowed, and the client
        // stays.
        const off = await run([
          "set-app-identity",
          INSTANCE_ID,
          "--mode",
          "none",
        ]);
        assert.equal(off.status, 0, off.stderr);
        assert.equal(JSON.parse(off.stdout).mode, "none");
        assert.equal(
          site.sql(
            "SELECT count(*) AS n FROM selfhost_oidc_clients WHERE instance_id=?",
            INSTANCE_ID,
          )[0].n,
          1,
        );
      },
    );

    await t.test(
      "disable-app-oidc deletes the client and its refusals are clear",
      async () => {
        await run(["set-app-oidc", INSTANCE_ID], rotated + "\n");
        const disabled = await run(["disable-app-oidc", INSTANCE_ID]);
        assert.equal(disabled.status, 0, disabled.stderr);
        assert.deepEqual(JSON.parse(disabled.stdout), {
          instance_id: INSTANCE_ID,
          client_id: "ato-" + INSTANCE_ID,
          disabled: true,
        });
        assert.equal(
          site.sql(
            "SELECT count(*) AS n FROM selfhost_oidc_clients WHERE instance_id=?",
            INSTANCE_ID,
          )[0].n,
          0,
        );
        assertRefused(
          await run(["disable-app-oidc", INSTANCE_ID]),
          /no OIDC client/,
        );
        assertRefused(
          await run(["show-app-oidc", INSTANCE_ID]),
          /no OIDC client/,
        );
      },
    );

    site.assertNoSecretsLogged();
  },
);

test(
  "an OpenID Connect app's own cookies are bound to one viewer",
  { timeout: 300000 },
  async (t) => {
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    const memberPassword = randomBytes(24).toString("hex");
    site.secrets.add(memberPassword);
    site.secrets.add(CLIENT_SECRET);
    const created = await site.cli(
      ["create-user", MEMBER_EMAIL],
      memberPassword + "\n",
    );
    assert.equal(created.status, 0, created.stderr);
    const { bundle, directory } = await gatewayBundle();
    let db;
    try {
      const opened = bundle.openStorage(site.env.ATO_DATA_DIR);
      db = opened.db;
      const { authSecret, controlSecret } = opened;
      const owner = site.sql(
        "SELECT id FROM user WHERE email=?",
        site.email,
      )[0];
      const member = site.sql(
        "SELECT id FROM user WHERE email=?",
        MEMBER_EMAIL,
      )[0];
      assert.ok(owner && member && authSecret);
      const now = Date.now();
      db.prepare(
        "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload','Cloud')",
      ).run("app-cloud", owner.id);
      db.prepare(
        "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)",
      ).run("schema-cloud", "app-cloud", "revision-cloud", "materialization-cloud");
      db.prepare(
        "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)",
      ).run(INSTANCE_ID, owner.id, "app-cloud", "schema-cloud", HOST_SLUG);
      db.prepare(
        "INSERT INTO instance_endpoints(id,compute_instance_id,export_name) VALUES(?,?,?)",
      ).run("endpoint-cloud", INSTANCE_ID, "http");
      db.prepare(
        "INSERT INTO runtime_routes(id,instance_endpoint_id,run_id,runner_id,lease_id,local_endpoint,generation,status) VALUES(?,?,?,?,?,?,?,?)",
      ).run(
        "route-cloud",
        "endpoint-cloud",
        "run-cloud",
        "runner-cloud",
        "lease-cloud",
        INGRESS,
        1,
        "ready",
      );

      function seedSession(userId, id) {
        db.prepare(
          "INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES(?,?,?,?,?,?)",
        ).run(id, now + 3_600_000, "token-" + id, now, now, userId);
      }
      function seedGrant(sessionId, view) {
        db.prepare(
          "INSERT INTO selfhost_surface_grants(ticket_hash,cookie_hash,instance_id,session_id,ticket_expires,expires) VALUES(?,?,?,?,?,?)",
        ).run(
          "ticket-" + randomBytes(8).toString("hex"),
          createHash("sha256").update(view).digest("hex"),
          INSTANCE_ID,
          sessionId,
          now - 1,
          now + 3_600_000,
        );
      }
      db.prepare(
        "INSERT INTO compute_instance_members(instance_id,user_id,role) VALUES(?,?,'editor')",
      ).run(INSTANCE_ID, member.id);
      seedSession(owner.id, "session-owner");
      seedSession(member.id, "session-member");
      const ownerView = randomBytes(32).toString("base64url");
      const memberView = randomBytes(32).toString("base64url");
      seedGrant("session-owner", ownerView);
      seedGrant("session-member", memberView);

      // The real CLI writes the client the gateway reads.
      const configured = await site.cli(
        ["set-app-oidc", INSTANCE_ID, "--auto", "email", "--email"],
        CLIENT_SECRET + "\n",
      );
      assert.equal(configured.status, 0, configured.stderr);
      const clientId = JSON.parse(configured.stdout).client_id;

      // A stale identity-delivery row must not turn header delivery back on:
      // an OIDC Instance never receives a verified identity header.
      db.prepare(
        "INSERT INTO selfhost_app_identity(instance_id,mode,account_header,email_header,auto_account,updated_at) VALUES(?, 'headers', 'X-WEBAUTH-USER', 'X-WEBAUTH-EMAIL', 'none', ?)",
      ).run(INSTANCE_ID, now);

      const env = {
        APP_ENV: "selfhost",
        DB: bundle.localDatabase(db),
        PUBLIC_API_ORIGIN: site.origin,
        PUBLIC_APP_ORIGIN: site.origin,
        AUTH_COOKIE_PREFIX: site.cookiePrefix,
        ALLOWED_ORIGINS: site.origin,
        TRUSTED_APP_ORIGINS: site.origin,
        BETTER_AUTH_SECRET: authSecret,
        RUN_CONTROL_SESSION_ROOT_SECRET: controlSecret,
        APP_PROXY_BASE_HOST: BASE_HOST,
        RUNNER_OWNER_CONTROLS_ENABLED: "true",
      };
      const captured = [];
      const surfaces = bundle.selfhostSurfaces(
        env,
        BASE_HOST,
        [INGRESS],
        async (outbound) => {
          captured.push(outbound);
          return new Response("upstream", {
            status: 200,
            headers: { "content-type": "text/plain" },
          });
        },
      );
      const ctx = { waitUntil: (promise) => promise.catch(() => {}) };
      async function appRequest({ view, jar, extraCookies = "", headers = {} }) {
        captured.length = 0;
        const parts = [];
        if (view) parts.push(APP_VIEW_COOKIE + "=" + view);
        if (extraCookies) parts.push(extraCookies);
        if (jar && jar.header()) parts.push(jar.header());
        const request = new Request(
          "https://" + HOST_SLUG + "." + BASE_HOST + "/inbox",
          {
            headers: {
              ...(parts.length ? { cookie: parts.join("; ") } : {}),
              ...headers,
            },
          },
        );
        const response = await surfaces.fetch(request, ctx);
        const text = await response.clone().text();
        return { response, outbound: captured[0] ?? null, text };
      }

      const expectedBinding = (userId, account) =>
        bundle.computeAppBinding(controlSecret, {
          instanceId: INSTANCE_ID,
          userId,
          account,
        });

      await t.test(
        "the gateway issues the binding and never forwards an identity header",
        async () => {
          const first = await appRequest({
            view: ownerView,
            extraCookies: "sid=owner-app-session",
            headers: {
              "x-ato-account": "forged-account",
              "x-ato-email": "forged@example.invalid",
              "x-webauth-user": "admin",
              "remote-user": "admin",
            },
          });
          assert.equal(first.response.status, 200, first.text);
          assert.ok(first.outbound, "the gateway reached the captured dial");
          for (const name of [
            "x-ato-account",
            "x-ato-email",
            "x-webauth-user",
            "x-webauth-email",
            "remote-user",
          ])
            assert.equal(first.outbound.headers.get(name), null, name);
          assert.equal(
            first.outbound.headers.get("cookie"),
            null,
            "no app cookie reaches the app under an unknown binding",
          );
          const binding = cookieLine(first.response, bundle.APP_BINDING_COOKIE);
          assert.ok(binding, "the gateway issued its binding cookie");
          assert.match(
            binding,
            /; Path=\/; Max-Age=\d+; HttpOnly; Secure; SameSite=Lax$/,
          );
          assert.doesNotMatch(binding, /;\s*domain=/i);
          assert.equal(
            lineValue(binding),
            await expectedBinding(owner.id, site.email.toLowerCase()),
          );
          assert.deepEqual(
            setCookies(first.response)
              .filter((line) => /;\s*max-age=0\b/i.test(line))
              .map(lineName),
            ["sid"],
          );
          assert.equal(
            parseCookieHeader(first.outbound.headers.get("cookie")).has(
              bundle.APP_BINDING_COOKIE,
            ),
            false,
            "the binding cookie never reaches the app",
          );
        },
      );

      await t.test(
        "the same viewer keeps the app's own cookies; a second viewer drops them",
        async () => {
          const first = await appRequest({ view: ownerView });
          const jar = cookieJar();
          jar.store(first.response);
          jar.set("sid", "owner-app-session");
          const same = await appRequest({ view: ownerView, jar });
          assert.equal(same.response.status, 200, same.text);
          assert.equal(
            parseCookieHeader(same.outbound.headers.get("cookie")).get("sid"),
            "owner-app-session",
          );
          assert.equal(
            cookieLine(same.response, bundle.APP_BINDING_COOKIE),
            undefined,
            "a matching binding is not reissued",
          );

          const other = await appRequest({ view: memberView, jar });
          assert.equal(other.response.status, 200, other.text);
          assert.equal(
            other.outbound.headers.get("cookie"),
            null,
            "the previous viewer's app cookies are dropped",
          );
          assert.deepEqual(
            setCookies(other.response)
              .filter((line) => /;\s*max-age=0\b/i.test(line))
              .map(lineName),
            ["sid"],
          );
          const memberBinding = cookieLine(
            other.response,
            bundle.APP_BINDING_COOKIE,
          );
          assert.ok(memberBinding);
          assert.equal(
            lineValue(memberBinding),
            await expectedBinding(member.id, MEMBER_EMAIL),
          );
          assert.notEqual(
            lineValue(memberBinding),
            lineValue(cookieLine(first.response, bundle.APP_BINDING_COOKIE)),
          );
          jar.store(other.response);
          assert.equal(jar.get("sid"), undefined);

          const client = site.sql(
            "SELECT client_id, secret_hash FROM selfhost_oidc_clients WHERE instance_id=?",
            INSTANCE_ID,
          )[0];
          assert.equal(client.client_id, clientId);
          assert.equal(client.secret_hash, sha256Hex(CLIENT_SECRET));
        },
      );
    } finally {
      db?.close();
      await rm(directory, { recursive: true, force: true });
    }
    site.assertNoSecretsLogged();
  },
);
