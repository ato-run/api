/**
 * The management MCP server of a self-hosted Coordinator (\`POST /v1/mcp\`).
 *
 * The instance is the ordinary self-hosted one: a real Coordinator process on a
 * temporary SQLite database. The tools and the JSON-RPC handling are the hosted
 * definitions; what this test proves is the part the self-hosted entry owns -
 * the hosted OAuth 2.1 authorization server mounted on this installation's own
 * origin, the allowlist of tools whose REST routes this installation serves,
 * the OAuth access token that is now the only credential, the account x
 * Instance MCP permission applied by the hosted delegation principal, and the
 * connection lifecycle (refresh rotation, revoke, suspension).
 */
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import test from "node:test";

import { installation } from "./auth-harness.mjs";

const PERSON_EMAIL = "mcp-person@example.invalid";
const PERSON_PASSWORD = randomBytes(24).toString("hex");
const PERSON2_EMAIL = "mcp-suspended@example.invalid";
const PERSON2_PASSWORD = randomBytes(24).toString("hex");
const INSTANCE = "cinst_mcp_owned";
const PERSON_INSTANCE = "cinst_mcp_person";
const DEFAULT_SCOPE =
  "apps:read apps:write instance_access:request instance_data:read instance_operations:execute";
const SCOPES = DEFAULT_SCOPE.split(" ");
/** Every scope the OAuth metadata advertises (opt-in ones are not default). */
const ALL_SCOPES = [
  "apps:read",
  "apps:write",
  "apps:delete",
  "apps:publish",
  "instance_access:request",
  "instance_data:read",
  "instance_operations:execute",
];
const RESOURCE_PATH = "/v1/mcp";

/**
 * The tools this installation serves: every one proxies a REST route mounted
 * by src/core/app.ts or selfhost/app.ts, plus the in-process identity read.
 * A tool whose route does not exist here must not appear at all.
 */
const EXPOSED = [
  "get_my_account",
  "list_app_passwords",
  "create_app_password",
  "delete_app_password",
  "read_instance_data_port",
  "mutate_instance_data_port",
  "observe_instance",
  "list_instance_operations",
  "invoke_instance_operation",
  "get_instance_operation",
  "list_instance_data",
  "get_instance_data",
  "get_account_identity",
  "list_instances",
  "get_instance_runtime_evidence",
  "get_run_contract_receipt",
  "stop_instance",
  "delete_instance",
  "export_app",
  "get_export",
  "prepare_import",
  "get_import_validation",
  "import_app",
  "complete_import_upload",
  "get_import",
];

/** Hosted-only tools: Formation, Discover, managed placement, exploration and
 * Instance Assets (which need the hosted signed-upload bindings), or a route
 * not mounted here. Their REST routes may exist behind the internal app now
 * (the consent/access-request surface); the self-hosted product still does not
 * offer the tools themselves. */
const HIDDEN = [
  "create_instance",
  "get_instance",
  "start_instance",
  "update_instance",
  "check_library_exportability",
  "get_instance_execution_offer",
  "confirm_instance_execution_placement",
  "create_app_schema",
  "wait_formation_job",
  "create_source_archive",
  "upload_icon",
  "search_apps",
  "publish_app",
  "prepare_hosted_exploration",
  "get_instance_access_request",
  "request_instance_access",
  "request_instance_data_access",
  "request_instance_asset_upload",
  "complete_instance_asset_upload",
  "get_instance_asset",
  "list_instance_assets",
  "delete_instance_asset",
];

/** The rows the import/lifecycle pipeline would have written for one App. */
function seedInstance(site, instanceId, ownerId) {
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES (?,?,'local_upload','MCP App')",
    "cmp_" + instanceId,
    ownerId,
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id,state_protocol) VALUES (?,?,?,?,'ato.materialize.browser@1')",
    "csch_" + instanceId,
    "cmp_" + instanceId,
    "rev_" + instanceId,
    "mat_" + instanceId,
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug,status) VALUES (?,?,?,?,?,'active')",
    instanceId,
    ownerId,
    "cmp_" + instanceId,
    "csch_" + instanceId,
    "cinst-" + instanceId.replaceAll("_", "-"),
  );
}

/** One public operation, as the catalog the Operation Bridge serves. */
function seedCatalog(site, instanceId, operationRef = "op_echo") {
  site.sql(
    "INSERT INTO compute_operation_catalogs(schema_id,catalog_ref,catalog_json) VALUES (?,?,?)",
    "csch_" + instanceId,
    "catalog_" + instanceId,
    JSON.stringify({
      operations: [
        {
          id: operationRef,
          operation_ref: operationRef,
          title: "Echo",
          description: "Echo the given input.",
          state: { access: "read_write" },
          expose: { mcp: true },
          input: { type: "object" },
          output: { type: "object" },
          implementation_digest: "sha256:" + "c".repeat(64),
        },
      ],
    }),
  );
}

/** One request with exactly the headers given: no implicit Origin. */
function rawRequest(site, path, { method = "POST", headers = {}, body } = {}) {
  return new Promise((accept, reject) => {
    const req = httpRequest(
      "http://127.0.0.1:" + site.port + path,
      {
        method,
        headers: {
          // The listener routes on the management origin's Host, as the
          // harness's own call() does.
          host: site.origin.replace(/^https?:\/\//, ""),
          ...headers,
        },
      },
      (response) => {
        let text = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => (text += chunk));
        response.on("end", () => {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {}
          accept({ status: response.statusCode, headers: response.headers, text, json });
        });
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

/** One JSON-RPC call on \`/v1/mcp\`, with the headers the caller chooses. */
function rpc(site, headers, method, params = {}) {
  return rawRequest(site, RESOURCE_PATH, {
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
}

const bearer = (access) => ({ authorization: "Bearer " + access });

/** Sign one person in; returns the cookie pair and the token a Bearer sends. */
async function signIn(site, email, password) {
  // Better Auth limits password sign-ins per window; several people sign in
  // one after another in this suite, so wait the window out instead of failing.
  let response;
  for (let attempt = 0; attempt < 6; attempt++) {
    response = await site.call(
      "POST",
      "/api/auth/sign-in/email",
      { email, password },
      { origin: site.origin },
    );
    if (response.status !== 429) break;
    await new Promise((done) => setTimeout(done, 4000));
  }
  assert.equal(response.status, 200, response.text);
  const pair = response.headers["set-cookie"]
    .map((line) => line.split(";")[0])
    .find((line) => line.startsWith(site.cookiePrefix + ".session_token="));
  assert.ok(pair, "a session cookie was issued");
  return { cookie: pair, token: pair.slice(pair.indexOf("=") + 1) };
}

/** A person the host CLI created, with a password they can sign in with. */
async function createUser(site, email) {
  const password = randomBytes(24).toString("hex");
  site.secrets.add(password);
  const created = await site.cli(["create-user", email], password + "\n");
  assert.equal(created.status, 0, created.stderr);
  const [user] = site.sql("SELECT id FROM user WHERE email=?", email);
  assert.ok(user, "the person exists");
  return { email, password, id: user.id };
}

const base64url = (bytes) =>
  Buffer.from(bytes).toString("base64url");
const sha256 = (value) => createHash("sha256").update(value).digest();

/** PKCE S256: a 43+ character verifier and its unpadded base64url digest. */
function pkce() {
  const verifier = base64url(randomBytes(48));
  return { verifier, challenge: base64url(sha256(verifier)) };
}

async function registerClient(site, redirect) {
  const response = await rawRequest(site, "/oauth/register", {
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_name: "OAuth test AI",
      redirect_uris: [redirect],
      token_endpoint_auth_method: "none",
    }),
  });
  assert.equal(response.status, 201, response.text);
  return response.json;
}

/** The authorization endpoint: a redirect to the same origin's consent page. */
async function authorize(site, clientId, redirect, challenge, state) {
  const query = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirect,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    resource: site.origin + RESOURCE_PATH,
    scope: DEFAULT_SCOPE,
  });
  const response = await rawRequest(
    site,
    "/oauth/authorize?" + query.toString(),
    { method: "GET" },
  );
  assert.equal(response.status, 302, response.text);
  const location = new URL(response.headers.location);
  assert.equal(location.origin, site.origin, "consent stays on this origin");
  assert.equal(location.pathname, "/oauth/authorize");
  const requestId = location.searchParams.get("request_id");
  assert.ok(requestId, "the consent page carries a request id");
  return requestId;
}

/** Read and approve the pending connection request as the signed-in person. */
async function approve(
  site,
  session,
  requestId,
  { scopes = SCOPES, permissionEdits = [] } = {},
) {
  const read = await rawRequest(site, "/v1/oauth/requests/" + requestId, {
    method: "GET",
    headers: { cookie: session.cookie },
  });
  assert.equal(read.status, 200, read.text);
  assert.equal(read.json.account_email, session.email ?? read.json.account_email);
  const decided = await rawRequest(site, "/v1/oauth/requests/" + requestId, {
    headers: {
      cookie: session.cookie,
      origin: site.origin,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      approve: true,
      scopes,
      csrf_token: read.json.csrf_token,
      permission_edits: permissionEdits,
    }),
  });
  assert.equal(decided.status, 200, decided.text);
  const location = new URL(decided.json.redirect_url);
  assert.ok(location.searchParams.get("code"));
  assert.equal(location.searchParams.get("state"), "oauth-state");
  assert.equal(location.searchParams.get("iss"), site.origin);
  return location.searchParams.get("code");
}

function tokenForm(values) {
  return new URLSearchParams(values).toString();
}

async function exchange(site, clientId, code, verifier, redirect) {
  const response = await rawRequest(site, "/oauth/token", {
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: tokenForm({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      redirect_uri: redirect,
      resource: site.origin + RESOURCE_PATH,
      client_id: clientId,
    }),
  });
  assert.equal(response.status, 200, response.text);
  return response.json;
}

async function refreshTokens(site, clientId, refreshToken) {
  const response = await rawRequest(site, "/oauth/token", {
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: tokenForm({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      resource: site.origin + RESOURCE_PATH,
      client_id: clientId,
    }),
  });
  return response;
}

/** The whole DCR -> authorize -> consent -> token flow for one person. */
async function connect(site, session) {
  const redirect = "http://127.0.0.1:" + site.port + "/oauth/callback";
  const client = await registerClient(site, redirect);
  const { verifier, challenge } = pkce();
  const requestId = await authorize(site, client.client_id, redirect, challenge, "oauth-state");
  const code = await approve(site, session, requestId);
  const tokens = await exchange(site, client.client_id, code, verifier, redirect);
  assert.equal(tokens.token_type, "Bearer");
  assert.ok(tokens.access_token.startsWith("ato_mcp_at_"));
  assert.ok(tokens.refresh_token.startsWith("ato_mcp_rt_"));
  return { client, redirect, tokens };
}

/** tools/call, answering the JSON-RPC result the server returned. */
function callTool(site, headers, name, args = {}) {
  return rpc(site, headers, "tools/call", { name, arguments: args });
}

test(
  "an external AI connects over OAuth and operates the account with per-Instance permissions",
  { timeout: 240000 },
  async (t) => {
    // The installation's own switch for Data Resources and the Operation
    // Bridge: it adds both feature flags and the in-process Executor.
    const site = await installation(t, { ATO_DATA_RESOURCES: "on" });
    const owner = site.sql("SELECT id FROM user WHERE email=?", site.email)[0];
    assert.ok(owner, "create-owner recorded the host owner");
    seedInstance(site, INSTANCE, owner.id);
    seedCatalog(site, INSTANCE);
    // An always-on policy makes the stop write observable: the route replaces
    // desired_state=stopped and advances the generation.
    site.sql(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,generation,reconcile_status,failure_count,updated_by) VALUES (?,'always_on','running',1,'waiting',0,?)",
      INSTANCE,
      owner.id,
    );
    const created = await site.cli(["create-user", PERSON_EMAIL], PERSON_PASSWORD + "\n");
    assert.equal(created.status, 0, created.stderr);
    const person = site.sql("SELECT id FROM user WHERE email=?", PERSON_EMAIL)[0];
    assert.ok(person);
    seedInstance(site, PERSON_INSTANCE, person.id);
    await site.start();

    const ownerSession = await signIn(site, site.email, site.password);
    ownerSession.email = site.email;
    const personSession = await signIn(site, PERSON_EMAIL, PERSON_PASSWORD);
    personSession.email = PERSON_EMAIL;

    const ownerConnection = await connect(site, ownerSession);

    await t.test("the discovery documents name this installation's own origin", async () => {
      // The name an AI client shows for this server: the installation's own
      // host, never the hosted product's.
      const resourceName =
        "Ato app management (" + new URL(site.origin).host + ")";
      for (const path of [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/v1/mcp",
      ]) {
        const document = await rawRequest(site, path, { method: "GET" });
        assert.equal(document.status, 200, document.text);
        assert.equal(document.json.resource, site.origin + RESOURCE_PATH);
        assert.equal(document.json.resource_name, resourceName);
        assert.deepEqual(document.json.authorization_servers, [site.origin]);
        assert.deepEqual(document.json.scopes_supported, ALL_SCOPES);
        assert.deepEqual(document.json.bearer_methods_supported, ["header"]);
      }
      const server = await rawRequest(
        site,
        "/.well-known/oauth-authorization-server",
        { method: "GET" },
      );
      assert.equal(server.status, 200, server.text);
      assert.equal(server.json.issuer, site.origin);
      assert.equal(server.json.authorization_endpoint, site.origin + "/oauth/authorize");
      assert.equal(server.json.token_endpoint, site.origin + "/oauth/token");
      assert.equal(server.json.registration_endpoint, site.origin + "/oauth/register");
      assert.equal(server.json.revocation_endpoint, site.origin + "/oauth/revoke");
      assert.deepEqual(server.json.code_challenge_methods_supported, ["S256"]);
      assert.deepEqual(server.json.response_types_supported, ["code"]);
      assert.deepEqual(server.json.grant_types_supported, [
        "authorization_code",
        "refresh_token",
      ]);
    });

    await t.test(
      "DCR, authorize, consent, token: tools/list and list_instances as that person",
      async () => {
        const initialized = await rpc(
          site,
          bearer(ownerConnection.tokens.access_token),
          "initialize",
          { protocolVersion: "2025-11-25" },
        );
        assert.equal(initialized.status, 200, initialized.text);
        assert.equal(
          initialized.json.result.protocolVersion,
          "2025-11-25",
        );
        assert.deepEqual(initialized.json.result.capabilities, { tools: {} });
        assert.equal(
          initialized.json.result.serverInfo.name,
          "ato-app-management",
        );
        // The instructions are this installation's own: they name tools this
        // allowlist exposes and never a hosted-only workflow.
        const instructions = initialized.json.result.instructions;
        assert.match(instructions, /self-hosted Ato installation/);
        assert.match(instructions, /invoke_instance_operation/);
        assert.match(instructions, /list_instances/);
        for (const hidden of [
          "search_apps",
          "wait_formation_job",
          "publish_app",
          "create_instance",
        ])
          assert.ok(!instructions.includes(hidden), hidden);

        const listed = await rpc(
          site,
          bearer(ownerConnection.tokens.access_token),
          "tools/list",
          {},
        );
        assert.equal(listed.status, 200, listed.text);
        assert.deepEqual(
          listed.json.result.tools.map((tool) => tool.name),
          EXPOSED,
        );
        for (const tool of listed.json.result.tools) {
          assert.equal(tool.securitySchemes[0].type, "oauth2", tool.name);
        }
        const stop = listed.json.result.tools.find(
          (tool) => tool.name === "stop_instance",
        );
        assert.deepEqual(stop.securitySchemes, [
          { type: "oauth2", scopes: ["apps:write"] },
        ]);

        const instances = await callTool(
          site,
          bearer(ownerConnection.tokens.access_token),
          "list_instances",
        );
        assert.equal(instances.status, 200, instances.text);
        assert.equal(instances.json.result.isError, false);
        assert.deepEqual(
          instances.json.result.structuredContent.instances.map(
            (entry) => entry.instance_id,
          ),
          [INSTANCE],
        );

        // The account read resolves the OAuth delegation, not a session.
        const me = await callTool(
          site,
          bearer(ownerConnection.tokens.access_token),
          "get_my_account",
        );
        assert.equal(me.status, 200, me.text);
        assert.equal(me.json.result.isError, false);
        assert.equal(me.json.result.structuredContent.account.email, site.email);
        assert.ok(Array.isArray(me.json.result.structuredContent.apps));

        // Only POST carries JSON-RPC; GET answers the hosted transport answer.
        const get = await rawRequest(site, RESOURCE_PATH, {
          method: "GET",
          headers: bearer(ownerConnection.tokens.access_token),
        });
        assert.equal(get.status, 405);
        assert.equal(get.headers.allow, "POST");
      },
    );

    await t.test("a Better Auth session Bearer is no longer accepted", async () => {
      const refused = await rpc(site, bearer(ownerSession.token), "tools/list", {});
      assert.equal(refused.status, 401);
      assert.equal(refused.json.error, "invalid_token");
      const challenge = refused.headers["www-authenticate"];
      assert.match(challenge, /^Bearer /);
      assert.ok(
        challenge.includes(
          'resource_metadata="' +
            site.origin +
            '/.well-known/oauth-protected-resource/v1/mcp"',
        ),
        challenge,
      );
      assert.match(challenge, /error="invalid_token"/);
    });

    await t.test("an anonymous request carries the hosted challenge", async () => {
      const refused = await rpc(site, {}, "initialize", {});
      assert.equal(refused.status, 401);
      assert.equal(refused.json.error, "invalid_token");
      assert.match(
        refused.headers["www-authenticate"],
        /resource_metadata="[^"]+\/v1\/mcp"/,
      );
    });

    await t.test(
      "another person's Instance answers not found for this connection",
      async () => {
        const refused = await callTool(
          site,
          bearer(ownerConnection.tokens.access_token),
          "list_instance_data",
          { instance_id: PERSON_INSTANCE },
        );
        assert.equal(refused.status, 200, refused.text);
        assert.equal(refused.json.result.isError, true);
        assert.equal(
          refused.json.result.structuredContent.error,
          "instance_not_found",
        );
      },
    );

    await t.test(
      "the account x Instance permission gates operations and saved data",
      async () => {
        // No permission row: both refuse with the consent error the AI sees.
        for (const [name, args] of [
          ["list_instance_data", { instance_id: INSTANCE }],
          [
            "invoke_instance_operation",
            {
              instance_id: INSTANCE,
              operation_ref: "op_echo",
              arguments: {},
              idempotency_key: "permission-none-1",
            },
          ],
        ]) {
          const refused = await callTool(
            site,
            bearer(ownerConnection.tokens.access_token),
            name,
            args,
          );
          assert.equal(refused.status, 200, refused.text);
          assert.equal(refused.json.result.isError, true, name);
          assert.equal(
            refused.json.result.structuredContent.error,
            "instance_consent_required",
            name,
          );
          assert.equal(
            refused.json.result.structuredContent.requestable,
            true,
            name,
          );
        }
        // The person sets the shared permission in Settings.
        const saved = await site.call(
          "PUT",
          "/v1/account/mcp-permissions/" + INSTANCE,
          { access_level: "write" },
          { cookie: ownerSession.cookie },
        );
        assert.equal(saved.status, 200, saved.text);
        assert.equal(saved.json.access_level, "write");
        const listed = await site.call("GET", "/v1/account/mcp-permissions", undefined, {
          cookie: ownerSession.cookie,
        });
        assert.equal(listed.status, 200, listed.text);
        const row = listed.json.instances.find(
          (entry) => entry.instance_id === INSTANCE,
        );
        assert.equal(row.access_level, "write");

        const data = await callTool(
          site,
          bearer(ownerConnection.tokens.access_token),
          "list_instance_data",
          { instance_id: INSTANCE },
        );
        assert.equal(data.status, 200, data.text);
        assert.equal(data.json.result.isError, false, data.text);
        assert.equal(
          data.json.result.structuredContent.storage.protocol,
          "ato.materialize.browser@1",
        );
        // With write the operation passes the permission gate; this seeded
        // operation has no declared input schema or implementation, so the
        // failure is the operation's own, never instance_consent_required.
        const invoked = await callTool(
          site,
          bearer(ownerConnection.tokens.access_token),
          "invoke_instance_operation",
          {
            instance_id: INSTANCE,
            operation_ref: "op_echo",
            arguments: {},
            idempotency_key: "permission-write-1",
          },
        );
        assert.equal(invoked.status, 200, invoked.text);
        // The permission gate allowed the call; what happens inside this
        // deliberately incomplete operation (no Executor bundle here) is its
        // own answer, never instance_consent_required.
        assert.notEqual(
          invoked.json.result.structuredContent?.error ??
            invoked.json.result.content?.[0]?.text,
          "instance_consent_required",
        );

        // A change takes effect on the next call.
        const again = await site.call(
          "PUT",
          "/v1/account/mcp-permissions/" + INSTANCE,
          { access_level: "no" },
          { cookie: ownerSession.cookie },
        );
        assert.equal(again.status, 200, again.text);
        const refused = await callTool(
          site,
          bearer(ownerConnection.tokens.access_token),
          "list_instance_data",
          { instance_id: INSTANCE },
        );
        assert.equal(refused.json.result.isError, true);
        assert.equal(
          refused.json.result.structuredContent.error,
          "instance_consent_required",
        );
      },
    );

    await t.test("an OAuth token cannot read or change MCP permissions", async () => {
      const access = ownerConnection.tokens.access_token;
      const read = await rawRequest(site, "/v1/account/mcp-permissions", {
        method: "GET",
        headers: { ...bearer(access), origin: site.origin },
      });
      assert.equal(read.status, 403, read.text);
      assert.equal(read.json.error, "delegated_credential_not_allowed");
      const write = await rawRequest(site, "/v1/account/mcp-permissions/" + INSTANCE, {
        method: "PUT",
        headers: {
          ...bearer(access),
          origin: site.origin,
          "content-type": "application/json",
        },
        body: JSON.stringify({ access_level: "full" }),
      });
      assert.equal(write.status, 403, write.text);
      assert.equal(write.json.error, "delegated_credential_not_allowed");
      const unchanged = await site.call(
        "GET",
        "/v1/account/mcp-permissions/" + INSTANCE,
        undefined,
        { cookie: ownerSession.cookie },
      );
      assert.equal(unchanged.status, 200, unchanged.text);
      assert.notEqual(unchanged.json.access_level, "full");
    });

    await t.test("a hidden tool is unknown", async () => {
      const refused = await callTool(
        site,
        bearer(ownerConnection.tokens.access_token),
        "publish_app",
      );
      assert.equal(refused.status, 200);
      assert.deepEqual(refused.json.error, {
        code: -32602,
        message: "Unknown tool",
      });
      assert.equal(refused.json.result, undefined);
    });

    await t.test("a Run-family write reaches its route without a browser Origin", async () => {
      const imported = await callTool(
        site,
        bearer(ownerConnection.tokens.access_token),
        "import_app",
        {
          bundle_id: "bnd_missing",
          derivation_ref: "sha256:" + "a".repeat(64),
          placement: { kind: "managed" },
          idempotency_key: "mcp-import-missing-bundle-1",
        },
      );
      assert.equal(imported.status, 200, imported.text);
      assert.equal(imported.json.result.isError, true);
      assert.notEqual(
        imported.json.result.structuredContent.error,
        "untrusted_origin",
      );
      assert.equal(imported.json.result.structuredContent.error, "not_found");
    });

    await t.test("a stopped Instance is the account's own state change", async () => {
      const stopped = await callTool(
        site,
        bearer(ownerConnection.tokens.access_token),
        "stop_instance",
        { instance_id: INSTANCE },
      );
      assert.equal(stopped.status, 200, stopped.text);
      assert.equal(stopped.json.result.isError, false, stopped.text);
      assert.equal(stopped.json.result.structuredContent.status, "sleeping");
      const stored = site.sql(
        "SELECT desired_state, generation FROM instance_runtime_policies WHERE compute_instance_id=?",
        INSTANCE,
      )[0];
      assert.equal(stored.desired_state, "stopped");
      assert.ok(stored.generation > 1);
    });

    await t.test("refresh rotation retires the old refresh token and the connection", async () => {
      const rotating = await connect(site, ownerSession);
      const first = await refreshTokens(
        site,
        rotating.client.client_id,
        rotating.tokens.refresh_token,
      );
      assert.equal(first.status, 200, first.text);
      assert.ok(first.json.access_token.startsWith("ato_mcp_at_"));
      assert.notEqual(first.json.refresh_token, rotating.tokens.refresh_token);
      const usable = await rpc(site, bearer(first.json.access_token), "tools/list", {});
      assert.equal(usable.status, 200, usable.text);
      // Reusing the rotated token is a replay: the connection is revoked.
      const replay = await refreshTokens(
        site,
        rotating.client.client_id,
        rotating.tokens.refresh_token,
      );
      assert.equal(replay.status, 400, replay.text);
      assert.equal(replay.json.error, "invalid_grant");
      const refused = await rpc(site, bearer(first.json.access_token), "tools/list", {});
      assert.equal(refused.status, 401);
      assert.equal(refused.json.error, "invalid_token");
    });

    await t.test("revoking the connection stops the next call", async () => {
      const connection = await connect(site, ownerSession);
      const list = await rawRequest(site, "/v1/connections/mcp", {
        method: "GET",
        headers: { cookie: ownerSession.cookie },
      });
      assert.equal(list.status, 200, list.text);
      const owned = site.sql(
        "SELECT id FROM mcp_oauth_connections WHERE client_id=? AND revoked_at IS NULL",
        connection.client.client_id,
      );
      assert.equal(owned.length, 1, "the connection is live");
      const newest = { id: owned[0].id };
      assert.ok(
        list.json.connections.some((row) => row.id === newest.id),
        "the connection is listed for its owner",
      );
      const revoked = await rawRequest(
        site,
        "/v1/connections/mcp/" + encodeURIComponent(newest.id),
        {
          method: "DELETE",
          headers: { cookie: ownerSession.cookie, origin: site.origin },
        },
      );
      assert.equal(revoked.status, 200, revoked.text);
      assert.deepEqual(revoked.json, { status: "revoked" });
      const refused = await rpc(
        site,
        bearer(connection.tokens.access_token),
        "tools/list",
        {},
      );
      assert.equal(refused.status, 401);
      assert.equal(refused.json.error, "invalid_token");
    });

    await t.test("a person's own Instance is the one their AI can list", async () => {
      const personConnection = await connect(site, personSession);
      const listed = await callTool(
        site,
        bearer(personConnection.tokens.access_token),
        "list_instances",
      );
      assert.equal(listed.status, 200, listed.text);
      assert.deepEqual(
        listed.json.result.structuredContent.instances.map(
          (entry) => entry.instance_id,
        ),
        [PERSON_INSTANCE],
      );
      // A permission for their own app is still "no" by default.
      const data = await callTool(
        site,
        bearer(personConnection.tokens.access_token),
        "list_instance_data",
        { instance_id: PERSON_INSTANCE },
      );
      assert.equal(data.json.result.isError, true);
      assert.equal(
        data.json.result.structuredContent.error,
        "instance_consent_required",
      );

      // A suspended person's live OAuth connection stops working: suspension
      // is the administrator's lever and it must reach this entrance too.
      const suspended = await site.call(
        "POST",
        "/v1/selfhost/admin/users/" + person.id + "/suspend",
        {},
        { cookie: ownerSession.cookie },
      );
      assert.equal(suspended.status, 200, suspended.text);
      const refused = await rpc(
        site,
        bearer(personConnection.tokens.access_token),
        "tools/list",
        {},
      );
      assert.equal(refused.status, 403);
      assert.equal(refused.json.error, "account_suspended");
    });

    await t.test(
      "the App-host MCP alias is not a surface this installation serves",
      async () => {
        // src/app_proxy.ts answers /__ato/mcp on an App host by forwarding to
        // the distribution's canonical management MCP. A self-hosted
        // Coordinator installs none: its app-host surface refuses every
        // /__ato path that is not a Static Web App runtime lane before the
        // proxy, so the alias is unreachable here and never becomes a second
        // MCP entrance beside /v1/mcp.
        const appHost =
          "cinst-" + INSTANCE.replaceAll("_", "-") + ".apps." + site.host;
        const response = await rawRequest(site, "/__ato/mcp", {
          method: "POST",
          headers: {
            host: appHost,
            "content-type": "application/json",
            authorization: bearer(ownerConnection.tokens.access_token),
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        });
        assert.equal(response.status, 404, response.text);
        // The surface's own refusal, not the alias's JSON body: the request
        // never reached the proxy, so the Bearer was never checked either.
        assert.equal(response.json, null, response.text);
        assert.equal(response.headers["www-authenticate"], undefined);
        // The canonical entrance on the management origin still works for the
        // same token: only the App-host alias path is closed.
        const canonical = await rpc(
          site,
          bearer(ownerConnection.tokens.access_token),
          "tools/list",
          {},
        );
        assert.equal(canonical.status, 200, canonical.text);
      },
    );

    await t.test("every exposed name is a tool, every hidden name is not", async () => {
      // One more live connection: the previous subtests retired the others.
      const connection = await connect(site, ownerSession);
      const listed = await rpc(
        site,
        bearer(connection.tokens.access_token),
        "tools/list",
        {},
      );
      assert.equal(listed.status, 200, listed.text);
      const names = new Set(listed.json.result.tools.map((tool) => tool.name));
      for (const name of EXPOSED) assert.ok(names.has(name), name);
      for (const name of HIDDEN) assert.ok(!names.has(name), name);
    });
  },
);

/**
 * The organization-shared App: its current members set their own MCP permission.
 *
 * A self-hosted installation shares an App with an organization instead of
 * writing one Instance membership row per person. The read side admits a
 * CURRENT member of that organization (organizationInstanceUseSql), so the
 * write fence must admit exactly the same people - otherwise the person can
 * read the App and see the consent screen but can never let their own AI
 * connection use it. Only the caller's row is ever written, and a person who
 * is not (or is no longer) a member is refused.
 */
const ORG_INSTANCE = "cinst_mcp_org";
const ORG_MEMBER_EMAIL = "mcp-org-member@example.invalid";
const ORG_MEMBER2_EMAIL = "mcp-org-member2@example.invalid";
const ORG_OUTSIDER_EMAIL = "mcp-org-outsider@example.invalid";
const ORG_REMOVED_EMAIL = "mcp-org-removed@example.invalid";
const ORG_EDITOR_EMAIL = "mcp-org-editor@example.invalid";

test(
  "an organization member sets their own MCP permission on the organization's App",
  { timeout: 240000 },
  async (t) => {
    const site = await installation(t, { ATO_DATA_RESOURCES: "on" });
    const [owner] = site.sql("SELECT id FROM user WHERE email=?", site.email);
    assert.ok(owner, "create-owner recorded the host owner");
    seedInstance(site, ORG_INSTANCE, owner.id);
    seedCatalog(site, ORG_INSTANCE);

    const member = await createUser(site, ORG_MEMBER_EMAIL);
    const secondMember = await createUser(site, ORG_MEMBER2_EMAIL);
    const outsider = await createUser(site, ORG_OUTSIDER_EMAIL);
    const removed = await createUser(site, ORG_REMOVED_EMAIL);
    const editor = await createUser(site, ORG_EDITOR_EMAIL);

    const organization = JSON.parse(
      (await site.cli(["create-org", "Task Team", "--owner", site.email])).stdout,
    );
    assert.ok(organization.organization_id);
    for (const person of [member, secondMember, removed]) {
      const joined = await site.cli([
        "add-org-member",
        organization.organization_id,
        "--user",
        person.email,
      ]);
      assert.equal(joined.status, 0, joined.stderr);
    }
    const revocation = await site.cli([
      "remove-org-member",
      organization.organization_id,
      "--user",
      removed.email,
    ]);
    assert.equal(revocation.status, 0, revocation.stderr);
    const shared = await site.cli([
      "share-app-with-org",
      ORG_INSTANCE,
      organization.organization_id,
    ]);
    assert.equal(shared.status, 0, shared.stderr);
    // A direct editor of the App, not a member of the organization: the
    // existing membership branch must keep working unchanged.
    const edited = await site.cli([
      "add-app-member",
      ORG_INSTANCE,
      "--user",
      editor.email,
    ]);
    assert.equal(edited.status, 0, edited.stderr);

    await site.start();
    const sessions = {};
    for (const [key, person] of Object.entries({
      owner: { email: site.email, password: site.password },
      member,
      secondMember,
      outsider,
      removed,
      editor,
    })) {
      sessions[key] = await signIn(site, person.email, person.password);
      sessions[key].email = person.email;
    }

    const permissionRows = (userId) =>
      site
        .sql(
          "SELECT access_level, version FROM mcp_instance_permissions WHERE user_id=? AND instance_id=?",
          userId,
          ORG_INSTANCE,
        )
        .map((row) => ({ ...row }));
    const put = (session, body) =>
      site.call("PUT", "/v1/account/mcp-permissions/" + ORG_INSTANCE, body, {
        cookie: session.cookie,
      });
    const get = (session) =>
      site.call(
        "GET",
        "/v1/account/mcp-permissions/" + ORG_INSTANCE,
        undefined,
        { cookie: session.cookie },
      );

    await t.test(
      "the person the read side admits can write their own permission",
      async () => {
        const read = await get(sessions.member);
        assert.equal(read.status, 200, read.text);
        assert.equal(read.json.instance_id, ORG_INSTANCE);
        assert.equal(read.json.access_level, "no");

        const written = await put(sessions.member, { access_level: "write" });
        assert.equal(written.status, 200, written.text);
        assert.equal(written.json.access_level, "write");
        assert.equal(written.json.version, 1);
        assert.deepEqual(permissionRows(member.id), [
          { access_level: "write", version: 1 },
        ]);

        const again = await get(sessions.member);
        assert.equal(again.status, 200, again.text);
        assert.equal(again.json.access_level, "write");
        assert.equal(again.json.version, 1);
      },
    );

    await t.test("a member cannot change another member's permission", async () => {
      const written = await put(sessions.secondMember, { access_level: "read" });
      assert.equal(written.status, 200, written.text);
      assert.deepEqual(permissionRows(secondMember.id), [
        { access_level: "read", version: 1 },
      ]);
      assert.deepEqual(permissionRows(member.id), [
        { access_level: "write", version: 1 },
      ]);
      // The body cannot name another person: user_id is not part of the
      // contract, and the strict validator refuses it.
      const named = await put(sessions.secondMember, {
        access_level: "no",
        user_id: member.id,
      });
      assert.equal(named.status, 400, named.text);
      assert.deepEqual(permissionRows(member.id), [
        { access_level: "write", version: 1 },
      ]);
    });

    await t.test("a non-member and a removed member are refused", async () => {
      for (const [who, session, person] of [
        ["non-member", sessions.outsider, outsider],
        ["removed member", sessions.removed, removed],
      ]) {
        const read = await get(session);
        assert.equal(read.status, 404, who + ": " + read.text);
        assert.equal(read.json.error, "instance_not_found", who);
        const written = await put(session, { access_level: "write" });
        assert.equal(written.status, 404, who + ": " + written.text);
        assert.equal(written.json.error, "instance_not_found", who);
        assert.deepEqual(permissionRows(person.id), [], who);
      }
    });

    await t.test(
      "the consent flow's permission_edits works for the organization member",
      async () => {
        const before = await get(sessions.secondMember);
        assert.equal(before.status, 200, before.text);
        assert.equal(before.json.access_level, "read");
        assert.equal(before.json.version, 1);
        const redirect = "http://127.0.0.1:" + site.port + "/oauth/callback";
        const client = await registerClient(site, redirect);
        const { verifier, challenge } = pkce();
        const requestId = await authorize(
          site,
          client.client_id,
          redirect,
          challenge,
          "oauth-state",
        );
        const code = await approve(site, sessions.secondMember, requestId, {
          permissionEdits: [
            {
              instance_id: ORG_INSTANCE,
              access_level: "write",
              expected_version: before.json.version,
              expected_catalog_ref: before.json.catalog_ref,
            },
          ],
        });
        const tokens = await exchange(
          site,
          client.client_id,
          code,
          verifier,
          redirect,
        );
        assert.deepEqual(permissionRows(secondMember.id), [
          { access_level: "write", version: 2 },
        ]);

        // The delegation now may use the organization's App: saved data reads
        // and an operation invocation pass the per-person permission gate.
        const data = await callTool(
          site,
          bearer(tokens.access_token),
          "list_instance_data",
          { instance_id: ORG_INSTANCE },
        );
        assert.equal(data.status, 200, data.text);
        assert.equal(data.json.result.isError, false, data.text);
        const invoked = await callTool(
          site,
          bearer(tokens.access_token),
          "invoke_instance_operation",
          {
            instance_id: ORG_INSTANCE,
            operation_ref: "op_echo",
            arguments: {},
            idempotency_key: "organization-member-write-1",
          },
        );
        assert.equal(invoked.status, 200, invoked.text);
        assert.notEqual(
          invoked.json.result.structuredContent?.error ??
            invoked.json.result.content?.[0]?.text,
          "instance_consent_required",
        );
      },
    );

    await t.test("owner and direct editor behaviour is unchanged", async () => {
      const ownerWritten = await put(sessions.owner, { access_level: "write" });
      assert.equal(ownerWritten.status, 200, ownerWritten.text);
      assert.equal(ownerWritten.json.access_level, "write");
      const editorWritten = await put(sessions.editor, { access_level: "write" });
      assert.equal(editorWritten.status, 200, editorWritten.text);
      assert.equal(editorWritten.json.access_level, "write");
      // The editor is a direct App member, not a member of the organization.
      assert.equal(
        site.sql(
          "SELECT count(*) AS n FROM member WHERE organizationId=? AND userId=?",
          organization.organization_id,
          editor.id,
        )[0].n,
        0,
      );
    });

    await t.test("unsharing refuses the next write", async () => {
      const unshared = await site.cli([
        "unshare-app-with-org",
        ORG_INSTANCE,
        organization.organization_id,
      ]);
      assert.equal(unshared.status, 0, unshared.stderr);
      const written = await put(sessions.member, { access_level: "read" });
      assert.equal(written.status, 404, written.text);
      assert.equal(written.json.error, "instance_not_found");
      // The refusal does not rewrite the person's own existing row.
      assert.deepEqual(permissionRows(member.id), [
        { access_level: "write", version: 1 },
      ]);
    });
  },
);

