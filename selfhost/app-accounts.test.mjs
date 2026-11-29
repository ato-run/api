/**
 * The "app accounts" contract, on the Coordinator side.
 *
 * The App is a real HTTP server on loopback standing in for Missive: it
 * implements the same account-provisioning and app-password routes (an account
 * header that must equal the path's account, the secret returned exactly once,
 * idempotent provisioning). The Coordinator's own dial — the ready route's
 * endpoint, the per-Run proxy assertion, the per-Instance identity header — is
 * its real code; only the Runner ingress origin, which production requires to
 * be a public HTTPS origin, is rewritten to the loopback fake by a preload
 * hook, exactly as the gateway's own dialUpstream seam exists for the same
 * reason.
 */
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { randomBytes } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import test from "node:test";

import { installation } from "./auth-harness.mjs";

const root = resolve(".");
const RUNNER_ORIGIN = "https://runner.test";
const MAIL_DOMAIN = "mail.example.invalid";
const INSTANCE_MAIL = "inst-mail";
const INSTANCE_TEAM = "inst-team";
const INSTANCE_LATE = "inst-late";
const INSTANCE_DOMAIN = "inst-domain";
const INSTANCE_PLAIN = "inst-plain";

/** The account the App derives for an address, under every policy used here. */
const accountFor = (email) => email;

/**
 * A fake App speaking the same contract as Missive's ato_accounts module.
 *
 * It records every request the Coordinator sends (method, path, headers,
 * body) so the tests can assert on exactly what crossed the boundary, and it
 * keeps its app passwords in memory — never a database.
 */
function startFakeApp() {
  return new Promise((done) => {
    const state = {
      requests: [],
      accounts: new Set(),
      passwords: new Map(),
      nextId: 0,
      provisionRefusal: null,
      revokeRefusal: null,
    };
    const send = (res, status, value) => {
      if (value === undefined) {
        res.writeHead(status);
        res.end();
        return;
      }
      const text = JSON.stringify(value);
      res.writeHead(status, {
        "content-type": "application/json",
        "content-length": Buffer.byteLength(text),
      });
      res.end(text);
    };
    const server = createServer((request, response) => {
      const chunks = [];
      request.on("data", (chunk) => chunks.push(chunk));
      request.on("end", () => {
        const url = new URL(request.url, "http://fake.invalid");
        const raw = Buffer.concat(chunks);
        let body = null;
        if (raw.length) {
          try {
            body = JSON.parse(raw.toString("utf8"));
          } catch {
            body = null;
          }
        }
        state.requests.push({
          method: request.method,
          path: url.pathname,
          headers: request.headers,
          body,
        });
        const segments = url.pathname.split("/").filter(Boolean);
        const segment = (index) =>
          segments[index] === undefined
            ? null
            : decodeURIComponent(segments[index]);
        if (
          segments[0] !== "__ato" ||
          segments[1] !== "accounts" ||
          segments[2] === undefined
        )
          return send(response, 404, { error: "not_found" });
        const account = segment(2);
        const rest = segments.slice(3);
        // PUT /__ato/accounts/{account}: create the mailbox, idempotently.
        if (request.method === "PUT" && rest.length === 0) {
          if (state.provisionRefusal)
            return send(
              response,
              state.provisionRefusal.status,
              state.provisionRefusal.body,
            );
          const created = !state.accounts.has(account);
          state.accounts.add(account);
          return send(response, created ? 201 : 200, {
            account,
            created,
          });
        }
        // Every app-password route requires the header to name this account.
        if (request.headers["x-ato-account"] !== account)
          return send(response, 403, { error: "account_mismatch" });
        if (rest[0] !== "app-passwords")
          return send(response, 404, { error: "not_found" });
        const list = () => state.passwords.get(account) ?? [];
        if (request.method === "GET" && rest.length === 1)
          return send(response, 200, {
            app_passwords: list().map(({ secret, ...view }) => view),
          });
        if (request.method === "POST" && rest.length === 1) {
          const description = body?.description;
          if (
            typeof description !== "string" ||
            [...description].length < 1 ||
            [...description].length > 80
          )
            return send(response, 400, { error: "invalid_description" });
          state.nextId += 1;
          const entry = {
            id: "app-password-" + state.nextId,
            description,
            created_at: new Date().toISOString(),
            expires_at: body?.expires_at ?? null,
            secret: "fake-secret-" + randomBytes(18).toString("hex"),
          };
          state.passwords.set(account, [...list(), entry]);
          return send(response, 201, entry);
        }
        if (request.method === "DELETE" && rest.length === 2) {
          const id = decodeURIComponent(rest[1]);
          state.passwords.set(
            account,
            list().filter((entry) => entry.id !== id),
          );
          return send(response, 204);
        }
        if (request.method === "DELETE" && rest.length === 1) {
          if (state.revokeRefusal)
            return send(
              response,
              state.revokeRefusal.status,
              state.revokeRefusal.body,
            );
          state.passwords.set(account, []);
          return send(response, 204);
        }
        return send(response, 404, { error: "not_found" });
      });
    });
    server.listen(0, "127.0.0.1", () => {
      done({
        server,
        state,
        origin: "http://127.0.0.1:" + server.address().port,
      });
    });
  });
}

/**
 * A preload hook that rewrites the one dial a loopback test cannot make: the
 * Coordinator admits only bare HTTPS Runner ingress origins, and the fake App
 * is plain HTTP on loopback. Everything else about the request (method, path,
 * headers including the proxy assertion and the identity header, body) is the
 * Coordinator's own; only the origin is swapped.
 */
async function makePreload() {
  await mkdir(join(root, ".tmp"), { recursive: true });
  const directory = await mkdtemp(join(root, ".tmp/app-accounts-"));
  const file = join(directory, "preload.cjs");
  await writeFile(
    file,
    [
      "const realFetch = globalThis.fetch;",
      "const fakeOrigin = process.env.ATO_TEST_FAKE_APP;",
      "globalThis.fetch = async function atoTestFetch(input, init) {",
      "  const raw =",
      "    typeof input === 'string'",
      "      ? input",
      "      : input instanceof URL",
      "        ? input.href",
      "        : input.url;",
      "  const url = new URL(raw);",
      "  if (url.origin !== 'https://runner.test' || !fakeOrigin)",
      "    return realFetch(input, init);",
      "  const request = new Request(input, init);",
      "  const headers = new Headers(request.headers);",
      "  const method = request.method;",
      "  const body =",
      "    method === 'GET' || method === 'HEAD'",
      "      ? undefined",
      "      : Buffer.from(await request.arrayBuffer());",
      "  const target = new URL(url.pathname + url.search, fakeOrigin);",
      "  return realFetch(target.href, { method, headers, body, redirect: 'manual' });",
      "};",
    ].join("\n"),
  );
  return { directory, file };
}

/** The settings every Coordinator process of this test runs with. */
function coordinatorSettings(preload, fake) {
  return {
    ATO_AUTH_METHODS: "password",
    ATO_RUNNER_INGRESS_ORIGIN: RUNNER_ORIGIN,
    ATO_TEST_FAKE_APP: fake.origin,
    NODE_OPTIONS: "--require=" + preload.file,
  };
}

/** One seeded App Instance, written the way the import pipeline would leave it. */
function seedInstance(site, { id, slug, ownerId, route = false }) {
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload',?)",
    "compute-" + id,
    ownerId,
    "App " + id,
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)",
    "schema-" + id,
    "compute-" + id,
    "revision-" + id,
    "materialization-" + id,
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)",
    id,
    ownerId,
    "compute-" + id,
    "schema-" + id,
    slug,
  );
  if (route) seedRoute(site, id);
}

function seedRoute(site, instanceId) {
  site.sql(
    "INSERT INTO instance_endpoints(id,compute_instance_id,export_name) VALUES(?,?,'http')",
    "endpoint-" + instanceId,
    instanceId,
  );
  site.sql(
    "INSERT INTO runtime_routes(id,instance_endpoint_id,run_id,runner_id,lease_id,local_endpoint,generation,status) VALUES(?,?,?,?,?,?,?,'ready')",
    "route-" + instanceId,
    "endpoint-" + instanceId,
    "run-" + instanceId,
    "runner-" + instanceId,
    "lease-" + instanceId,
    RUNNER_ORIGIN,
    1,
  );
}

function setRouteStatus(site, instanceId, status) {
  site.sql(
    "UPDATE runtime_routes SET status=? WHERE instance_endpoint_id=?",
    status,
    "endpoint-" + instanceId,
  );
}

async function setIdentity(site, instanceId, args, mode = "none") {
  const result = await site.cli([
    "set-app-identity",
    instanceId,
    "--mode",
    mode,
    ...args,
  ]);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

async function createUser(site, email) {
  const password = randomBytes(24).toString("hex");
  site.secrets.add(password);
  const result = await site.cli(["create-user", email], password + "\n");
  assert.equal(result.status, 0, result.stderr);
  return { email, password };
}

async function addAppMember(site, instanceId, email) {
  const result = await site.cli([
    "add-app-member",
    instanceId,
    "--user",
    email,
  ]);
  assert.equal(result.status, 0, result.stderr);
}

async function showAccounts(site, instanceId) {
  const result = await site.cli(["show-app-accounts", instanceId]);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

async function signIn(site, email, password) {
  // Better Auth limits password sign-ins per window; a test that signs several
  // people in one after another waits out the window instead of failing.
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
  const token = pair.slice(pair.indexOf("=") + 1);
  site.secrets.add(token.split(".")[0]);
  return { cookie: pair, token };
}

/** GET /v1/selfhost/me over the person's Bearer session. */
async function readMe(site, session) {
  const response = await site.call("GET", "/v1/selfhost/me", undefined, {
    authorization: "Bearer " + session.token,
  });
  assert.equal(response.status, 200, response.text);
  return response.json;
}

/** One request to the loopback listener with the Host header of our choice. */
function hostRequest(
  site,
  host,
  path,
  { method = "GET", body, headers = {} } = {},
) {
  return new Promise((accept, reject) => {
    const request = httpRequest(
      {
        host: "127.0.0.1",
        port: site.port,
        path,
        method,
        headers: { host, ...headers },
      },
      (response) => {
        let text = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => (text += chunk));
        response.on("end", () =>
          accept({
            status: response.statusCode,
            headers: response.headers,
            body: text,
          }),
        );
      },
    );
    request.on("error", reject);
    request.end(body);
  });
}

/** One JSON-RPC call on /v1/mcp with a management-MCP OAuth access token. */
function rpc(site, token, method, params = {}) {
  return new Promise((accept, reject) => {
    const request = httpRequest(
      {
        host: "127.0.0.1",
        port: site.port,
        path: "/v1/mcp",
        method: "POST",
        headers: {
          host: site.origin.replace(/^https?:\/\//, ""),
          authorization: "Bearer " + token,
          "content-type": "application/json",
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
          accept({ status: response.statusCode, text, json });
        });
      },
    );
    request.on("error", reject);
    request.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }));
  });
}

/** Every byte the installation's SQLite files hold, for the "no secret" check. */
async function databaseBytes(site) {
  const directory = site.env.ATO_DATA_DIR;
  const parts = [];
  for (const name of [
    "coordinator.sqlite",
    "coordinator.sqlite-wal",
    "coordinator.sqlite-shm",
  ]) {
    try {
      parts.push(await readFile(join(directory, name)));
    } catch {
      // A file this run did not create holds nothing either.
    }
  }
  return Buffer.concat(parts);
}

/** One PUT the fake App received for an account, oldest first. */
function putsFor(fake, account) {
  const path = "/__ato/accounts/" + encodeURIComponent(account);
  return fake.state.requests.filter(
    (request) => request.method === "PUT" && request.path === path,
  );
}

/** The app-password path the fake App saw for an account. */
function appPasswordsPath(account, suffix = "") {
  return "/__ato/accounts/" + encodeURIComponent(account) + "/app-passwords" + suffix;
}

test(
  "an App that provisions accounts is driven by the Coordinator",
  { timeout: 300000 },
  async (t) => {
    const fake = await startFakeApp();
    const preload = await makePreload();
    const site = await installation(t, coordinatorSettings(preload, fake));
    t.after(async () => {
      await new Promise((done) => fake.server.close(done));
      await rm(preload.directory, { recursive: true, force: true });
    });
    const owner = site.sql("SELECT id FROM user ORDER BY createdAt, id")[0];
    for (const [id, slug, route] of [
      [INSTANCE_MAIL, "cinst-mail", true],
      [INSTANCE_TEAM, "cinst-team", true],
      [INSTANCE_DOMAIN, "cinst-domain", false],
      [INSTANCE_LATE, "cinst-late", false],
      [INSTANCE_PLAIN, "cinst-plain", false],
    ])
      seedInstance(site, { id, slug, ownerId: owner.id, route });
    // The Runner the Mail Instance is assigned to publishes its ports on one
    // public host; the two fixed reservations are what /me reports.
    site.sql(
      "INSERT INTO runner_devices(id,user_id,display_name,management_kind,public_base_url,token_hash,status) VALUES(?,?,?,?,?,?,'active')",
      "runner-mail",
      owner.id,
      "Mail runner",
      "user_managed",
      "https://" + MAIL_DOMAIN,
      "runner-mail-token-hash",
    );
    for (const [id, portId, port] of [
      ["tcp_imaps", "imaps", 993],
      ["tcp_submission", "submission", 587],
    ])
      site.sql(
        "INSERT INTO instance_tcp_allocations(id,compute_instance_id,port_id,runner_id,bind_ip,port,created_by) VALUES(?,?,?,?,?,?,'selfhost-host-operator')",
        id,
        INSTANCE_MAIL,
        portId,
        "runner-mail",
        "127.0.0.1",
        port,
      );
    await site.start();

    const aliceEmail = "alice@" + MAIL_DOMAIN;
    const bobEmail = "bob@other.example.invalid";
    const carolEmail = "carol@" + MAIL_DOMAIN;
    const daveEmail = "dave@" + MAIL_DOMAIN;

    await t.test(
      "set-app-identity stores the provisioning path and the auto domain",
      async () => {
        const described = await setIdentity(site, INSTANCE_MAIL, [
          "--auto-account",
          "email",
          "--provision-path",
          "/__ato/accounts",
        ]);
        assert.equal(described.provision_path, "/__ato/accounts");
        assert.equal(described.auto_domain, null);
        const domain = await setIdentity(site, INSTANCE_DOMAIN, [
          "--auto-account",
          "email",
          "--provision-path",
          "/__ato/accounts",
          "--auto-domain",
          MAIL_DOMAIN,
        ]);
        assert.equal(domain.auto_domain, MAIL_DOMAIN);
        const shown = JSON.parse(
          (await site.cli(["show-app-identity", INSTANCE_DOMAIN])).stdout,
        );
        assert.equal(shown.provision_path, "/__ato/accounts");
        assert.equal(shown.auto_domain, MAIL_DOMAIN);
        for (const instance of [INSTANCE_TEAM, INSTANCE_LATE])
          await setIdentity(site, instance, [
            "--auto-account",
            "email",
            "--provision-path",
            "/__ato/accounts",
          ]);
      },
    );

    const alice = await createUser(site, aliceEmail);
    const bob = await createUser(site, bobEmail);
    const carol = await createUser(site, carolEmail);

    await t.test(
      "an Instance member's account is created when they are added",
      async () => {
        assert.equal(fake.state.accounts.size, 0);
        await addAppMember(site, INSTANCE_MAIL, aliceEmail);
        const puts = putsFor(fake, accountFor(aliceEmail));
        assert.equal(puts.length, 1);
        assert.deepEqual(puts[0].body, { display_name: aliceEmail });
        // The request carries the same proof the gateway's forwarded request
        // carries: the per-Run proxy assertion minted by the Coordinator.
        assert.match(
          puts[0].headers["x-ato-run-assertion"] ?? "",
          /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/,
        );
        const shown = await showAccounts(site, INSTANCE_MAIL);
        assert.equal(shown.instance_id, INSTANCE_MAIL);
        assert.deepEqual(
          shown.accounts.map((row) => [
            row.email,
            row.status,
            row.account,
            row.last_error,
          ]),
          [[aliceEmail, "provisioned", aliceEmail, null]],
        );
        assert.match(shown.accounts[0].updated_at, /^\d{4}-\d{2}-\d{2}T/);
      },
    );

    await t.test(
      "a team share provisions its members, and a repeated trigger is idempotent",
      async () => {
        const org = JSON.parse(
          (await site.cli(["create-org", "Support"])).stdout,
        );
        assert.ok(org.organization_id);
        const added = await site.cli([
          "add-org-member",
          org.organization_id,
          "--user",
          bobEmail,
        ]);
        assert.equal(added.status, 0, added.stderr);
        const shared = await site.cli([
          "share-app-with-org",
          INSTANCE_TEAM,
          org.organization_id,
        ]);
        assert.equal(shared.status, 0, shared.stderr);
        assert.equal(putsFor(fake, accountFor(bobEmail)).length, 1);
        // Adding the same account through a second entrance calls the App
        // again — the contract is idempotent — and still keeps ONE record.
        await addAppMember(site, INSTANCE_TEAM, bobEmail);
        assert.equal(putsFor(fake, accountFor(bobEmail)).length, 2);
        const shown = await showAccounts(site, INSTANCE_TEAM);
        assert.deepEqual(
          shown.accounts.map((row) => [row.email, row.status]),
          [[bobEmail, "provisioned"]],
        );
        assert.equal(fake.state.accounts.has(accountFor(bobEmail)), true);
      },
    );

    await t.test(
      "joining a team provisions the person, and /me retries a pending record",
      async () => {
        const lateOrg = JSON.parse(
          (await site.cli(["create-org", "Late"])).stdout,
        );
        assert.ok(lateOrg.organization_id);
        const shared = await site.cli([
          "share-app-with-org",
          INSTANCE_LATE,
          lateOrg.organization_id,
        ]);
        assert.equal(shared.status, 0, shared.stderr);
        // The team had no member yet, so nothing was attempted.
        assert.equal(putsFor(fake, accountFor(carolEmail)).length, 0);
        const joined = await site.cli([
          "add-org-member",
          lateOrg.organization_id,
          "--user",
          carolEmail,
        ]);
        assert.equal(joined.status, 0, joined.stderr);
        // No ready route yet: the attempt is retryable, not a failure.
        const pending = await showAccounts(site, INSTANCE_LATE);
        assert.deepEqual(
          pending.accounts.map((row) => [
            row.email,
            row.status,
            row.last_error,
          ]),
          [[carolEmail, "pending", "app_not_running"]],
        );
        assert.equal(putsFor(fake, accountFor(carolEmail)).length, 0);
        // The App starts; reading /me retries the pending record.
        seedRoute(site, INSTANCE_LATE);
        const session = await signIn(site, carolEmail, carol.password);
        const me = await readMe(site, session);
        const late = me.apps.find((app) => app.instance_id === INSTANCE_LATE);
        assert.ok(late, JSON.stringify(me.apps));
        assert.equal(late.app_account, accountFor(carolEmail));
        assert.equal(late.app_passwords, true);
        assert.equal(putsFor(fake, accountFor(carolEmail)).length, 1);
        const healed = await showAccounts(site, INSTANCE_LATE);
        assert.deepEqual(
          healed.accounts.map((row) => [row.email, row.status]),
          [[carolEmail, "provisioned"]],
        );
      },
    );

    await t.test(
      "auto_domain maps only that domain automatically",
      async () => {
        await addAppMember(site, INSTANCE_DOMAIN, aliceEmail);
        await addAppMember(site, INSTANCE_DOMAIN, bobEmail);
        const shown = await showAccounts(site, INSTANCE_DOMAIN);
        assert.deepEqual(
          shown.accounts.map((row) => [row.email, row.account]),
          [[aliceEmail, accountFor(aliceEmail)]],
        );
        // The other domain has no automatic account at all.
        assert.deepEqual(
          site
            .sql(
              "SELECT u.email AS email FROM selfhost_app_accounts a JOIN user u ON u.id=a.user_id WHERE a.instance_id=?",
              INSTANCE_DOMAIN,
            )
            .map((row) => row.email),
          [aliceEmail],
        );
        // /me shows the same answer for the person who is not mapped.
        const session = await signIn(site, bobEmail, bob.password);
        const me = await readMe(site, session);
        const domain = me.apps.find(
          (app) => app.instance_id === INSTANCE_DOMAIN,
        );
        assert.equal(domain.app_account, null);
        assert.equal(domain.app_passwords, false);
      },
    );

    await t.test(
      "a refused provisioning is recorded and retried by the CLI",
      async () => {
        await createUser(site, daveEmail);
        fake.state.provisionRefusal = {
          status: 403,
          body: { error: "domain_not_provisioned" },
        };
        await addAppMember(site, INSTANCE_MAIL, daveEmail);
        let shown = await showAccounts(site, INSTANCE_MAIL);
        const dave = shown.accounts.find((row) => row.email === daveEmail);
        assert.deepEqual([dave.status, dave.last_error], [
          "failed",
          "domain_not_provisioned",
        ]);
        fake.state.provisionRefusal = null;
        const retried = await site.cli([
          "provision-app-accounts",
          INSTANCE_MAIL,
        ]);
        assert.equal(retried.status, 0, retried.stderr);
        const summary = JSON.parse(retried.stdout);
        assert.equal(summary.attempted, 1);
        assert.equal(summary.provisioned, 1);
        shown = await showAccounts(site, INSTANCE_MAIL);
        const healed = shown.accounts.find((row) => row.email === daveEmail);
        assert.deepEqual([healed.status, healed.last_error], [
          "provisioned",
          null,
        ]);
        // The CLI refuses an Instance that does not exist, in one line.
        const refused = await site.cli(["provision-app-accounts", "nope"]);
        assert.notEqual(refused.status, 0);
        assert.match(refused.stderr, /No Instance nope/);
      },
    );

    await t.test(
      "the administrator REST API provisions through the same service",
      async () => {
        const ownerSession = await signIn(site, site.email, site.password);
        const dave = site.sql(
          "SELECT id FROM user WHERE email=?",
          daveEmail,
        )[0];
        const before = putsFor(fake, accountFor(daveEmail)).length;
        const added = await site.call(
          "POST",
          "/v1/selfhost/admin/apps/" + INSTANCE_TEAM + "/members",
          { user_id: dave.id },
          { cookie: ownerSession.cookie },
        );
        assert.equal(added.status, 201, added.text);
        assert.equal(putsFor(fake, accountFor(daveEmail)).length, before + 1);
        const shown = await showAccounts(site, INSTANCE_TEAM);
        assert.equal(
          shown.accounts.find((row) => row.email === daveEmail).status,
          "provisioned",
        );
        // Creating an account with an App provisions that App too.
        const erinEmail = "erin@" + MAIL_DOMAIN;
        const created = await site.call(
          "POST",
          "/v1/selfhost/admin/users",
          { email: erinEmail, apps: [INSTANCE_TEAM] },
          { cookie: ownerSession.cookie },
        );
        assert.equal(created.status, 201, created.text);
        assert.equal(putsFor(fake, accountFor(erinEmail)).length, 1);
      },
    );

    await t.test(
      "discovery reports the account and the published protocol ports",
      async () => {
        const session = await signIn(site, aliceEmail, alice.password);
        const me = await readMe(site, session);
        const mail = me.apps.find(
          (app) => app.instance_id === INSTANCE_MAIL,
        );
        assert.ok(mail, JSON.stringify(me.apps));
        assert.equal(mail.app_account, accountFor(aliceEmail));
        assert.equal(mail.app_passwords, true);
        assert.deepEqual(mail.protocol_endpoints, [
          { name: "imaps", host: MAIL_DOMAIN, port: 993 },
          { name: "submission", host: MAIL_DOMAIN, port: 587 },
        ]);
        const domain = me.apps.find(
          (app) => app.instance_id === INSTANCE_DOMAIN,
        );
        assert.equal(domain.app_account, accountFor(aliceEmail));
        assert.equal(domain.app_passwords, true);
      },
    );

    await t.test(
      "a client request to the accounts path on the app host is still refused",
      async () => {
        const before = fake.state.requests.length;
        const appHost = "cinst-mail.apps." + site.host;
        const refused = await hostRequest(
          site,
          appHost,
          "/__ato/accounts/" + encodeURIComponent(aliceEmail),
          {
            method: "PUT",
            body: "{}",
            headers: { "content-type": "application/json" },
          },
        );
        assert.equal(refused.status, 404);
        assert.equal(fake.state.requests.length, before);
      },
    );

    site.assertNoSecretsLogged();
  },
);

test(
  "an account holder issues app passwords for the App's protocols",
  { timeout: 300000 },
  async (t) => {
    const fake = await startFakeApp();
    const preload = await makePreload();
    const site = await installation(t, coordinatorSettings(preload, fake));
    t.after(async () => {
      await new Promise((done) => fake.server.close(done));
      await rm(preload.directory, { recursive: true, force: true });
    });
    const owner = site.sql("SELECT id FROM user ORDER BY createdAt, id")[0];
    seedInstance(site, {
      id: INSTANCE_MAIL,
      slug: "cinst-mail",
      ownerId: owner.id,
      route: true,
    });
    seedInstance(site, {
      id: INSTANCE_PLAIN,
      slug: "cinst-plain",
      ownerId: owner.id,
      route: true,
    });
    await setIdentity(site, INSTANCE_MAIL, [
      "--auto-account",
      "email",
      "--provision-path",
      "/__ato/accounts",
    ]);
    const alexEmail = "alex@" + MAIL_DOMAIN;
    const alex = await createUser(site, alexEmail);
    await addAppMember(site, INSTANCE_MAIL, alexEmail);
    await addAppMember(site, INSTANCE_PLAIN, alexEmail);
    await site.start();
    assert.equal(putsFor(fake, accountFor(alexEmail)).length, 1);
    const session = await signIn(site, alexEmail, alex.password);
    // /v1/mcp accepts the management-MCP OAuth access token only: the person's
    // session Bearer is the REST credential now, never an AI credential.
    const alexRow = site.sql("SELECT id FROM user WHERE email=?", alexEmail)[0];
    const mcpToken = site.mcpAccessToken(alexRow.id, {
      scopes: "apps:read apps:write apps:delete",
    });
    const me = await readMe(site, session);
    const mail = me.apps.find((app) => app.instance_id === INSTANCE_MAIL);
    assert.equal(mail.app_account, accountFor(alexEmail));
    assert.equal(mail.app_passwords, true);
    const plain = me.apps.find((app) => app.instance_id === INSTANCE_PLAIN);
    assert.equal(plain.app_account, null);
    assert.equal(plain.app_passwords, false);

    const passwordsPath =
      "/v1/selfhost/me/apps/" + INSTANCE_MAIL + "/app-passwords";
    const asAlex = (method, path, body) =>
      site.call(method, path, body, { authorization: "Bearer " + session.token });

    await t.test(
      "creating an app password returns the secret once and stores nothing",
      async () => {
        const expiresAt = "2099-01-01T00:00:00.000Z";
        const created = await asAlex("POST", passwordsPath, {
          description: "Laptop IMAP",
          expires_at: expiresAt,
        });
        assert.equal(created.status, 201, created.text);
        assert.equal(created.json.description, "Laptop IMAP");
        assert.equal(created.json.expires_at, expiresAt);
        assert.match(created.json.secret, /^fake-secret-[0-9a-f]+$/);
        site.secrets.add(created.json.secret);
        // The App saw the Coordinator's own request: the account header names
        // the account, and the proxy assertion proves the hop.
        const sent = fake.state.requests.find(
          (request) =>
            request.method === "POST" &&
            request.path === appPasswordsPath(accountFor(alexEmail)),
        );
        assert.ok(sent, JSON.stringify(fake.state.requests));
        assert.equal(sent.headers["x-ato-account"], accountFor(alexEmail));
        assert.match(
          sent.headers["x-ato-run-assertion"] ?? "",
          /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/,
        );
        assert.equal(sent.body.description, "Laptop IMAP");
        assert.equal(sent.body.expires_at, expiresAt);
        // Ato never persists or logs the secret.
        const bytes = await databaseBytes(site);
        assert.equal(
          bytes.includes(created.json.secret),
          false,
          "the app password secret was written to the database",
        );
        assert.equal(site.logs().includes(created.json.secret), false);
      },
    );

    await t.test("listing never returns the secret again", async () => {
      const listed = await asAlex("GET", passwordsPath);
      assert.equal(listed.status, 200, listed.text);
      assert.equal(listed.json.app_passwords.length, 1);
      assert.deepEqual(
        Object.keys(listed.json.app_passwords[0]).sort(),
        ["created_at", "description", "expires_at", "id"],
      );
      assert.equal(listed.text.includes("secret"), false);
      // Revoking by id forwards the same identity and ends the password.
      const revoked = await asAlex(
        "DELETE",
        passwordsPath + "/" + encodeURIComponent(listed.json.app_passwords[0].id),
      );
      assert.equal(revoked.status, 204, revoked.text);
      const after = await asAlex("GET", passwordsPath);
      assert.deepEqual(after.json.app_passwords, []);
      const sent = fake.state.requests.find(
        (request) =>
          request.method === "DELETE" &&
          request.path ===
            appPasswordsPath(accountFor(alexEmail), "/" + listed.json.app_passwords[0].id),
      );
      assert.ok(sent);
      assert.equal(sent.headers["x-ato-account"], accountFor(alexEmail));
    });

    await t.test("MCP offers the app-password tools", async () => {
      const listed = await rpc(site, mcpToken, "tools/list", {});
      assert.equal(listed.status, 200, listed.text);
      const names = listed.json.result.tools.map((tool) => tool.name);
      assert.deepEqual(names.slice(0, 4), [
        "get_my_account",
        "list_app_passwords",
        "create_app_password",
        "delete_app_password",
      ]);
      const created = await rpc(site, mcpToken, "tools/call", {
        name: "create_app_password",
        arguments: { instance_id: INSTANCE_MAIL, description: "MCP phone" },
      });
      assert.equal(created.status, 200, created.text);
      assert.equal(created.json.result.isError, false, created.text);
      const value = created.json.result.structuredContent;
      assert.equal(value.description, "MCP phone");
      site.secrets.add(value.secret);
      assert.equal((await databaseBytes(site)).includes(value.secret), false);
      const listedPasswords = await rpc(site, mcpToken, "tools/call", {
        name: "list_app_passwords",
        arguments: { instance_id: INSTANCE_MAIL },
      });
      assert.equal(listedPasswords.json.result.isError, false);
      const passwords =
        listedPasswords.json.result.structuredContent.app_passwords;
      assert.deepEqual(
        passwords.map((entry) => entry.id),
        [value.id],
      );
      assert.equal(JSON.stringify(passwords).includes(value.secret), false);
      const deleted = await rpc(site, mcpToken, "tools/call", {
        name: "delete_app_password",
        arguments: {
          instance_id: INSTANCE_MAIL,
          app_password_id: value.id,
        },
      });
      assert.equal(deleted.json.result?.isError, false, deleted.text);
      const remaining = await rpc(site, mcpToken, "tools/call", {
        name: "list_app_passwords",
        arguments: { instance_id: INSTANCE_MAIL },
      });
      assert.deepEqual(
        remaining.json.result.structuredContent.app_passwords,
        [],
      );
    });

    await t.test("refusals say why", async () => {
      // No provisioning path: the App has no app-password contract here.
      const unsupported = await asAlex(
        "GET",
        "/v1/selfhost/me/apps/" + INSTANCE_PLAIN + "/app-passwords",
      );
      assert.equal(unsupported.status, 409);
      assert.deepEqual(unsupported.json, { error: "app_passwords_unsupported" });
      // An Instance this person cannot open does not exist for them.
      const absent = await asAlex(
        "GET",
        "/v1/selfhost/me/apps/inst-nope/app-passwords",
      );
      assert.equal(absent.status, 404);
      assert.deepEqual(absent.json, { error: "app_not_available" });
      // The App is not running: the contract is unreachable.
      setRouteStatus(site, INSTANCE_MAIL, "detached");
      const unreachable = await asAlex("GET", passwordsPath);
      assert.equal(unreachable.status, 502);
      assert.deepEqual(unreachable.json, { error: "app_unreachable" });
      setRouteStatus(site, INSTANCE_MAIL, "ready");
      // A body the contract cannot accept is refused before any dial.
      const invalid = await asAlex("POST", passwordsPath, {
        description: "",
      });
      assert.equal(invalid.status, 400);
      assert.deepEqual(invalid.json, { error: "invalid_request" });
    });

    await t.test(
      "suspension revokes, records a failure, and the CLI retries it",
      async () => {
        const created = await asAlex("POST", passwordsPath, {
          description: "Phone IMAP",
        });
        assert.equal(created.status, 201, created.text);
        site.secrets.add(created.json.secret);
        assert.ok(
          (fake.state.passwords.get(accountFor(alexEmail)) ?? []).length >= 1,
        );
        // The App cannot be reached for the revoke; the failure is recorded
        // under the revoke prefix and the person is still suspended.
        fake.state.revokeRefusal = {
          status: 502,
          body: { error: "provider_error" },
        };
        const suspended = await site.cli(["suspend-user", alexEmail]);
        assert.equal(suspended.status, 0, suspended.stderr);
        let shown = await showAccounts(site, INSTANCE_MAIL);
        const record = shown.accounts.find(
          (row) => row.email === alexEmail,
        );
        assert.deepEqual([record.status, record.last_error], [
          "failed",
          "revoke:provider_error",
        ]);
        const revoke = fake.state.requests.find(
          (request) =>
            request.method === "DELETE" &&
            request.path === appPasswordsPath(accountFor(alexEmail)),
        );
        assert.ok(revoke, JSON.stringify(fake.state.requests));
        assert.equal(revoke.headers["x-ato-account"], accountFor(alexEmail));
        // The same CLI retries the revocation now that the App answers.
        fake.state.revokeRefusal = null;
        const retried = await site.cli([
          "provision-app-accounts",
          INSTANCE_MAIL,
        ]);
        assert.equal(retried.status, 0, retried.stderr);
        const summary = JSON.parse(retried.stdout);
        assert.equal(summary.provisioned, 1);
        assert.deepEqual(
          fake.state.passwords.get(accountFor(alexEmail)),
          [],
        );
        shown = await showAccounts(site, INSTANCE_MAIL);
        const healed = shown.accounts.find(
          (row) => row.email === alexEmail,
        );
        assert.deepEqual([healed.status, healed.last_error], [
          "provisioned",
          null,
        ]);
      },
    );

    site.assertNoSecretsLogged();
  },
);

test(
  "losing access to an App ends the app passwords it had let them issue",
  { timeout: 300000 },
  async (t) => {
    const fake = await startFakeApp();
    const preload = await makePreload();
    const site = await installation(t, coordinatorSettings(preload, fake));
    t.after(async () => {
      await new Promise((done) => fake.server.close(done));
      await rm(preload.directory, { recursive: true, force: true });
    });
    const owner = site.sql("SELECT id FROM user ORDER BY createdAt, id")[0];
    for (const [id, slug] of [
      [INSTANCE_MAIL, "cinst-mail"],
      [INSTANCE_PLAIN, "cinst-plain"],
    ])
      seedInstance(site, { id, slug, ownerId: owner.id, route: true });
    // Only the Mail Instance provisions accounts; the plain one must never be
    // dialled by an access change.
    await setIdentity(site, INSTANCE_MAIL, [
      "--auto-account",
      "email",
      "--provision-path",
      "/__ato/accounts",
    ]);
    const ownerAccount = "owner-account";
    const ownerLink = await site.cli([
      "link-app-account",
      INSTANCE_MAIL,
      "--user",
      site.email,
      "--account",
      ownerAccount,
    ]);
    assert.equal(ownerLink.status, 0, ownerLink.stderr);

    const aliceEmail = "alice@" + MAIL_DOMAIN;
    const bobEmail = "bob@other.example.invalid";
    const carolEmail = "carol@" + MAIL_DOMAIN;
    const daveEmail = "dave@" + MAIL_DOMAIN;
    for (const email of [aliceEmail, bobEmail, carolEmail, daveEmail])
      await createUser(site, email);

    // The App's own store: a password exists only there (the Coordinator never
    // keeps the secret), so seeding it is what "this person has an app
    // password" means for the fake.
    const seedPassword = (account) =>
      fake.state.passwords.set(account, [
        {
          id: "app-password-" + account,
          description: "Phone IMAP",
          created_at: new Date().toISOString(),
          expires_at: null,
          secret: "fake-secret-" + randomBytes(18).toString("hex"),
        },
      ]);
    const passwordsFor = (account) => fake.state.passwords.get(account) ?? [];
    const revokeRequests = (account) =>
      fake.state.requests.filter(
        (request) =>
          request.method === "DELETE" &&
          request.path === appPasswordsPath(account),
      );
    const json = async (args) => {
      const result = await site.cli(args);
      assert.equal(result.status, 0, result.stderr);
      return JSON.parse(result.stdout);
    };
    let mailOrg = null;

    await t.test(
      "removing a direct member ends their app passwords",
      async () => {
        await addAppMember(site, INSTANCE_MAIL, aliceEmail);
        seedPassword(accountFor(aliceEmail));
        const removed = await json([
          "remove-app-member",
          INSTANCE_MAIL,
          "--user",
          aliceEmail,
        ]);
        assert.deepEqual(
          removed.app_passwords.revoked.map((entry) => [
            entry.instance_id,
            entry.email,
            entry.account,
          ]),
          [[INSTANCE_MAIL, aliceEmail, accountFor(aliceEmail)]],
        );
        assert.deepEqual(removed.app_passwords.pending, []);
        assert.deepEqual(passwordsFor(accountFor(aliceEmail)), []);
        // Only the protocol credential ends: the App keeps the account itself,
        // so regaining access starts from new passwords rather than old ones.
        assert.equal(fake.state.accounts.has(accountFor(aliceEmail)), true);
        const sent = revokeRequests(accountFor(aliceEmail));
        assert.equal(sent.length, 1);
        assert.equal(sent[0].headers["x-ato-account"], accountFor(aliceEmail));
      },
    );

    await t.test(
      "leaving the organization ends the app passwords the shared App issued",
      async () => {
        mailOrg = await json(["create-org", "Mail Team"]);
        assert.ok(mailOrg.organization_id);
        await json([
          "add-org-member",
          mailOrg.organization_id,
          "--user",
          bobEmail,
        ]);
        const shared = await json([
          "share-app-with-org",
          INSTANCE_MAIL,
          mailOrg.organization_id,
        ]);
        assert.equal(shared.organization_id, mailOrg.organization_id);
        // The organization's owner is a member too, and stays able to use its
        // own App; only the person who leaves loses the route.
        await json([
          "add-org-member",
          mailOrg.organization_id,
          "--user",
          site.email,
        ]);
        seedPassword(accountFor(bobEmail));
        const removed = await json([
          "remove-org-member",
          mailOrg.organization_id,
          "--user",
          bobEmail,
        ]);
        assert.deepEqual(
          removed.app_passwords.revoked.map((entry) => entry.email),
          [bobEmail],
        );
        assert.deepEqual(removed.app_passwords.pending, []);
        assert.deepEqual(passwordsFor(accountFor(bobEmail)), []);
        assert.equal(revokeRequests(accountFor(bobEmail)).length, 1);
      },
    );

    await t.test(
      "a person who is also a direct member keeps their passwords when the organization route goes",
      async () => {
        await addAppMember(site, INSTANCE_MAIL, carolEmail);
        await json([
          "add-org-member",
          mailOrg.organization_id,
          "--user",
          carolEmail,
        ]);
        seedPassword(accountFor(carolEmail));
        const removed = await json([
          "remove-org-member",
          mailOrg.organization_id,
          "--user",
          carolEmail,
        ]);
        // The direct membership still admits them: nothing ends and the output
        // has nothing extra to say.
        assert.equal("app_passwords" in removed, false);
        assert.equal(revokeRequests(accountFor(carolEmail)).length, 0);
        assert.equal(passwordsFor(accountFor(carolEmail)).length, 1);
      },
    );

    await t.test(
      "removing the direct route keeps the passwords while the organization still admits them",
      async () => {
        // The other direction of the same rule: carol is still a member of the
        // share's organization, so dropping her direct membership is not a
        // loss either.
        await json([
          "add-org-member",
          mailOrg.organization_id,
          "--user",
          carolEmail,
        ]);
        seedPassword(accountFor(carolEmail));
        const removed = await json([
          "remove-app-member",
          INSTANCE_MAIL,
          "--user",
          carolEmail,
        ]);
        assert.equal("app_passwords" in removed, false);
        assert.equal(revokeRequests(accountFor(carolEmail)).length, 0);
        assert.equal(passwordsFor(accountFor(carolEmail)).length, 1);
      },
    );

    await t.test(
      "unsharing ends the passwords of the organization's members but never the owner's or a direct member's",
      async () => {
        // Put the two people the share was their only route back, and make
        // carol a direct member again, then seed passwords for everyone the
        // unshare could possibly affect.
        await json([
          "add-org-member",
          mailOrg.organization_id,
          "--user",
          bobEmail,
        ]);
        await addAppMember(site, INSTANCE_MAIL, carolEmail);
        seedPassword(accountFor(bobEmail));
        seedPassword(accountFor(carolEmail));
        seedPassword(ownerAccount);
        const unshared = await json([
          "unshare-app-with-org",
          INSTANCE_MAIL,
          mailOrg.organization_id,
        ]);
        assert.equal(unshared.shared, false);
        assert.deepEqual(
          unshared.app_passwords.revoked.map((entry) => entry.email),
          [bobEmail],
        );
        assert.deepEqual(unshared.app_passwords.pending, []);
        assert.deepEqual(passwordsFor(accountFor(bobEmail)), []);
        // The direct member and the owner keep everything: no dial names them.
        assert.equal(passwordsFor(accountFor(carolEmail)).length, 1);
        assert.equal(passwordsFor(ownerAccount).length, 1);
        assert.equal(revokeRequests(accountFor(carolEmail)).length, 0);
        assert.equal(revokeRequests(ownerAccount).length, 0);
      },
    );

    await t.test(
      "an App that provisions nobody is never dialled",
      async () => {
        await addAppMember(site, INSTANCE_PLAIN, aliceEmail);
        seedPassword(accountFor(aliceEmail));
        const before = fake.state.requests.length;
        const removed = await json([
          "remove-app-member",
          INSTANCE_PLAIN,
          "--user",
          aliceEmail,
        ]);
        assert.equal(fake.state.requests.length, before);
        assert.equal("app_passwords" in removed, false);
        assert.equal(passwordsFor(accountFor(aliceEmail)).length, 1);
      },
    );

    await t.test(
      "an unreachable App leaves the revocation pending and the removal succeeds",
      async () => {
        await addAppMember(site, INSTANCE_MAIL, daveEmail);
        seedPassword(accountFor(daveEmail));
        setRouteStatus(site, INSTANCE_MAIL, "detached");
        const removed = await json([
          "remove-app-member",
          INSTANCE_MAIL,
          "--user",
          daveEmail,
        ]);
        assert.deepEqual(
          removed.app_passwords.pending.map((entry) => [
            entry.email,
            entry.error,
            entry.last_error,
          ]),
          [[daveEmail, "app_not_running", "revoke:app_not_running"]],
        );
        assert.deepEqual(removed.app_passwords.revoked, []);
        // The App still holds the password, so the record has to keep the
        // retry; the removal itself already went through.
        assert.equal(passwordsFor(accountFor(daveEmail)).length, 1);
        assert.equal(
          site.sql(
            "SELECT count(*) AS n FROM compute_instance_members WHERE instance_id=? AND user_id=(SELECT id FROM user WHERE email=?)",
            INSTANCE_MAIL,
            daveEmail,
          )[0].n,
          0,
        );
        let shown = await showAccounts(site, INSTANCE_MAIL);
        let record = shown.accounts.find((row) => row.email === daveEmail);
        assert.deepEqual([record.status, record.last_error], [
          "failed",
          "revoke:app_not_running",
        ]);
        // The App is back; provision-app-accounts is the existing retry for
        // both a pending provision and a pending revocation.
        setRouteStatus(site, INSTANCE_MAIL, "ready");
        const retried = await json(["provision-app-accounts", INSTANCE_MAIL]);
        assert.ok(retried.provisioned >= 1, JSON.stringify(retried));
        assert.deepEqual(passwordsFor(accountFor(daveEmail)), []);
        shown = await showAccounts(site, INSTANCE_MAIL);
        record = shown.accounts.find((row) => row.email === daveEmail);
        assert.deepEqual([record.status, record.last_error], [
          "provisioned",
          null,
        ]);
      },
    );

    await t.test(
      "the administrator API reports the revocation too",
      async () => {
        await site.start();
        await addAppMember(site, INSTANCE_MAIL, daveEmail);
        seedPassword(accountFor(daveEmail));
        const ownerSession = await signIn(site, site.email, site.password);
        const dave = site.sql("SELECT id FROM user WHERE email=?", daveEmail)[0];
        const removed = await site.call(
          "DELETE",
          "/v1/selfhost/admin/apps/" +
            INSTANCE_MAIL +
            "/members/" +
            dave.id,
          undefined,
          { cookie: ownerSession.cookie },
        );
        assert.equal(removed.status, 200, removed.text);
        assert.deepEqual(
          removed.json.app_passwords.revoked.map((entry) => entry.email),
          [daveEmail],
        );
        assert.deepEqual(passwordsFor(accountFor(daveEmail)), []);
      },
    );

    site.assertNoSecretsLogged();
  },
);
