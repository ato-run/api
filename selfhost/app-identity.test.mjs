/**
 * Identity delivery from the self-hosted app gateway, and the host
 * administrator's CLI for it.
 *
 * The gateway is exercised in this process through the largest real part of
 * the path: a real app request (the app-view cookie, the grant join, the
 * Instance lookup, handleAppProxy, the route resolution and the outbound
 * Request builder) with only the final network dial to the Runner replaced by
 * a capture. That dial is the one thing a loopback test cannot reproduce (the
 * ingress must be a bare HTTPS origin), and it is the seam selfhostSurfaces
 * exposes for exactly this purpose. Everything the app would receive is the
 * Request the gateway built.
 *
 * The CLI runs as the real built process against the same installation, so
 * what these tests configure is what the gateway reads.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { buildSelfhost } from "./build.mjs";
import { installation } from "./auth-harness.mjs";

const root = resolve(".");
const coordinatorScript = resolve("dist/selfhost/server.mjs");
const APP_VIEW_COOKIE = "__Host-ato_app_view";
const BASE_HOST = "apps.control.example.invalid";
const INGRESS = "https://runner.example.invalid";
// A second single-slot Runner on the same guest, and an origin no Runner uses.
const SECOND_INGRESS = "https://runner-2.example.invalid:8445";
const UNKNOWN_INGRESS = "https://runner-9.example.invalid:8453";
const INSTANCE_ID = "inst-mail";
const HOST_SLUG = "cinst-mail";

/**
 * The gateway source, bundled on its own so a test can call the app fetch
 * handler directly. The bundle also carries the two database helpers the
 * gateway and the CLI share, and openStorage (whose schema files the build
 * copies next to the bundle).
 */
async function gatewayBundle() {
  await mkdir(join(root, ".tmp"), { recursive: true });
  const directory = await mkdtemp(join(root, ".tmp/identity-"));
  const entry = join(directory, "identity-entry.mjs");
  await writeFile(
    entry,
    [
      "export { selfhostSurfaces } from " +
        JSON.stringify(join(root, "selfhost/surfaces.ts")) +
        ";",
      "export { openStorage, localDatabase } from " +
        JSON.stringify(join(root, "selfhost/sqlite.mjs")) +
        ";",
      "export { readAppIdentityConfig, resolveAppAccount } from " +
        JSON.stringify(join(root, "selfhost/app-identity.ts")) +
        ";",
    ].join("\n"),
  );
  const output = join(directory, "bundle");
  await buildSelfhost({
    entryPoint: entry,
    outputDir: output,
    metafilePath: undefined,
  });
  const bundle = await import(pathToFileURL(join(output, "identity-entry.mjs")).href);
  return { bundle, directory };
}

/** One real CLI process against the installation the harness created. */
function cli(site, args) {
  return new Promise((accept, reject) => {
    const child = spawn(process.execPath, [coordinatorScript, ...args], {
      env: site.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const result = { stdout: "", stderr: "" };
    child.stdout.on("data", (data) => (result.stdout += data));
    child.stderr.on("data", (data) => (result.stderr += data));
    child.once("error", reject);
    child.once("close", (status) => accept({ ...result, status }));
  });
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
  assert.equal(lines.length, 1, "expected one line: " + JSON.stringify(result.stderr));
}

/**
 * One owner and one process-backed Instance, written as the Coordinator would
 * have written them, plus the short-lived app-view grant the Open exchange
 * normally issues.
 */
function seedGateway(site, bundle) {
  const { db, controlSecret } = bundle.openStorage(site.env.ATO_DATA_DIR);
  const ownerId = db.prepare("SELECT id FROM user").get().id;
  const now = Date.now();
  db.prepare(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload','Mail')",
  ).run("app-mail", ownerId);
  db.prepare(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)",
  ).run("schema-mail", "app-mail", "revision-mail", "materialization-mail");
  db.prepare(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)",
  ).run(INSTANCE_ID, ownerId, "app-mail", "schema-mail", HOST_SLUG);
  db.prepare(
    "INSERT INTO instance_endpoints(id,compute_instance_id,export_name) VALUES(?,?,?)",
  ).run("endpoint-mail", INSTANCE_ID, "http");
  db.prepare(
    "INSERT INTO runtime_routes(id,instance_endpoint_id,run_id,runner_id,lease_id,local_endpoint,generation,status) VALUES(?,?,?,?,?,?,?,?)",
  ).run("route-mail", "endpoint-mail", "run-mail", "runner-mail", "lease-mail", INGRESS, 1, "ready");
  db.prepare(
    "INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES(?,?,?,?,?,?)",
  ).run("session-mail", now + 3_600_000, "token-mail", now, now, ownerId);
  const cookie = randomBytes(32).toString("base64url");
  db.prepare(
    "INSERT INTO selfhost_surface_grants(ticket_hash,cookie_hash,instance_id,session_id,ticket_expires,expires) VALUES(?,?,?,?,?,?)",
  ).run(
    "ticket-mail",
    createHash("sha256").update(cookie).digest("hex"),
    INSTANCE_ID,
    "session-mail",
    now + 60_000,
    now + 3_600_000,
  );
  return { db, controlSecret, cookie, ownerId };
}

test(
  "the app gateway delivers the verified account the administrator linked",
  { timeout: 300000 },
  async (t) => {
    const site = await installation(t);
    const { bundle, directory } = await gatewayBundle();
    const { db, controlSecret, cookie, ownerId } = seedGateway(site, bundle);
    const env = {
      APP_ENV: "selfhost",
      DB: bundle.localDatabase(db),
      PUBLIC_API_ORIGIN: site.origin,
      PUBLIC_APP_ORIGIN: site.origin,
      AUTH_COOKIE_PREFIX: site.cookiePrefix,
      ALLOWED_ORIGINS: site.origin,
      TRUSTED_APP_ORIGINS: site.origin,
      BETTER_AUTH_SECRET: "selfhost-app-identity-test-secret-0123456789",
      RUN_CONTROL_SESSION_ROOT_SECRET: controlSecret,
      APP_PROXY_BASE_HOST: BASE_HOST,
      RUNNER_OWNER_CONTROLS_ENABLED: "true",
    };
    // What the app receives instead of calling the real Runner.
    const captured = [];
    const surfaces = bundle.selfhostSurfaces(
      env,
      BASE_HOST,
      [INGRESS, SECOND_INGRESS],
      async (outbound) => {
        captured.push(outbound);
        return new Response("upstream", {
          status: 200,
          headers: { "content-type": "text/plain" },
        });
      },
    );
    /** One page load of the Instance, carrying the app-view cookie. */
    async function appRequest(headers = {}) {
      captured.length = 0;
      const request = new Request(
        "https://" + HOST_SLUG + "." + BASE_HOST + "/inbox",
        { headers: Object.assign({ cookie: APP_VIEW_COOKIE + "=" + cookie }, headers) },
      );
      const response = await surfaces.fetch(request, {
        waitUntil: (promise) => promise.catch(() => {}),
      });
      return { response, outbound: captured[0] ?? null };
    }
    const run = (args) => cli(site, args);
    try {
      await t.test(
        "with no settings at all, forged identity headers are removed",
        async () => {
          const { response, outbound } = await appRequest({
            "x-ato-account": "someone-else",
            "x-ato-email": "someone@else.invalid",
            "remote-user": "admin",
            "x-webauth-user": "admin",
            "x-forwarded-user": "admin",
            "x-auth-request-email": "forged@example.invalid",
          });
          assert.equal(response.status, 200);
          assert.ok(outbound, "the gateway never reached the upstream");
          assert.equal(
            outbound.headers.get("host"),
            new URL(INGRESS).host,
            "the outbound request still goes to the Runner ingress",
          );
          for (const name of [
            "x-ato-account",
            "x-ato-email",
            "remote-user",
            "x-webauth-user",
            "x-forwarded-user",
            "x-auth-request-email",
          ])
            assert.equal(outbound.headers.get(name), null, name);
        },
      );

      await t.test(
        "mode none removes even the header names the administrator configured",
        async () => {
          const set = await run([
            "set-app-identity",
            INSTANCE_ID,
            "--mode",
            "none",
            "--account-header",
            "X-WEBAUTH-USER",
            "--email-header",
            "X-WEBAUTH-EMAIL",
          ]);
          assert.equal(set.status, 0, set.stderr);
          const { outbound } = await appRequest({
            "x-webauth-user": "admin",
            "x-webauth-email": "forged@example.invalid",
          });
          assert.equal(outbound.headers.get("x-webauth-user"), null);
          assert.equal(outbound.headers.get("x-webauth-email"), null);
          assert.equal(outbound.headers.get("x-ato-account"), null);
        },
      );

      await t.test(
        "a linked account reaches the app under the default headers",
        async () => {
          const set = await run([
            "set-app-identity",
            INSTANCE_ID,
            "--mode",
            "headers",
            "--account-header",
            "X-Ato-Account",
            "--email-header",
            "X-Ato-Email",
            "--auto-account",
            "none",
          ]);
          assert.equal(set.status, 0, set.stderr);
          const link = await run([
            "link-app-account",
            INSTANCE_ID,
            "--user",
            site.email,
            "--account",
            "owner-account",
          ]);
          assert.equal(link.status, 0, link.stderr);
          const { response, outbound } = await appRequest({
            "x-ato-account": "someone-else",
            "remote-user": "admin",
          });
          assert.equal(response.status, 200);
          assert.equal(outbound.headers.get("x-ato-account"), "owner-account");
          assert.equal(outbound.headers.get("x-ato-email"), site.email);
          assert.equal(outbound.headers.get("remote-user"), null);
        },
      );

      await t.test(
        "custom header names carry the verified values instead",
        async () => {
          const set = await run([
            "set-app-identity",
            INSTANCE_ID,
            "--mode",
            "headers",
            "--account-header",
            "X-WEBAUTH-USER",
            "--email-header",
            "X-WEBAUTH-EMAIL",
            "--auto-account",
            "none",
          ]);
          assert.equal(set.status, 0, set.stderr);
          const { outbound } = await appRequest({
            "x-webauth-user": "forged-user",
            "x-webauth-email": "forged@example.invalid",
            "x-ato-account": "forged-account",
            "x-ato-email": "forged@example.invalid",
          });
          assert.equal(outbound.headers.get("x-webauth-user"), "owner-account");
          assert.equal(outbound.headers.get("x-webauth-email"), site.email);
          assert.equal(outbound.headers.get("x-ato-account"), null);
          assert.equal(outbound.headers.get("x-ato-email"), null);
        },
      );

      await t.test(
        "with automatic linking off, an unlinked person gets no identity",
        async () => {
          const set = await run([
            "set-app-identity",
            INSTANCE_ID,
            "--mode",
            "headers",
            "--auto-account",
            "none",
          ]);
          assert.equal(set.status, 0, set.stderr);
          const unlink = await run([
            "unlink-app-account",
            INSTANCE_ID,
            "--user",
            site.email,
          ]);
          assert.equal(unlink.status, 0, unlink.stderr);
          const { outbound } = await appRequest();
          assert.equal(outbound.headers.get("x-webauth-user"), null);
          assert.equal(outbound.headers.get("x-webauth-email"), null);
        },
      );

      await t.test(
        "email_local links an account automatically and reuses it",
        async () => {
          const set = await run([
            "set-app-identity",
            INSTANCE_ID,
            "--mode",
            "headers",
            "--account-header",
            "X-Ato-Account",
            "--email-header",
            "X-Ato-Email",
            "--auto-account",
            "email_local",
          ]);
          assert.equal(set.status, 0, set.stderr);
          const first = await appRequest();
          assert.equal(first.outbound.headers.get("x-ato-account"), "owner");
          assert.equal(first.outbound.headers.get("x-ato-email"), site.email);
          const [linked] = site.sql(
            "SELECT account, source FROM selfhost_app_accounts WHERE instance_id=? AND user_id=?",
            INSTANCE_ID,
            ownerId,
          );
          assert.deepEqual({ ...linked }, { account: "owner", source: "auto" });
          // A second request reuses the stored link; it does not derive again.
          const second = await appRequest();
          assert.equal(second.outbound.headers.get("x-ato-account"), "owner");
          assert.equal(
            site.sql(
              "SELECT count(*) AS n FROM selfhost_app_accounts WHERE instance_id=?",
              INSTANCE_ID,
            )[0].n,
            1,
          );
        },
      );

      await t.test(
        "a second person whose local part collides gets -2",
        async () => {
          // This person is not a member of the Instance, so the gateway's
          // admission never lets them reach the app; the resolution function
          // it would call is exercised directly instead, on the same database
          // and configuration. (App members are driven end to end in
          // selfhost/app-members.test.mjs.)
          site.sql(
            "INSERT INTO user (id,name,email,emailVerified) VALUES ('member','Member','owner@other.invalid',1) RETURNING id",
          );
          const config = await bundle.readAppIdentityConfig(env.DB, INSTANCE_ID);
          assert.equal(config.mode, "headers");
          assert.equal(config.autoAccount, "email_local");
          const resolved = await bundle.resolveAppAccount(env.DB, {
            instanceId: INSTANCE_ID,
            userId: "member",
            email: "owner@other.invalid",
            config,
          });
          assert.deepEqual(resolved, {
            account: "owner-2",
            email: "owner@other.invalid",
          });
          const [linked] = site.sql(
            "SELECT account, source FROM selfhost_app_accounts WHERE instance_id=? AND user_id='member'",
            INSTANCE_ID,
          );
          assert.deepEqual({ ...linked }, { account: "owner-2", source: "auto" });
        },
      );

      await t.test("unlinking ends delivery on the next request", async () => {
        const set = await run([
          "set-app-identity",
          INSTANCE_ID,
          "--mode",
          "headers",
          "--auto-account",
          "none",
        ]);
        assert.equal(set.status, 0, set.stderr);
        const unlink = await run([
          "unlink-app-account",
          INSTANCE_ID,
          "--user",
          site.email,
        ]);
        assert.equal(unlink.status, 0, unlink.stderr);
        const { outbound } = await appRequest();
        assert.equal(outbound.headers.get("x-ato-account"), null);
        assert.equal(outbound.headers.get("x-ato-email"), null);
        assert.equal(
          site.sql(
            "SELECT count(*) AS n FROM selfhost_app_accounts WHERE instance_id=? AND user_id=?",
            INSTANCE_ID,
            ownerId,
          )[0].n,
          0,
        );
      });
      await t.test(
        "an app on a second Runner origin is dialled through that origin",
        async () => {
          site.sql(
            "UPDATE runtime_routes SET local_endpoint=? WHERE id='route-mail'",
            SECOND_INGRESS,
          );
          const { response, outbound } = await appRequest();
          assert.equal(response.status, 200);
          assert.ok(outbound, "the gateway never reached the second Runner origin");
          assert.equal(new URL(outbound.url).origin, SECOND_INGRESS);
          assert.equal(
            outbound.headers.get("host"),
            new URL(SECOND_INGRESS).host,
          );
        },
      );

      await t.test(
        "an app on an origin outside the set is refused without a dial",
        async () => {
          site.sql(
            "UPDATE runtime_routes SET local_endpoint=? WHERE id='route-mail'",
            UNKNOWN_INGRESS,
          );
          const { response, outbound } = await appRequest();
          assert.equal(response.status, 503);
          assert.equal(outbound, null);
        },
      );
    } finally {
      db.close();
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  "the host administrator configures identity delivery from the CLI",
  { timeout: 180000 },
  async (t) => {
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    const [owner] = site.sql("SELECT id FROM user ORDER BY createdAt, id");
    site.sql(
      "INSERT INTO computes (id, owner_user_id, origin_kind, display_name) VALUES (?, ?, 'local_upload', ?) RETURNING id",
      "app-mail",
      owner.id,
      "Mail",
    );
    site.sql(
      "INSERT INTO compute_schemas (id, compute_id, capsule_revision_id, static_materialization_id) VALUES (?, ?, ?, ?) RETURNING id",
      "schema-mail",
      "app-mail",
      "revision-mail",
      "materialization-mail",
    );
    site.sql(
      "INSERT INTO compute_instances (id, owner_user_id, compute_id, current_schema_id, host_slug) VALUES (?, ?, ?, ?, ?) RETURNING id",
      INSTANCE_ID,
      owner.id,
      "app-mail",
      "schema-mail",
      HOST_SLUG,
    );
    site.sql(
      "INSERT INTO user (id, name, email, emailVerified) VALUES ('member', 'Member', 'member@example.invalid', 1) RETURNING id",
    );
    const run = (args) => site.cli(args);

    await t.test("show-app-identity prints the defaults with no row", async () => {
      const shown = await run(["show-app-identity", INSTANCE_ID]);
      assert.equal(shown.status, 0, shown.stderr);
      assert.deepEqual(JSON.parse(shown.stdout), {
        instance_id: INSTANCE_ID,
        mode: "none",
        account_header: "X-Ato-Account",
        email_header: "X-Ato-Email",
        auto_account: "none",
        provision_path: null,
        auto_domain: null,
        accounts: [],
      });
    });

    await t.test("set-app-identity stores the settings and show reads them", async () => {
      const set = await run([
        "set-app-identity",
        INSTANCE_ID,
        "--mode",
        "headers",
        "--account-header",
        "X-WEBAUTH-USER",
        "--email-header",
        "X-WEBAUTH-EMAIL",
        "--auto-account",
        "email_local",
      ]);
      assert.equal(set.status, 0, set.stderr);
      const described = JSON.parse(set.stdout);
      assert.equal(described.mode, "headers");
      assert.equal(described.account_header, "X-WEBAUTH-USER");
      assert.equal(described.email_header, "X-WEBAUTH-EMAIL");
      assert.equal(described.auto_account, "email_local");
      assert.equal(described.provision_path, null);
      assert.equal(described.auto_domain, null);
      assert.deepEqual(described.accounts, []);
      assert.deepEqual(
        { ...site.sql(
          "SELECT mode, account_header, email_header, auto_account FROM selfhost_app_identity WHERE instance_id=?",
          INSTANCE_ID,
        )[0] },
        {
          mode: "headers",
          account_header: "X-WEBAUTH-USER",
          email_header: "X-WEBAUTH-EMAIL",
          auto_account: "email_local",
        },
      );
      const shown = await run(["show-app-identity", INSTANCE_ID]);
      assert.deepEqual(JSON.parse(shown.stdout), described);
      // Omitting an option keeps the stored value; --no-email-header clears it.
      const cleared = await run([
        "set-app-identity",
        INSTANCE_ID,
        "--mode",
        "none",
        "--no-email-header",
      ]);
      assert.equal(cleared.status, 0, cleared.stderr);
      assert.deepEqual(
        JSON.parse(cleared.stdout),
        {
          instance_id: INSTANCE_ID,
          mode: "none",
          account_header: "X-WEBAUTH-USER",
          email_header: null,
          auto_account: "email_local",
          provision_path: null,
          auto_domain: null,
          accounts: [],
        },
      );
    });

    await t.test("every refusal is one line and changes nothing", async () => {
      const refusals = [
        [["show-app-identity", "inst-nowhere"], /No Instance inst-nowhere/],
        [["set-app-identity", "inst-nowhere", "--mode", "headers"], /No Instance inst-nowhere/],
        [["link-app-account", "inst-nowhere", "--user", site.email, "--account", "x"], /No Instance inst-nowhere/],
        [["unlink-app-account", "inst-nowhere", "--user", site.email], /No Instance inst-nowhere/],
        [["set-app-identity", INSTANCE_ID], /--mode is required/],
        [["set-app-identity", INSTANCE_ID, "--mode", "sometimes"], /--mode must be none or headers/],
        [["set-app-identity", INSTANCE_ID, "--mode"], /Missing value after --mode/],
        [["set-app-identity", INSTANCE_ID, "--colour", "blue"], /Unknown option --colour/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--account-header", "Bad Header"], /not a valid HTTP header name/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--account-header", "Host"], /reserved by the HTTP message/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--account-header", "Sec-Fetch-Mode"], /browser-controlled Sec-/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--account-header", "X-Ato-Lease-Token"], /reserved by Ato/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--account-header", "X-Identity", "--email-header", "x-identity"], /must differ/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--email-header", "X-Identity", "--no-email-header"], /not both/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--auto-account", "sometimes"], /--auto-account must be/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--provision-path", "/accounts"], /must start with "\/__ato\/"/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--provision-path", "/__ato/../etc"], /may not contain/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--provision-path", "/__ato/accounts", "--no-provision-path"], /either --provision-path or --no-provision-path/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--auto-domain", "not a domain"], /must be a DNS name/],
        [["set-app-identity", INSTANCE_ID, "--mode", "headers", "--auto-domain", "mail.example.invalid", "--no-auto-domain"], /either --auto-domain or --no-auto-domain/],
        [["link-app-account", INSTANCE_ID], /--user and --account are required/],
        [["link-app-account", INSTANCE_ID, "--user", "nobody@example.invalid", "--account", "x"], /No user has that email address/],
        [["link-app-account", INSTANCE_ID, "--user", site.email, "--account", "bad account"], /printable ASCII/],
        [["unlink-app-account", INSTANCE_ID, "--user", site.email], /no account link/],
      ];
      for (const [args, pattern] of refusals) {
        const refused = await run(args);
        assertRefused(refused, pattern);
      }
      assert.equal(
        site.sql(
          "SELECT count(*) AS n FROM selfhost_app_accounts WHERE instance_id=?",
          INSTANCE_ID,
        )[0].n,
        0,
      );
    });

    await t.test("link-app-account records an administrator's link", async () => {
      const linked = await run([
        "link-app-account",
        INSTANCE_ID,
        "--user",
        site.email,
        "--account",
        "owner-account",
      ]);
      assert.equal(linked.status, 0, linked.stderr);
      const recorded = JSON.parse(linked.stdout);
      assert.equal(recorded.instance_id, INSTANCE_ID);
      assert.equal(recorded.email, site.email);
      assert.equal(recorded.account, "owner-account");
      assert.equal(recorded.source, "admin");
      assert.equal(typeof recorded.created_at, "number");
      const shown = JSON.parse((await run(["show-app-identity", INSTANCE_ID])).stdout);
      assert.deepEqual(
        shown.accounts.map((account) => [account.email, account.account, account.source]),
        [[site.email, "owner-account", "admin"]],
      );
      // Neither a second account for the same person nor the same account for
      // somebody else is silently allowed.
      assertRefused(
        await run([
          "link-app-account",
          INSTANCE_ID,
          "--user",
          site.email,
          "--account",
          "second-account",
        ]),
        /already has the account owner-account/,
      );
    });

    await t.test("unlink-app-account removes a link and refuses a missing one", async () => {
      const unlinked = await run([
        "unlink-app-account",
        INSTANCE_ID,
        "--user",
        site.email,
      ]);
      assert.equal(unlinked.status, 0, unlinked.stderr);
      assert.deepEqual(JSON.parse(unlinked.stdout), {
        instance_id: INSTANCE_ID,
        email: site.email,
      });
      assert.deepEqual(
        JSON.parse((await run(["show-app-identity", INSTANCE_ID])).stdout).accounts,
        [],
      );
      assertRefused(
        await run(["unlink-app-account", INSTANCE_ID, "--user", site.email]),
        /no account link/,
      );
    });

    await t.test("an account already held by another user is refused", async () => {
      const memberLink = await run([
        "link-app-account",
        INSTANCE_ID,
        "--user",
        "member@example.invalid",
        "--account",
        "shared-account",
      ]);
      assert.equal(memberLink.status, 0, memberLink.stderr);
      assertRefused(
        await run([
          "link-app-account",
          INSTANCE_ID,
          "--user",
          site.email,
          "--account",
          "shared-account",
        ]),
        /already linked to another user/,
      );
      const ownerLink = await run([
        "link-app-account",
        INSTANCE_ID,
        "--user",
        site.email,
        "--account",
        "owner-account",
      ]);
      assert.equal(ownerLink.status, 0, ownerLink.stderr);
      const shown = JSON.parse((await run(["show-app-identity", INSTANCE_ID])).stdout);
      assert.deepEqual(
        shown.accounts.map((account) => [account.email, account.account, account.source]),
        [
          ["member@example.invalid", "shared-account", "admin"],
          [site.email, "owner-account", "admin"],
        ],
      );
      // The users this Instance links are real Better Auth users.
      assert.deepEqual(
        site.sql(
          "SELECT u.email FROM selfhost_app_accounts a JOIN user u ON u.id=a.user_id WHERE a.instance_id=? ORDER BY u.email",
          INSTANCE_ID,
        ).map((row) => row.email),
        ["member@example.invalid", site.email],
      );
    });

    // No command may have leaked a session or a secret into its output.
    site.assertNoSecretsLogged();
  },
);
