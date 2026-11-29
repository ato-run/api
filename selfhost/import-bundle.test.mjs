/**
 * The host administrator installs a validated bundle as its owner's App.
 *
 * `import-bundle OWNER_EMAIL BUNDLE_ID` runs the SAME import handler the
 * owner's `POST /v1/capsule-bundles/:bundleId/import-app` route serves, in
 * the CLI process, with the operator naming the owner instead of a session. It
 * waits for the import to reach a terminal state and prints the Instance, its
 * status and the URL the App is served on. These tests drive the real CLI
 * against a real Coordinator and then read the result back over HTTP as the
 * owner: the App must be in the owner's Library and served by the Coordinator.
 *
 * The fixture is the shape the hosted validator stores for a validated static
 * bundle - a ready `capsule_bundles` row carrying its validator report, a
 * ready `capsule_static_web_materializations` row and the manifest and blob in
 * the installation's `STATIC_ARTIFACTS` bucket - the same fixture the static
 * App test uses, because a real Rust validation run is not part of this test.
 */
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { request as httpRequest } from "node:http";
import test from "node:test";
import { build } from "esbuild";

import { installation } from "./auth-harness.mjs";
import { fileBucket } from "./files.mjs";

const root = resolve(".");
const APP_VIEW_COOKIE = "__Host-ato_app_view";
const OTHER_EMAIL = "other@example.invalid";
const ENTRY_HTML =
  "<!doctype html><html><head><title>Weather Board</title></head>" +
  '<body><div id="root">host imported</div></body></html>';
// A Binding value the operator types on stdin. It must never reach a log, the
// event record or a printed line.
const SECRET = "sk-weather-" + randomBytes(18).toString("hex");

const sha256 = (text) =>
  "sha256:" + createHash("sha256").update(text).digest("hex");

/** A ULID-shaped bundle id: `bnd_` plus 26 Crockford base32 characters. */
const bundleId = (suffix) => "bnd_01K" + suffix.padStart(23, "0");

/** The production static-web contract functions, bundled for this test. */
async function contractModule() {
  await mkdir(join(root, ".tmp"), { recursive: true });
  const directory = await mkdtemp(join(root, ".tmp/import-bundle-contract-"));
  const entry = join(directory, "entry.mjs");
  await writeFile(
    entry,
    "export { canonicalJson, manifestR2Key, blobR2Key, sha256Digest, " +
      "STATIC_WEB_FRAME_ANCESTORS } from " +
      JSON.stringify(join(root, "src/services/static_web/contract.ts")) +
      ";",
  );
  const output = join(directory, "bundle");
  await build({
    absWorkingDir: root,
    entryPoints: [entry],
    outdir: output,
    outExtension: { ".js": ".mjs" },
    format: "esm",
    platform: "node",
    target: "node22",
    bundle: true,
    logLevel: "silent",
  });
  return import(pathToFileURL(join(output, "entry.mjs")).href);
}

/** One request against the Coordinator's loopback listener. */
function request(site, path, { method = "GET", headers = {}, body } = {}) {
  return new Promise((accept, reject) => {
    const req = httpRequest(
      "http://127.0.0.1:" + site.port + path,
      { method, headers },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () =>
          accept({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

/** A cookie pair from one Set-Cookie header list. */
function cookiePair(response, name) {
  const lines = response.headers["set-cookie"] ?? [];
  const line = lines.find((value) => value.startsWith(name + "="));
  assert.ok(line, "expected a " + name + " cookie");
  return line.split(";")[0];
}

/** The one line a refused CLI command must print, without a stack trace.
 *  Node's SQLite experimental warning is process noise, not the refusal. */
function refusal(stderr) {
  const lines = stderr
    .trim()
    .split("\n")
    .filter(
      (line) =>
        line &&
        !line.includes("ExperimentalWarning") &&
        !line.startsWith("(Use `node --trace-warnings"),
    );
  assert.equal(lines.length, 1, stderr);
  return lines[0];
}

test(
  "the host administrator installs a validated bundle as the owner's app",
  { timeout: 300000 },
  async (t) => {
    const site = await installation(t);
    const otherPassword = randomBytes(24).toString("hex");
    site.secrets.add(otherPassword);
    const createdOther = await site.cli(
      ["create-user", OTHER_EMAIL],
      otherPassword + "\n",
    );
    assert.equal(createdOther.status, 0, createdOther.stderr);

    // This handle seeds rows the upload/validation pipeline would have written.
    const db = {
      prepare: (statement) => ({
        run: (...args) => site.sql(statement, ...args),
        all: (...args) => site.sql(statement, ...args),
        get: (...args) => site.sql(statement, ...args)[0],
      }),
    };
    const owner = site.sql("SELECT id FROM user WHERE email=?", site.email)[0];
    const other = site.sql("SELECT id FROM user WHERE email=?", OTHER_EMAIL)[0];
    assert.ok(owner && other);

    const contract = await contractModule();
    const staticBucket = fileBucket(join(site.env.ATO_DATA_DIR, "static"));

    const STATIC_BUNDLE = bundleId("11");
    const OTHER_BUNDLE = bundleId("12");
    const UNREADY_BUNDLE = bundleId("13");
    const RUNNER_BUNDLE = bundleId("14");
    assert.equal(STATIC_BUNDLE.length, 30);

    const derivation = sha256("host-import-derivation");
    const materializationId = "portable_" + STATIC_BUNDLE;
    const entryDigest = sha256(ENTRY_HTML);

    // The validated Static Web artifact the Coordinator serves.
    const manifest = {
      schema: "ato.static-web-manifest/v1",
      materialization_id: materializationId,
      entry_path: "index.html",
      routing: { spa_fallback: false },
      files: {
        "index.html": {
          blob: entryDigest,
          size: Buffer.byteLength(ENTRY_HTML),
          media_type: "text/html; charset=utf-8",
        },
      },
      security: {
        connect_src: [],
        frame_ancestors: [...contract.STATIC_WEB_FRAME_ANCESTORS],
      },
    };
    const manifestText = contract.canonicalJson(manifest);
    const manifestDigest = await contract.sha256Digest(manifestText);
    await staticBucket.put(contract.blobR2Key(entryDigest), ENTRY_HTML);
    await staticBucket.put(
      contract.manifestR2Key(manifestDigest),
      manifestText,
      { httpMetadata: { contentType: "application/json" } },
    );

    const BINDING = {
      id: "weather_api_key",
      protocol: "api_key",
      required: true,
      environment: "ATO_BINDING_WEATHER_API_KEY",
    };

    function report({ title, derivationRef, requiredBinding }) {
      return {
        format_version: 4,
        profile: "ato.portable-application/2",
        bundle_sha256: sha256("bundle-" + derivationRef),
        root_contract_ref: sha256("root-" + derivationRef),
        application_ref: sha256("application-" + derivationRef),
        derivation_refs: [derivationRef],
        required_bindings: requiredBinding ? [BINDING] : [],
        title,
        surface: {
          id: "app",
          port: "app.http",
          path: "/",
          entry: "index.html",
          spa_fallback: false,
          artifact_ref: manifestDigest,
        },
        static_derivation_ref: derivationRef,
        artifact: {
          manifest_digest: manifestDigest,
          manifest_base64: Buffer.from(manifestText).toString("base64"),
          files: [
            {
              path: "index.html",
              digest: entryDigest,
              size: Buffer.byteLength(ENTRY_HTML),
              media_type: "text/html; charset=utf-8",
            },
          ],
          file_count: 1,
          total_size: Buffer.byteLength(ENTRY_HTML),
        },
        routes: [
          {
            derivation_ref: derivationRef,
            realization: "static_web",
            runtimes: {},
            argv: [],
            cwd: ".",
            env: {},
            port: "app.http",
            guest_port: null,
          },
        ],
        object_count: 1,
        decoded_size: 1024,
        validation: { status: "valid" },
      };
    }

    function seedBundle({ id, ownerUserId, reportJson, validationStatus }) {
      db.prepare(
        `INSERT INTO capsule_bundles
           (id, owner_user_id, transport_digest, size_bytes, storage_key,
            validation_status, format_version, profile, root_contract_ref,
            application_ref, derivation_refs_json, validator_report_json,
            validated_at, object_count, decoded_size, upload_expires_at)
         VALUES (?1, ?2, ?3, 1, ?4, ?5, 4, 'ato.portable-application/2',
                 ?6, ?7, ?8, ?9, datetime('now'), 1, 1024,
                 datetime('now', '+1 hour'))`,
      ).run(
        id,
        ownerUserId,
        reportJson.bundle_sha256,
        "bundle-" + id,
        validationStatus,
        reportJson.root_contract_ref,
        reportJson.application_ref,
        JSON.stringify(reportJson.derivation_refs),
        JSON.stringify(reportJson),
      );
    }

    const ownerReport = report({
      title: "Weather Board",
      derivationRef: derivation,
      requiredBinding: true,
    });
    seedBundle({
      id: STATIC_BUNDLE,
      ownerUserId: owner.id,
      reportJson: ownerReport,
      validationStatus: "ready",
    });
    db.prepare(
      `INSERT INTO capsule_static_web_materializations
         (id, capsule_id, capsule_revision_id, build_config_revision_id,
          build_attempt_id, target_label, profile, plan_digest,
          producer_contract_version, manifest_digest, manifest_r2_key,
          entry_path, file_count, total_size_bytes, status, ready_at)
       VALUES (?1, ?2, ?3, 'bcr-1', 'bat-1', 'web',
               'ato.portable-application/2', ?4, '1', ?5, ?6,
               'index.html', 1, ?7, 'ready', datetime('now'))`,
    ).run(
      materializationId,
      "capsule:" + STATIC_BUNDLE,
      "portable:" + STATIC_BUNDLE,
      sha256("plan-" + STATIC_BUNDLE),
      manifestDigest,
      contract.manifestR2Key(manifestDigest),
      Buffer.byteLength(ENTRY_HTML),
    );

    const otherDerivation = sha256("other-derivation");
    seedBundle({
      id: OTHER_BUNDLE,
      ownerUserId: other.id,
      reportJson: report({
        title: "Somebody Else's App",
        derivationRef: otherDerivation,
        requiredBinding: false,
      }),
      validationStatus: "ready",
    });

    const unreadyDerivation = sha256("unready-derivation");
    seedBundle({
      id: UNREADY_BUNDLE,
      ownerUserId: owner.id,
      reportJson: report({
        title: "Still Validating",
        derivationRef: unreadyDerivation,
        requiredBinding: false,
      }),
      validationStatus: "validating",
    });

    // A dynamic route runs on a Runner. This owner has connected none, so the
    // CLI refuses before an import exists and says what to pass.
    const runnerDerivation = sha256("runner-derivation");
    seedBundle({
      id: RUNNER_BUNDLE,
      ownerUserId: owner.id,
      reportJson: {
        format_version: 4,
        profile: "ato.portable-application/2",
        bundle_sha256: sha256("bundle-" + runnerDerivation),
        root_contract_ref: sha256("root-" + runnerDerivation),
        application_ref: sha256("application-" + runnerDerivation),
        derivation_refs: [runnerDerivation],
        required_bindings: [],
        title: "A Runner App",
        surface: { id: "app", port: "app.http", path: "/" },
        routes: [
          {
            derivation_ref: runnerDerivation,
            realization: "process",
            runtimes: {},
            argv: ["app"],
            cwd: ".",
            env: {},
            port: "app.http",
            guest_port: 8000,
          },
        ],
        workspace: {
          tree_ref: sha256("runner-tree"),
          artifact_digest: sha256("runner-workspace"),
          file_count: 1,
          total_size: 1024,
        },
        object_count: 1,
        decoded_size: 1024,
        validation: { status: "valid" },
      },
      validationStatus: "ready",
    });

    await site.start();

    // ── Install the App for its owner from the CLI ─────────────────────────
    const imported = await site.cli(
      ["import-bundle", site.email, STATIC_BUNDLE, "--bindings-stdin"],
      JSON.stringify({ weather_api_key: SECRET }),
    );
    assert.equal(imported.status, 0, imported.stderr);
    const result = JSON.parse(imported.stdout);
    assert.deepEqual(Object.keys(result), ["instance_id", "status", "route"]);
    assert.equal(result.status, "active");
    assert.match(result.instance_id, /^cinst_/);
    const stored = db
      .prepare(
        "SELECT owner_user_id, status, host_slug, current_schema_id FROM compute_instances WHERE id=?",
      )
      .get(result.instance_id);
    assert.ok(stored, "the CLI created the Instance");
    assert.equal(stored.owner_user_id, owner.id);
    assert.equal(stored.status, "active");
    assert.equal(
      result.route,
      "https://" + stored.host_slug + ".apps." + site.host + "/",
    );

    // The import is the owner's own: the default Derivation is the bundle's
    // first portable route, and a Static Web route is Coordinator-served with
    // no Runner.
    const importRow = db
      .prepare(
        "SELECT selected_derivation_ref, placement_json, binding_config_encrypted FROM portable_application_imports WHERE instance_id=?",
      )
      .get(result.instance_id);
    assert.equal(importRow.selected_derivation_ref, derivation);
    assert.deepEqual(JSON.parse(importRow.placement_json), {
      kind: "managed",
    });
    // The Binding value is sealed, never stored or printed in the clear.
    assert.ok(importRow.binding_config_encrypted);
    assert.ok(!importRow.binding_config_encrypted.includes(SECRET));

    // ── The owner's Library lists it and the Coordinator serves it ────────
    const ownerSignIn = await site.call(
      "POST",
      "/api/auth/sign-in/email",
      { email: site.email, password: site.password },
      { origin: site.origin },
    );
    assert.equal(ownerSignIn.status, 200, ownerSignIn.text);
    const ownerCookie = ownerSignIn.headers["set-cookie"]
      .map((value) => value.split(";")[0])
      .join("; ");
    const library = await site.call("GET", "/v1/compute-instances", undefined, {
      cookie: ownerCookie,
    });
    assert.equal(library.status, 200, library.text);
    const listed = library.json.instances.find(
      (entry) => entry.instance_id === result.instance_id,
    );
    assert.ok(listed, "the App the CLI installed is in the owner's Library");
    assert.equal(listed.role, "owner");

    const appHost = stored.host_slug + ".apps." + site.host;
    const opened = await site.call(
      "POST",
      "/v1/selfhost/surfaces/" + result.instance_id + "/open",
      undefined,
      { cookie: ownerCookie },
    );
    assert.equal(opened.status, 200, opened.text);
    const ticket = opened.text.match(
      /name=ticket value="([A-Za-z0-9_-]{43})"/,
    )[1];
    const exchanged = await request(site, "/__ato/selfhost/open", {
      method: "POST",
      headers: {
        host: appHost,
        origin: site.origin,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: "ticket=" + ticket,
    });
    assert.equal(exchanged.status, 303, exchanged.body);
    const appView = cookiePair(exchanged, APP_VIEW_COOKIE);
    const entry = await request(site, "/", {
      headers: { host: appHost, cookie: appView, accept: "text/html" },
    });
    assert.equal(entry.status, 200, entry.body);
    assert.equal(entry.headers["x-ato-app-proxy"], "routed");
    assert.match(entry.body, /host imported/);

    // ── Refusals: another owner's bundle, and a bundle that is not ready ──
    const before = db
      .prepare(
        "SELECT count(*) AS n FROM compute_instances WHERE owner_user_id=?",
      )
      .get(owner.id).n;
    const otherBundle = await site.cli([
      "import-bundle",
      site.email,
      OTHER_BUNDLE,
    ]);
    assert.equal(otherBundle.status, 1);
    assert.equal(otherBundle.stdout, "");
    assert.match(refusal(otherBundle.stderr), /belongs to another account/);
    const unready = await site.cli([
      "import-bundle",
      site.email,
      UNREADY_BUNDLE,
    ]);
    assert.equal(unready.status, 1);
    assert.equal(unready.stdout, "");
    assert.match(refusal(unready.stderr), /not ready for import/);
    const noRunner = await site.cli([
      "import-bundle",
      site.email,
      RUNNER_BUNDLE,
    ]);
    assert.equal(noRunner.status, 1);
    assert.equal(noRunner.stdout, "");
    assert.match(refusal(noRunner.stderr), /has none; pass --runner RUNNER_ID/);
    const after = db
      .prepare(
        "SELECT count(*) AS n FROM compute_instances WHERE owner_user_id=?",
      )
      .get(owner.id).n;
    assert.equal(after, before, "a refused import creates nothing");

    // ── The admin event records the install and no secret ─────────────────
    const events = db
      .prepare(
        `SELECT actor_user_id, actor_session_id, action, target_kind,
                target_id, detail_json
           FROM selfhost_admin_events WHERE action='app.import'
          ORDER BY created_at, rowid`,
      )
      .all();
    assert.equal(events.length, 1);
    assert.equal(events[0].actor_user_id, null);
    assert.equal(events[0].actor_session_id, null);
    assert.equal(events[0].target_kind, "instance");
    assert.equal(events[0].target_id, result.instance_id);
    assert.deepEqual(JSON.parse(events[0].detail_json), {
      email: site.email,
      bundle_id: STATIC_BUNDLE,
      instance_id: result.instance_id,
    });
    assert.ok(!events[0].detail_json.includes(SECRET));

    site.secrets.add(SECRET);
    site.assertNoSecretsLogged();
  },
);
