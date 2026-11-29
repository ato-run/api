import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { deflateSync } from "node:zlib";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { request as httpRequest } from "node:http";
import { installation } from "./auth-harness.mjs";

// The host administrator tidies the owner's Library without signing in as the
// owner: take duplicate Apps out of the Library, put one back, set an App's
// icon, clear it, and list what is there. Every one of these calls the SAME
// service the PWA's HTTP routes call; these tests drive the real CLI against a
// real Coordinator and then read the result back over HTTP as the owner.

// ── A minimal PNG encoder, so a valid 512×512 picture is really valid ──────
// The server inspects the actual bytes (format and dimensions), so a magic
// header alone would not do; this writes an honest 8-bit truecolour PNG.
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let value = n;
  for (let bit = 0; bit < 8; bit++)
    value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
  CRC_TABLE[n] = value >>> 0;
}

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length, 0);
  const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body), 0);
  return Buffer.concat([length, body, crc]);
}

function png(width, height, [red, green, blue] = [0x2b, 0x6c, 0xb0]) {
  const stride = width * 3 + 1;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const row = y * stride;
    raw[row] = 0; // filter: none
    for (let x = 0; x < width; x++) {
      const at = row + 1 + x * 3;
      raw[at] = red;
      raw[at + 1] = green;
      raw[at + 2] = blue;
    }
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  header[8] = 8; // bit depth
  header[9] = 2; // colour type: truecolour
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk("IHDR", header),
    pngChunk("IDAT", deflateSync(raw)),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

const PNG_512 = png(512, 512);
const PNG_256 = png(256, 256);
const SVG = Buffer.from(
  '<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512"></svg>',
);
const DIGEST = createHash("sha256").update(PNG_512).digest("hex");

/** The response as bytes, which the harness' JSON helper cannot read. */
function binary(site, path, headers = {}) {
  return new Promise((accept, reject) => {
    const request = httpRequest(
      {
        host: "127.0.0.1",
        port: site.port,
        path,
        method: "GET",
        headers: {
          host: site.origin.replace(/^https?:\/\//, ""),
          ...headers,
        },
      },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () =>
          accept({
            status: response.statusCode,
            headers: response.headers,
            body: Buffer.concat(chunks),
          }),
        );
      },
    );
    request.on("error", reject);
    request.end();
  });
}

const libraryIds = (body) => body.instances.map((instance) => instance.instance_id);

test(
  "the host administrator tidies the owner's Library from the CLI",
  { timeout: 180000 },
  async (t) => {
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    const { cli, call, sql } = site;

    // The installation's one owner, and three Apps: one renamed in the
    // Library, one never touched, one that has been deleted.
    const [owner] = sql("SELECT id FROM user ORDER BY createdAt, id");
    const app = (id, name) =>
      sql(
        "INSERT INTO computes (id, owner_user_id, origin_kind, display_name) VALUES (?, ?, 'local_upload', ?) RETURNING id",
        id,
        owner.id,
        name,
      );
    const schema = (id, computeId) =>
      sql(
        "INSERT INTO compute_schemas (id, compute_id, capsule_revision_id, static_materialization_id) VALUES (?, ?, ?, ?) RETURNING id",
        id,
        computeId,
        "revision-" + id,
        "materialization-" + id,
      );
    const instance = (id, computeId, schemaId, createdAt, status = "active") =>
      sql(
        "INSERT INTO compute_instances (id, owner_user_id, compute_id, current_schema_id, host_slug, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
        id,
        owner.id,
        computeId,
        schemaId,
        "cinst-" + id,
        status,
        createdAt,
      );
    app("app-mail", "Mail");
    schema("schema-mail", "app-mail");
    instance("inst-mail", "app-mail", "schema-mail", "2026-01-02 00:00:00");
    // Mail runs: one live route to one ready Run on this installation's
    // Runner, under an always_on/running policy. The reconcile sweep is not
    // due for it (reconcile_status=running), so only the removal moves it.
    sql(
      "INSERT INTO runner_devices (id, user_id, display_name, token_hash) VALUES (?,?,?,?)",
      "runner-mail",
      owner.id,
      "Local Runner",
      "a".repeat(64),
    );
    sql(
      "INSERT INTO runs (id, placement, status) VALUES (?, 'external-runner', 'ready')",
      "run-mail",
    );
    sql(
      "INSERT INTO runner_leases (id, run_id, runner_id, status, command_json, claimed_at, last_status_at) VALUES (?,?,?,'ready','{}',datetime('now'),datetime('now'))",
      "lease-mail",
      "run-mail",
      "runner-mail",
    );
    sql(
      "INSERT INTO compute_instance_runs (run_id, compute_instance_id, compute_schema_id, lease_id, launch_spec_digest) VALUES (?,?,?,?,?)",
      "run-mail",
      "inst-mail",
      "schema-mail",
      "lease-mail",
      "sha256:" + "b".repeat(64),
    );
    sql(
      "INSERT INTO instance_endpoints (id, compute_instance_id, export_name) VALUES (?,?,?)",
      "endpoint-mail",
      "inst-mail",
      "http",
    );
    sql(
      "INSERT INTO runtime_routes (id, instance_endpoint_id, run_id, runner_id, lease_id, local_endpoint, generation, status) VALUES (?,?,?,?,?,?,1,'ready')",
      "route-mail",
      "endpoint-mail",
      "run-mail",
      "runner-mail",
      "lease-mail",
      "127.0.0.1:8080",
    );
    sql(
      "INSERT INTO instance_runtime_policies (compute_instance_id, mode, desired_state, reconcile_status, last_run_id, updated_by) VALUES (?, 'always_on', 'running', 'running', ?, 'owner')",
      "inst-mail",
      "run-mail",
    );
    app("app-notes", "Notes");
    schema("schema-notes", "app-notes");
    instance("inst-notes", "app-notes", "schema-notes", "2026-01-01 00:00:00");
    app("app-gone", "Gone");
    schema("schema-gone", "app-gone");
    instance(
      "inst-gone",
      "app-gone",
      "schema-gone",
      "2025-12-31 00:00:00",
      "deleted",
    );
    // A rename in the Library is what list-apps must print, not the Compute's
    // own name.
    sql(
      "INSERT INTO compute_personalizations (user_id, compute_id, display_name) VALUES (?, 'app-mail', 'Post') RETURNING user_id",
      owner.id,
    );

    await site.start();
    const login = await call("POST", "/api/auth/sign-in/email", {
      email: site.email,
      password: site.password,
    });
    assert.equal(login.status, 200, login.text);
    const cookie = site.sessionCookie(login);
    assert.ok(cookie);
    const owner$ = { cookie };
    const library = async () =>
      (await call("GET", "/v1/compute-instances", undefined, owner$)).json;

    await t.test(
      "list-apps prints the owner's Apps the way the Library shows them",
      async () => {
        const listed = await cli(["list-apps"]);
        assert.equal(listed.status, 0, listed.stderr);
        const apps = listed.stdout
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line));
        assert.deepEqual(apps, [
          {
            instance_id: "inst-mail",
            compute_id: "app-mail",
            display_name: "Post",
            status: "active",
            library_removed_at: null,
          },
          {
            instance_id: "inst-notes",
            compute_id: "app-notes",
            display_name: "Notes",
            status: "active",
            library_removed_at: null,
          },
        ]);
        // The deleted Instance is not in the Library and is not offered either.
        assert.ok(!listed.stdout.includes("inst-gone"));
        // The same names the signed-in Library API shows.
        const shown = await library();
        assert.deepEqual(
          shown.instances.map((instance) => [
            instance.instance_id,
            instance.display_name,
          ]),
          [
            ["inst-mail", "Post"],
            ["inst-notes", "Notes"],
          ],
        );
      },
    );

    await t.test(
      "uninstall-app takes one out of the Library and keeps its data",
      async () => {
        const done = await cli(["uninstall-app", "inst-mail"]);
        assert.equal(done.status, 0, done.stderr);
        const result = JSON.parse(done.stdout);
        assert.equal(result.instance_id, "inst-mail");
        assert.equal(typeof result.library_removed_at, "string");
        // The removal asked the running Run to stop, BEFORE the uninstall
        // detached the route the stop finds it through.
        assert.equal(result.runtime, "stop_requested");
        assert.deepEqual(
          {
            ...sql(
              "SELECT mode, desired_state, updated_by FROM instance_runtime_policies WHERE compute_instance_id='inst-mail'",
            )[0],
          },
          {
            mode: "on_demand",
            desired_state: "stopped",
            updated_by: "selfhost-uninstall",
          },
        );
        // A stop was requested on the live lease, and the Run is stopping.
        assert.equal(
          typeof sql(
            "SELECT stop_requested_at FROM runner_leases WHERE id='lease-mail'",
          )[0].stop_requested_at,
          "string",
        );
        assert.equal(
          sql("SELECT status FROM runs WHERE id='run-mail'")[0].status,
          "stopping",
        );
        // The uninstall still detached the route the Run was reached through.
        assert.equal(
          sql("SELECT status FROM runtime_routes WHERE id='route-mail'")[0]
            .status,
          "detached",
        );
        // The Library API, read as the owner, no longer lists it.
        assert.deepEqual(libraryIds(await library()), ["inst-notes"]);
        // The row is kept: only the mark changed.
        assert.equal(
          sql("SELECT status FROM compute_instances WHERE id='inst-mail'")[0]
            .status,
          "active",
        );
        // And list-apps says so.
        const listed = (await cli(["list-apps"])).stdout
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line));
        assert.deepEqual(
          listed.map((entry) => [entry.instance_id, entry.library_removed_at]),
          [
            ["inst-mail", result.library_removed_at],
            ["inst-notes", null],
          ],
        );

        // The refusals leave everything as it was.
        const already = await cli(["uninstall-app", "inst-mail"]);
        assert.notEqual(already.status, 0);
        assert.match(already.stderr, /already out of the Library/);
        assert.equal(
          sql(
            "SELECT library_removed_at FROM compute_instances WHERE id='inst-mail'",
          )[0].library_removed_at,
          result.library_removed_at,
        );
        const deleted = await cli(["uninstall-app", "inst-gone"]);
        assert.notEqual(deleted.status, 0);
        assert.match(deleted.stderr, /not active/);
        const unknown = await cli(["uninstall-app", "inst-nowhere"]);
        assert.notEqual(unknown.status, 0);
        assert.match(unknown.stderr, /No Instance inst-nowhere/);
        const missing = await cli(["uninstall-app"]);
        assert.notEqual(missing.status, 0);
        assert.match(missing.stderr, /Usage: uninstall-app INSTANCE_ID/);
        // The usage says what the command does to the App.
        assert.match(missing.stderr, /Uninstalling stops the App's Run/);
        assert.equal(
          sql(
            "SELECT count(*) AS n FROM compute_instances WHERE library_removed_at IS NOT NULL",
          )[0].n,
          1,
        );
      },
    );

    await t.test(
      "reinstall-app puts it back with the same instance id",
      async () => {
        const back = await cli(["reinstall-app", "inst-mail"]);
        assert.equal(back.status, 0, back.stderr);
        assert.deepEqual(JSON.parse(back.stdout), {
          instance_id: "inst-mail",
          library_removed_at: null,
        });
        const shown = await library();
        assert.deepEqual(libraryIds(shown), ["inst-mail", "inst-notes"]);
        assert.equal(
          sql(
            "SELECT library_removed_at FROM compute_instances WHERE id='inst-mail'",
          )[0].library_removed_at,
          null,
        );
        // Reinstalling keeps the stopped intent: the App starts on demand
        // when it is opened, and the always-on sweep does not relaunch it.
        assert.deepEqual(
          {
            ...sql(
              "SELECT mode, desired_state FROM instance_runtime_policies WHERE compute_instance_id='inst-mail'",
            )[0],
          },
          { mode: "on_demand", desired_state: "stopped" },
        );

        const already = await cli(["reinstall-app", "inst-notes"]);
        assert.notEqual(already.status, 0);
        assert.match(already.stderr, /already in the Library/);
        const deleted = await cli(["reinstall-app", "inst-gone"]);
        assert.notEqual(deleted.status, 0);
        assert.match(deleted.stderr, /not active/);
        const unknown = await cli(["reinstall-app", "inst-nowhere"]);
        assert.notEqual(unknown.status, 0);
        assert.match(unknown.stderr, /No Instance inst-nowhere/);
      },
    );

    const pngPath = join(site.root, "icon-512.png");
    const smallPath = join(site.root, "icon-256.png");
    const svgPath = join(site.root, "icon.svg");
    const emptyPath = join(site.root, "icon-empty.bin");
    const hugePath = join(site.root, "icon-huge.png");
    await writeFile(pngPath, PNG_512);
    await writeFile(smallPath, PNG_256);
    await writeFile(svgPath, SVG);
    await writeFile(emptyPath, Buffer.alloc(0));
    await writeFile(
      hugePath,
      Buffer.concat([PNG_512, Buffer.alloc(300 * 1024)]),
    );

    await t.test(
      "set-app-icon stores a normalized picture and the owner is served it",
      async () => {
        const set = await cli(["set-app-icon", "app-mail", "--icon", pngPath]);
        assert.equal(set.status, 0, set.stderr);
        assert.deepEqual(JSON.parse(set.stdout), {
          compute_id: "app-mail",
          icon_image_path: "/v1/computes/app-mail/icon?v=" + DIGEST,
        });
        // Stored in the assets bucket, under the owner's own key.
        assert.deepEqual(
          {
            ...sql(
              "SELECT icon_image_key, icon_image_type, icon_image_digest FROM compute_personalizations WHERE user_id=? AND compute_id='app-mail'",
              owner.id,
            )[0],
          },
          {
            icon_image_key:
              "personal-apps/icons/app-mail/" + owner.id + "/" + DIGEST,
            icon_image_type: "image/png",
            icon_image_digest: DIGEST,
          },
        );
        // The owner's own read route serves exactly those bytes.
        const served = await binary(
          site,
          "/v1/computes/app-mail/icon?v=" + DIGEST,
          owner$,
        );
        assert.equal(served.status, 200);
        assert.deepEqual(served.body, PNG_512);
        assert.equal(served.headers["content-type"], "image/png");
        assert.equal(served.headers["x-content-type-options"], "nosniff");
        assert.equal(
          served.headers["cache-control"],
          "private, max-age=31536000, immutable",
        );
        // A digest the picture no longer has is not answered with it.
        assert.equal(
          (
            await binary(
              site,
              "/v1/computes/app-mail/icon?v=" + "0".repeat(64),
              owner$,
            )
          ).status,
          404,
        );
        // Nobody signed in gets nothing.
        assert.equal(
          (await binary(site, "/v1/computes/app-mail/icon")).status,
          401,
        );
        // The Library now carries the picture path too.
        const mail = (await library()).instances.find(
          (instance) => instance.instance_id === "inst-mail",
        );
        assert.equal(
          mail.icon_image_path,
          "/v1/computes/app-mail/icon?v=" + DIGEST,
        );
      },
    );

    await t.test(
      "stdin is an image source, and an invalid picture is refused",
      async () => {
        // Delivered in two parts with a pause, the way a non-blocking pipe
        // arrives over ssh.
        const half = Math.floor(PNG_512.length / 2);
        const piped = await cli(
          ["set-app-icon", "app-mail", "--icon", "-"],
          [PNG_512.subarray(0, half), PNG_512.subarray(half)],
        );
        assert.equal(piped.status, 0, piped.stderr);
        assert.equal(
          JSON.parse(piped.stdout).icon_image_path,
          "/v1/computes/app-mail/icon?v=" + DIGEST,
        );

        const refusals = [
          [smallPath, /Icon must be 512×512/],
          [svgPath, /Icon must be WebP, PNG, or JPEG/],
          [emptyPath, /Icon is empty/],
          [hugePath, /Icon must be 256 KiB or smaller/],
        ];
        for (const [path, message] of refusals) {
          const refused = await cli([
            "set-app-icon",
            "app-mail",
            "--icon",
            path,
          ]);
          assert.notEqual(refused.status, 0, path);
          assert.match(refused.stderr, message, path);
          assert.doesNotMatch(refused.stdout, /icon_image_path/);
        }
        // Every refusal left the stored picture exactly as it was.
        assert.equal(
          sql(
            "SELECT icon_image_digest FROM compute_personalizations WHERE user_id=? AND compute_id='app-mail'",
            owner.id,
          )[0].icon_image_digest,
          DIGEST,
        );
        assert.equal(
          (await binary(site, "/v1/computes/app-mail/icon?v=" + DIGEST, owner$))
            .status,
          200,
        );
        // Argument and target mistakes are refusals too.
        for (const [args, message] of [
          [["app-mail"], /Usage: set-app-icon COMPUTE_ID/],
          [
            ["app-mail", "--picture", pngPath],
            /Usage: set-app-icon COMPUTE_ID/,
          ],
          [["app-nowhere", "--icon", pngPath], /No App app-nowhere/],
        ]) {
          const refused = await cli(["set-app-icon", ...args]);
          assert.notEqual(refused.status, 0, JSON.stringify(args));
          assert.match(refused.stderr, message);
        }
      },
    );

    await t.test(
      "clear-app-icon takes the picture away and leaves the name",
      async () => {
        const cleared = await cli(["clear-app-icon", "app-mail"]);
        assert.equal(cleared.status, 0, cleared.stderr);
        assert.deepEqual(JSON.parse(cleared.stdout), {
          compute_id: "app-mail",
          icon_image_path: null,
        });
        assert.equal(
          (await binary(site, "/v1/computes/app-mail/icon?v=" + DIGEST, owner$))
            .status,
          404,
        );
        assert.equal(
          (await binary(site, "/v1/computes/app-mail/icon", owner$)).status,
          404,
        );
        // The rename is a separate field and survives the picture being
        // cleared.
        const [personal] = sql(
          "SELECT display_name, icon_image_key FROM compute_personalizations WHERE user_id=? AND compute_id='app-mail'",
          owner.id,
        );
        assert.deepEqual(
          { ...personal },
          { display_name: "Post", icon_image_key: null },
        );
        // Clearing an App that has no picture is not an error.
        assert.equal((await cli(["clear-app-icon", "app-mail"])).status, 0);
        // With nothing else overridden, the row itself goes.
        const setNotes = await cli([
          "set-app-icon",
          "app-notes",
          "--icon",
          pngPath,
        ]);
        assert.equal(setNotes.status, 0, setNotes.stderr);
        assert.equal(
          sql(
            "SELECT count(*) AS n FROM compute_personalizations WHERE compute_id='app-notes'",
          )[0].n,
          1,
        );
        assert.equal((await cli(["clear-app-icon", "app-notes"])).status, 0);
        assert.equal(
          sql(
            "SELECT count(*) AS n FROM compute_personalizations WHERE compute_id='app-notes'",
          )[0].n,
          0,
        );
        const unknown = await cli(["clear-app-icon", "app-nowhere"]);
        assert.notEqual(unknown.status, 0);
        assert.match(unknown.stderr, /No App app-nowhere/);
        const missing = await cli(["clear-app-icon"]);
        assert.notEqual(missing.status, 0);
        assert.match(missing.stderr, /Usage: clear-app-icon COMPUTE_ID/);
      },
    );

    await t.test(
      "uninstalling an App that is not running still records the stopped intent",
      async () => {
        const done = await cli(["uninstall-app", "inst-notes"]);
        assert.equal(done.status, 0, done.stderr);
        const result = JSON.parse(done.stdout);
        assert.equal(result.instance_id, "inst-notes");
        assert.equal(typeof result.library_removed_at, "string");
        assert.equal(result.runtime, "already_stopped");
        assert.deepEqual(
          {
            ...sql(
              "SELECT mode, desired_state, updated_by FROM instance_runtime_policies WHERE compute_instance_id='inst-notes'",
            )[0],
          },
          {
            mode: "on_demand",
            desired_state: "stopped",
            updated_by: "selfhost-uninstall",
          },
        );
        // Put the fixture back for the rest of the test.
        assert.equal((await cli(["reinstall-app", "inst-notes"])).status, 0);
      },
    );

    await t.test(
      "set-app-runtime records the run mode the host administrator chose",
      async () => {
        const kept = await cli(["set-app-runtime", "inst-notes", "always_on"]);
        assert.equal(kept.status, 0, kept.stderr);
        const result = JSON.parse(kept.stdout);
        assert.equal(result.instance_id, "inst-notes");
        // Nothing was running, so there was no Run to stop first.
        assert.equal(result.previous_run, "not_running");
        assert.equal(result.runtime_policy.mode, "always_on");
        assert.equal(result.runtime_policy.desired_state, "running");
        assert.deepEqual(
          {
            ...sql(
              "SELECT mode, desired_state, updated_by FROM instance_runtime_policies WHERE compute_instance_id='inst-notes'",
            )[0],
          },
          { mode: "always_on", desired_state: "running", updated_by: "selfhost-host-cli" },
        );
        const back = await cli(["set-app-runtime", "inst-notes", "on_demand"]);
        assert.equal(back.status, 0, back.stderr);
        assert.deepEqual(
          {
            ...sql(
              "SELECT mode, desired_state FROM instance_runtime_policies WHERE compute_instance_id='inst-notes'",
            )[0],
          },
          { mode: "on_demand", desired_state: "stopped" },
        );
        // Refusals: an unknown mode and an App out of the Library.
        const wrong = await cli(["set-app-runtime", "inst-notes", "sometimes"]);
        assert.notEqual(wrong.status, 0);
        assert.match(wrong.stderr, /Usage: set-app-runtime INSTANCE_ID always_on\|on_demand/);
        assert.equal((await cli(["uninstall-app", "inst-notes"])).status, 0);
        const removed = await cli(["set-app-runtime", "inst-notes", "always_on"]);
        assert.notEqual(removed.status, 0);
        assert.match(removed.stderr, /out of the Library/);
        // Put the fixture back for the rest of the test.
        assert.equal((await cli(["reinstall-app", "inst-notes"])).status, 0);
      },
    );

    await t.test(
      "a stop that cannot be requested is reported, and the removal stands",
      async () => {
        // A Run the generic stop surface refuses to control stands in for any
        // stop the CLI cannot ask for (e.g. a Runner it cannot reach). The
        // removal must still happen, and the CLI must say what failed and why.
        app("app-stuck", "Stuck");
        schema("schema-stuck", "app-stuck");
        instance("inst-stuck", "app-stuck", "schema-stuck", "2026-01-03 00:00:00");
        sql(
          "INSERT INTO runs (id, placement, status) VALUES (?, 'activity_composite', 'ready')",
          "run-stuck",
        );
        sql(
          "INSERT INTO instance_endpoints (id, compute_instance_id, export_name) VALUES (?,?,?)",
          "endpoint-stuck",
          "inst-stuck",
          "http",
        );
        sql(
          "INSERT INTO runtime_routes (id, instance_endpoint_id, run_id, local_endpoint, generation, status) VALUES (?,?,?,?,1,'ready')",
          "route-stuck",
          "endpoint-stuck",
          "run-stuck",
          "127.0.0.1:8081",
        );

        const done = await cli(["uninstall-app", "inst-stuck"]);
        assert.equal(done.status, 0, done.stderr);
        const result = JSON.parse(done.stdout);
        assert.equal(result.runtime, "stop_failed");
        assert.equal(typeof result.runtime_reason, "string");
        // The App is out of the Library and the stopped intent is recorded;
        // only the Run's stop could not be requested.
        assert.equal(typeof result.library_removed_at, "string");
        assert.equal(
          sql(
            "SELECT library_removed_at FROM compute_instances WHERE id='inst-stuck'",
          )[0].library_removed_at,
          result.library_removed_at,
        );
        assert.deepEqual(
          {
            ...sql(
              "SELECT mode, desired_state, updated_by FROM instance_runtime_policies WHERE compute_instance_id='inst-stuck'",
            )[0],
          },
          {
            mode: "on_demand",
            desired_state: "stopped",
            updated_by: "selfhost-uninstall",
          },
        );
      },
    );

    // The CLI must never have leaked a session or a secret into its output.
    site.assertNoSecretsLogged();
  },
);
