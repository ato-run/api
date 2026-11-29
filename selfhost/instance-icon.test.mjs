/**
 * A shared App's icon on a self-hosted Coordinator.
 *
 * The Library gives a viewer who is not the owner
 * `/v1/compute-instances/<instance>/owner-icon?v=<digest>`
 * (src/services/compute_instances/instances.ts). Hosted serves that path, but
 * only for the owner and Instance members; a self-hosted installation shares an
 * App with an organization instead. This suite drives the real Coordinator: the
 * owner, a direct editor and a CURRENT organization member get the owner's
 * picture with the hosted route's headers, and a stale digest, an unrelated
 * person, a removed organization member and a signed-out request are refused
 * exactly as the hosted route refuses them.
 *
 * The fixture is the rows the import pipeline would have written, then the
 * administrator's own `set-app-icon`, `add-app-member`, `create-org`,
 * `add-org-member` and `share-app-with-org` commands. The assertions read the
 * Library API the PWA reads and fetch the icon path it points at.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createHash, randomBytes } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { request as httpRequest } from "node:http";

import { installation } from "./auth-harness.mjs";

// A real 1×1 GIF89a. The legacy GIF lane sniffs the bytes and stores them as
// they are, so the picture a viewer must get back is byte-identical to this.
const GIF = Buffer.from(
  "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
  "base64",
);
const DIGEST = createHash("sha256").update(GIF).digest("hex");
const COMPUTE = "app-shared";
const INSTANCE = "inst-shared";
const ICON_PATH =
  "/v1/compute-instances/" + INSTANCE + "/owner-icon?v=" + DIGEST;
const ICON_NOT_FOUND = { error: "icon_not_found" };

/** The response as bytes; the harness' helper decodes JSON only. */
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

async function createUser(site, email) {
  const password = randomBytes(24).toString("hex");
  site.secrets.add(password);
  const created = await site.cli(["create-user", email], password + "\n");
  assert.equal(created.status, 0, created.stderr);
  return { email, password };
}

async function signIn(site, { email, password }) {
  // Better Auth limits password sign-ins per window; signing several people in
  // one after another waits that window out instead of failing the suite.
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
  site.secrets.add(pair.slice(pair.indexOf("=") + 1).split(".")[0]);
  return { cookie: pair };
}

test(
  "a shared App's icon loads for everyone who may use it",
  { timeout: 240000 },
  async (t) => {
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    const editor = await createUser(site, "editor@example.invalid");
    const teammate = await createUser(site, "teammate@example.invalid");
    const outsider = await createUser(site, "outsider@example.invalid");

    // The rows the import pipeline would have written; this process only seeds
    // them, as the other self-host suites do.
    const [owner] = site.sql("SELECT id FROM user WHERE email=?", site.email);
    assert.ok(owner);
    site.sql(
      "INSERT INTO computes (id, owner_user_id, origin_kind, display_name) VALUES (?, ?, 'local_upload', ?) RETURNING id",
      COMPUTE,
      owner.id,
      "Shared Notes",
    );
    site.sql(
      "INSERT INTO compute_schemas (id, compute_id, capsule_revision_id, static_materialization_id) VALUES ('schema-shared', ?, 'revision-shared', 'materialization-shared') RETURNING id",
      COMPUTE,
    );
    const seedInstance = (id, status) =>
      site.sql(
        "INSERT INTO compute_instances (id, owner_user_id, compute_id, current_schema_id, host_slug, status, created_at) VALUES (?, ?, ?, 'schema-shared', ?, ?, ?) RETURNING id",
        id,
        owner.id,
        COMPUTE,
        "cinst-" + id,
        status,
        "2026-01-02 00:00:00",
      );
    seedInstance(INSTANCE, "active");
    // A deleted Instance is unknown to the icon entrance.
    seedInstance("inst-deleted", "deleted");

    // The owner's uploaded picture, as the host administrator's CLI stores it.
    const iconFile = join(site.root, "icon.gif");
    await writeFile(iconFile, GIF);
    const installed = await site.cli([
      "set-app-icon",
      COMPUTE,
      "--icon",
      iconFile,
    ]);
    assert.equal(installed.status, 0, installed.stderr);

    // One direct member of the App, and one team the App is shared with.
    const added = await site.cli([
      "add-app-member",
      INSTANCE,
      "--user",
      editor.email,
    ]);
    assert.equal(added.status, 0, added.stderr);
    const organization = JSON.parse(
      (await site.cli(["create-org", "Icon Team"])).stdout,
    );
    assert.ok(organization.organization_id);
    const joined = await site.cli([
      "add-org-member",
      organization.organization_id,
      "--user",
      teammate.email,
    ]);
    assert.equal(joined.status, 0, joined.stderr);
    const shared = await site.cli([
      "share-app-with-org",
      INSTANCE,
      organization.organization_id,
    ]);
    assert.equal(shared.status, 0, shared.stderr);

    await site.start();
    const ownerSession = await signIn(site, {
      email: site.email,
      password: site.password,
    });
    const editorSession = await signIn(site, editor);
    const teammateSession = await signIn(site, teammate);
    const outsiderSession = await signIn(site, outsider);

    /** The icon path the Library shows this person for the shared App. */
    async function listedIconPath(session) {
      const library = await site.call(
        "GET",
        "/v1/compute-instances",
        undefined,
        { cookie: session.cookie },
      );
      assert.equal(library.status, 200, library.text);
      const row = library.json.instances.find(
        (entry) => entry.instance_id === INSTANCE,
      );
      assert.ok(row, JSON.stringify(library.json.instances));
      return row.icon_image_path;
    }

    await t.test(
      "the Library points the owner and each viewer at the route that serves the picture",
      async () => {
        assert.equal(
          await listedIconPath(ownerSession),
          "/v1/computes/" + COMPUTE + "/icon?v=" + DIGEST,
        );
        assert.equal(await listedIconPath(editorSession), ICON_PATH);
        assert.equal(await listedIconPath(teammateSession), ICON_PATH);
      },
    );

    await t.test(
      "the owner, a direct editor and a current organization member get the owner's picture",
      async () => {
        for (const [who, session] of [
          ["owner", ownerSession],
          ["editor", editorSession],
          ["organization member", teammateSession],
        ]) {
          const response = await binary(site, ICON_PATH, {
            cookie: session.cookie,
          });
          assert.equal(
            response.status,
            200,
            who + ": " + response.body.toString("utf8"),
          );
          // The hosted route's response, header for header.
          assert.equal(response.headers["content-type"], "image/gif");
          assert.equal(
            response.headers["x-content-type-options"],
            "nosniff",
          );
          assert.equal(
            response.headers["cache-control"],
            "private, no-store",
          );
          assert.equal(
            response.headers["content-security-policy"],
            "default-src 'none'; sandbox",
          );
          assert.equal(response.headers.etag, '"' + DIGEST + '"');
          assert.ok(response.body.equals(GIF), who + " gets the stored bytes");
        }
      },
    );

    await t.test(
      "a stale digest is not answered with the current picture",
      async () => {
        const stale = await site.call(
          "GET",
          "/v1/compute-instances/" +
            INSTANCE +
            "/owner-icon?v=" +
            "0".repeat(64),
          undefined,
          { cookie: ownerSession.cookie },
        );
        assert.equal(stale.status, 404);
        assert.deepEqual(stale.json, ICON_NOT_FOUND);
        assert.equal(stale.headers["cache-control"], "private, no-store");
      },
    );

    await t.test(
      "a person outside the App and its team gets the same refusal",
      async () => {
        const refused = await site.call("GET", ICON_PATH, undefined, {
          cookie: outsiderSession.cookie,
        });
        assert.equal(refused.status, 404);
        assert.deepEqual(refused.json, ICON_NOT_FOUND);
        assert.equal(refused.headers["cache-control"], "private, no-store");
      },
    );

    await t.test(
      "removing somebody from the organization ends the access on the next request",
      async () => {
        const before = await binary(site, ICON_PATH, {
          cookie: teammateSession.cookie,
        });
        assert.equal(before.status, 200);
        const removed = await site.cli([
          "remove-org-member",
          organization.organization_id,
          "--user",
          teammate.email,
        ]);
        assert.equal(removed.status, 0, removed.stderr);
        const after = await site.call("GET", ICON_PATH, undefined, {
          cookie: teammateSession.cookie,
        });
        assert.equal(after.status, 404);
        assert.deepEqual(after.json, ICON_NOT_FOUND);
      },
    );

    await t.test(
      "a signed-out request is the ordinary authentication refusal",
      async () => {
        const refused = await site.call("GET", ICON_PATH);
        assert.equal(refused.status, 401);
        assert.deepEqual(refused.json, {
          error: "auth_required",
          message: "Authentication required",
        });
      },
    );

    await t.test(
      "an unknown or deleted Instance, and an owner with no picture, are the same 404",
      async () => {
        for (const id of ["inst-nowhere", "inst-deleted"]) {
          const refused = await site.call(
            "GET",
            "/v1/compute-instances/" + id + "/owner-icon?v=" + DIGEST,
            undefined,
            { cookie: ownerSession.cookie },
          );
          assert.equal(refused.status, 404);
          assert.deepEqual(refused.json, ICON_NOT_FOUND);
        }
        // Clearing the picture takes the route out of service, not the App.
        const cleared = await site.cli(["clear-app-icon", COMPUTE]);
        assert.equal(cleared.status, 0, cleared.stderr);
        for (const session of [ownerSession, editorSession]) {
          const refused = await site.call("GET", ICON_PATH, undefined, {
            cookie: session.cookie,
          });
          assert.equal(refused.status, 404);
          assert.deepEqual(refused.json, ICON_NOT_FOUND);
        }
      },
    );

    site.assertNoSecretsLogged();
  },
);
