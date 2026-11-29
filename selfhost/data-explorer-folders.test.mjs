/**
 * The Data Explorer API on a self-hosted Coordinator.
 *
 * One installation, several signed-in people, an organization whose board is
 * recorded in `selfhost_org_port_resources` (the relation this installation's
 * own provisioning writes), and a seeded directory. What is under test is the
 * /v1/data-explorer entrance end to end: the guard's allowlist and credential,
 * the folder tree, contents, search, placement and default Apps, and that a
 * restart on the same directory keeps every folder and placement.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { randomBytes } from "node:crypto";

import { installation } from "./auth-harness.mjs";

const BOB = "bob@explorer.invalid";
const CAROL = "carol@explorer.invalid";
const DAVE = "dave@explorer.invalid";
const BOB_PASSWORD = randomBytes(24).toString("hex");
const CAROL_PASSWORD = randomBytes(24).toString("hex");
const DAVE_PASSWORD = randomBytes(24).toString("hex");
const ORG = "org-task";
const APP_HOST_SLUG = "board";
const DOCUMENT = JSON.stringify({ value: 1, marker: "document-body" });

/** Better Auth limits password sign-ins; pace them instead of widening it. */
let recentSignIns = 0;
async function signIn(site, email, password) {
  if (recentSignIns >= 3) {
    await new Promise((done) => setTimeout(done, 11_000));
    recentSignIns = 0;
  }
  recentSignIns += 1;
  const response = await site.call(
    "POST",
    "/api/auth/sign-in/email",
    { email, password },
    { origin: site.origin },
  );
  assert.equal(response.status, 200, response.text);
  const cookie = site.sessionCookie(response);
  assert.ok(cookie, "the sign-in issued a session cookie");
  return cookie;
}

function tokenOf(cookie) {
  return decodeURIComponent(cookie.slice(cookie.indexOf("=") + 1));
}

function get(site, path, cookie, headers = {}) {
  return site.call("GET", path, undefined, {
    ...(cookie ? { cookie } : {}),
    origin: site.origin,
    ...headers,
  });
}

function mutate(site, method, path, cookie, body) {
  // Node's http client omits Content-Length for a DELETE body, which this
  // listener's HTTP parser refuses; name it so every mutation is the same
  // request a browser or curl would send.
  const encoded = body === undefined ? undefined : JSON.stringify(body);
  return site.call(method, path, body, {
    cookie,
    origin: site.origin,
    ...(encoded === undefined
      ? {}
      : { "content-length": String(Buffer.byteLength(encoded)) }),
  });
}

function assertRefused(response, status, error) {
  assert.deepEqual([response.status, response.json?.error], [status, error], response.text);
}

function seedDocumentResource(site, spec) {
  site.sql(
    "INSERT INTO data_resources(id,owner_kind,owner_id,billing_user_id,billing_organization_id,lifecycle,protocol_ref,backend_kind,display_name,listing_mode,updated_at) VALUES(?,?,?,?,?,'independent',?,'document',?,?,?)",
    spec.id,
    "user",
    spec.ownerId,
    spec.ownerId,
    spec.organizationId ?? null,
    spec.protocol ?? "ato.data.json@1",
    spec.displayName,
    spec.listingMode ?? "listed",
    spec.updatedAt,
  );
  site.sql(
    "INSERT INTO data_document_revisions(id,resource_id,revision,generation,document_json,content_digest,byte_size,created_by_user_id) VALUES(?,?,1,0,?,?,?,?)",
    "rev-" + spec.id,
    spec.id,
    spec.document ?? DOCUMENT,
    "sha256:" + "a".repeat(64),
    Buffer.byteLength(spec.document ?? DOCUMENT),
    spec.ownerId,
  );
  site.sql(
    "INSERT INTO data_document_heads(resource_id,head_revision_id) VALUES(?,?)",
    spec.id,
    "rev-" + spec.id,
  );
  site.sql(
    "INSERT INTO data_resource_grants(id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,can_manage,granted_by_user_id) VALUES(?,?,'user',?,1,1,1,1,?)",
    "grant-self-" + spec.id,
    spec.id,
    spec.ownerId,
    spec.ownerId,
  );
}

function seedOrganizationResource(site, spec) {
  seedDocumentResource(site, {
    ...spec,
    listingMode: "internal",
    organizationId: spec.organizationId,
  });
  site.sql(
    "INSERT INTO data_resource_organization_owners(resource_id,organization_id,created_by_user_id) VALUES(?,?,?)",
    spec.id,
    spec.organizationId,
    spec.ownerId,
  );
  site.sql(
    "INSERT INTO data_resource_organization_grants(id,resource_id,organization_id,can_read,can_write,can_connect,can_manage,granted_by_user_id) VALUES(?,?,?,1,1,1,0,?)",
    "grant-org-" + spec.id,
    spec.id,
    spec.organizationId,
    spec.ownerId,
  );
  site.sql(
    "UPDATE data_resource_grants SET status='revoked' WHERE id=?",
    "grant-self-" + spec.id,
  );
  site.sql(
    "UPDATE data_resources SET updated_at=? WHERE id=?",
    spec.updatedAt,
    spec.id,
  );
}

test(
  "the Data Explorer arranges what the person may access, on a real Coordinator",
  { timeout: 300000 },
  async (t) => {
    const site = await installation(t, { ATO_DATA_RESOURCES: "on" });
    const passwords = new Map([
      [BOB, BOB_PASSWORD],
      [CAROL, CAROL_PASSWORD],
      [DAVE, DAVE_PASSWORD],
    ]);
    for (const [email, password] of passwords) {
      const created = await site.cli(
        ["create-user", email, "--name", email.split("@")[0]],
        password + "\n",
      );
      assert.equal(created.status, 0, created.stderr);
    }
    const userId = (email) => site.sql("SELECT id FROM user WHERE email=?", email)[0].id;
    const aliceId = site.sql("SELECT id FROM user WHERE email=?", site.email)[0].id;
    const bobId = userId(BOB);
    const carolId = userId(CAROL);
    const daveId = userId(DAVE);

    // ── The fixture: an organization, an App, the Resources, a Binding ─────
    site.sql(
      "INSERT INTO organization(id,name,slug) VALUES(?,?,?)",
      ORG,
      "Task Team",
      "task-team",
    );
    site.sql(
      "INSERT INTO member(id,organizationId,userId,role) VALUES(?,?,?,'owner')",
      "member-alice",
      ORG,
      aliceId,
    );
    site.sql(
      "INSERT INTO member(id,organizationId,userId,role) VALUES(?,?,?,'member')",
      "member-bob",
      ORG,
      bobId,
    );
    site.sql(
      "INSERT INTO member(id,organizationId,userId,role) VALUES(?,?,?,'admin')",
      "member-carol",
      ORG,
      carolId,
    );
    site.sql(
      "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES('compute-board',?,'local_upload','Task Board')",
      aliceId,
    );
    site.sql(
      "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES('schema-board','compute-board','rev','mat')",
    );
    site.sql(
      "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES('cinst-board',?,'compute-board','schema-board',?)",
      aliceId,
      APP_HOST_SLUG,
    );
    site.sql(
      "INSERT INTO compute_instance_members(instance_id,user_id,role) VALUES('cinst-board',?,'owner')",
      aliceId,
    );
    site.sql(
      "INSERT INTO compute_schema_data_ports(schema_id,port_name,protocol_ref,max_access,scope,required) VALUES('schema-board','tasks','ato.data.json@1','read_write','user',1)",
    );
    // A second App of Alice's: its current Schema declares the same Protocol,
    // so it is a candidate that is not connected.
    site.sql(
      "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES('compute-reader',?,'local_upload','Aardvark Calendar')",
      aliceId,
    );
    site.sql(
      "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES('schema-reader','compute-reader','rev','mat')",
    );
    site.sql(
      "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES('cinst-reader',?,'compute-reader','schema-reader','reader')",
      aliceId,
    );
    site.sql(
      "INSERT INTO compute_instance_members(instance_id,user_id,role) VALUES('cinst-reader',?,'owner')",
      aliceId,
    );
    site.sql(
      "INSERT INTO compute_schema_data_ports(schema_id,port_name,protocol_ref,max_access,scope,required) VALUES('schema-reader','notes','ato.data.json@1','read_write','user',1)",
    );

    seedDocumentResource(site, {
      id: "dres_alice_mine",
      ownerId: aliceId,
      displayName: "Alpha Board",
      updatedAt: "2026-11-01 00:00:01",
    });
    seedDocumentResource(site, {
      id: "dres_alice_other",
      ownerId: aliceId,
      displayName: "Bravo Notes",
      updatedAt: "2026-11-02 00:00:00",
    });
    seedDocumentResource(site, {
      id: "dres_bob_mine",
      ownerId: bobId,
      displayName: "Bob Private",
      updatedAt: "2026-11-03 00:00:00",
    });
    // The organization's board: the row is recorded as organization-owned AND
    // in this installation's own Port relation, exactly as provisioning writes
    // it. Every current member reaches it through the organization grant.
    seedOrganizationResource(site, {
      id: "dres_org_board",
      ownerId: aliceId,
      displayName: "Task Team",
      updatedAt: "2026-11-04 00:00:00",
      organizationId: ORG,
    });
    site.sql(
      "INSERT INTO selfhost_org_port_resources(organization_id,instance_id,port_name,resource_id) VALUES(?,?,?,?)",
      ORG,
      "cinst-board",
      "tasks",
      "dres_org_board",
    );
    // Alice's Alpha Board is already connected to her Task Board App.
    site.sql(
      "INSERT INTO instance_data_bindings(id,instance_id,port_name,resource_id,approved_schema_id,scope,user_id,max_access,approved_by_user_id,parent_grant_id) VALUES('binding-alice-board','cinst-board','tasks','dres_alice_mine','schema-board','user',?,'read_write',?,'grant-self-dres_alice_mine')",
      aliceId,
      aliceId,
    );
    for (const [id, updatedAt] of [
      ["dres_alice_mine", "2026-11-01 00:00:01"],
      ["dres_alice_other", "2026-11-02 00:00:00"],
      ["dres_bob_mine", "2026-11-03 00:00:00"],
      ["dres_org_board", "2026-11-04 00:00:00"],
    ]) {
      site.sql("UPDATE data_resources SET updated_at=? WHERE id=?", updatedAt, id);
      site.sql("UPDATE data_document_heads SET updated_at=? WHERE resource_id=?", updatedAt, id);
    }

    await site.start();
    const aliceCookie = await signIn(site, site.email, site.password);
    const bobCookie = await signIn(site, BOB, BOB_PASSWORD);
    const carolCookie = await signIn(site, CAROL, CAROL_PASSWORD);
    const daveCookie = await signIn(site, DAVE, DAVE_PASSWORD);

    /** The HTTP entrance, from a signed-in browser's point of view. */
    const api = (method, path, cookie, body) =>
      method === "GET"
        ? get(site, "/v1/data-explorer" + path, cookie)
        : mutate(site, method, "/v1/data-explorer" + path, cookie, body);
    const allowed = async (method, path, cookie, body) => {
      const response = await api(method, path, cookie, body);
      assert.equal(response.status, method === "POST" ? 201 : 200, response.text);
      return response.json;
    };
    const store = () => {
      const folders = site.sql(
        "SELECT id,parent_id,scope_kind,scope_id,name FROM data_explorer_folders ORDER BY id",
      ).map((row) => ({ ...row }));
      const placements = site.sql(
        "SELECT resource_id,folder_id FROM data_explorer_placements ORDER BY resource_id",
      ).map((row) => ({ ...row }));
      return { folders, placements };
    };

    await t.test("only the first-party session may call the entrance", async () => {
      assertRefused(await api("GET", "/roots"), 401, "auth_required");
      const noOrigin = await site.call("GET", "/v1/data-explorer/roots", undefined, {
        cookie: aliceCookie,
      });
      assertRefused(noOrigin, 403, "first_party_origin_required");
      // The same session as a Bearer is accepted.
      const bearer = await site.call("GET", "/v1/data-explorer/roots", undefined, {
        authorization: "Bearer " + tokenOf(aliceCookie),
        origin: site.origin,
      });
      assert.equal(bearer.status, 200, bearer.text);
      // A management-MCP/OAuth client credential is not this session.
      const delegated = await site.call("GET", "/v1/data-explorer/roots", undefined, {
        authorization: "Bearer ato_mcp_at_" + "a".repeat(48),
        origin: site.origin,
      });
      assertRefused(delegated, 403, "delegated_credential_not_allowed");
      // An App host never reaches the Coordinator's management API.
      const appHost = APP_HOST_SLUG + ".apps." + site.host;
      const fromAppHost = await get(site, "/v1/data-explorer/roots", aliceCookie, {
        host: appHost,
      });
      // Whatever the listener's App routing answers, it is never the
      // management API's payload.
      assert.notEqual(fromAppHost.status, 200);
      assert.ok(!fromAppHost.text.includes("roots"));
      // Exactly the listed methods and paths, nothing else.
      for (const [method, path, body] of [
        ["GET", "/v1/data-explorer", undefined],
        ["POST", "/v1/data-explorer/roots", {}],
        ["GET", "/v1/data-explorer/placements/dres_alice_mine", undefined],
        ["PUT", "/v1/data-explorer/resources/dres_alice_mine/apps", {}],
        ["POST", "/v1/data-explorer/contents?scope=user:x", {}],
        ["GET", "/v1/data-explorer/folders/dfol_x/children", undefined],
      ]) {
        const response =
          method === "GET"
            ? await site.call(method, path, undefined, {
                cookie: aliceCookie,
                origin: site.origin,
              })
            : await mutate(site, method, path, aliceCookie, body);
        assert.deepEqual([method, path, response.status], [method, path, 404], response.text);
      }
    });

    await t.test("roots name the person, every organization and 共有データ", async () => {
      const alice = await allowed("GET", "/roots", aliceCookie);
      assert.deepEqual(
        alice.roots.map((root) => [root.scope, root.kind, root.can_manage]),
        [
          ["user:" + aliceId, "user", true],
          ["organization:" + ORG, "organization", true],
          ["shared", "shared", false],
        ],
      );
      assert.equal(alice.roots[0].name, "owner");
      assert.equal(alice.roots[1].name, "Task Team");
      const bob = await allowed("GET", "/roots", bobCookie);
      assert.deepEqual(
        bob.roots.map((root) => [root.scope, root.can_manage]),
        [
          ["user:" + bobId, true],
          ["organization:" + ORG, false],
          ["shared", false],
        ],
      );
      const dave = await allowed("GET", "/roots", daveCookie);
      assert.deepEqual(
        dave.roots.map((root) => root.scope),
        ["user:" + daveId, "shared"],
      );
    });

    let workId;
    let reportId;
    let teamId;
    await t.test("creates a tree, renames it and places a Resource", async () => {
      const work = await allowed("POST", "/folders", aliceCookie, {
        scope: "user:" + aliceId,
        name: " Work ",
      });
      workId = work.folder.folder_id;
      assert.match(workId, /^dfol_/);
      assert.equal(work.folder.name, "Work");
      const reports = await allowed("POST", "/folders", aliceCookie, {
        scope: "user:" + aliceId,
        parent_id: workId,
        name: "Reports",
      });
      reportId = reports.folder.folder_id;
      const renamed = await allowed(
        "PATCH",
        "/folders/" + reportId,
        aliceCookie,
        { name: "Reports 2026" },
      );
      assert.equal(renamed.folder.name, "Reports 2026");
      const placed = await allowed(
        "PUT",
        "/placements/dres_alice_mine",
        aliceCookie,
        { folder_id: reportId },
      );
      assert.deepEqual(placed, {
        resource_id: "dres_alice_mine",
        folder_id: reportId,
      });
      const contents = await allowed(
        "GET",
        "/contents?scope=user:" + aliceId + "&folder=" + reportId,
        aliceCookie,
      );
      assert.deepEqual(
        contents.resources.map((row) => row.resource_id),
        ["dres_alice_mine"],
      );
      assert.equal(contents.resources[0].folder_id, reportId);
      assert.deepEqual(
        contents.path.map((entry) => entry.name),
        ["Work", "Reports 2026"],
      );
      assert.equal(contents.can_manage, true);
      const root = await allowed(
        "GET",
        "/contents?scope=user:" + aliceId + "&limit=100",
        aliceCookie,
      );
      assert.ok(!root.resources.some((row) => row.resource_id === "dres_alice_mine"));
      assert.ok(root.resources.some((row) => row.resource_id === "dres_alice_other"));
      // The folder's own metadata is what is listed, flat.
      const folders = await allowed(
        "GET",
        "/folders?scope=user:" + aliceId,
        aliceCookie,
      );
      assert.deepEqual(
        folders.folders.map((folder) => folder.name).sort(),
        ["Reports 2026", "Work"],
      );
    });

    await t.test("the organization scope is visible to members and arranged by admins", async () => {
      const bobFolders = await allowed(
        "GET",
        "/folders?scope=organization:" + ORG,
        bobCookie,
      );
      assert.equal(bobFolders.can_manage, false);
      const created = await api("POST", "/folders", bobCookie, {
        scope: "organization:" + ORG,
        name: "Member folder",
      });
      assertRefused(created, 403, "folder_forbidden");
      const carolFolders = await allowed(
        "GET",
        "/folders?scope=organization:" + ORG,
        carolCookie,
      );
      assert.equal(carolFolders.can_manage, true);
      const team = await allowed("POST", "/folders", carolCookie, {
        scope: "organization:" + ORG,
        name: "Team",
      });
      teamId = team.folder.folder_id;
      // A plain member holds no manage capability on the organization Resource.
      assertRefused(
        await api("PUT", "/placements/dres_org_board", bobCookie, {
          folder_id: teamId,
        }),
        403,
        "folder_forbidden",
      );
      const placed = await allowed(
        "PUT",
        "/placements/dres_org_board",
        carolCookie,
        { folder_id: teamId },
      );
      assert.equal(placed.folder_id, teamId);
      // The member sees the organization's board in the team folder.
      const inTeam = await allowed(
        "GET",
        "/contents?scope=organization:" + ORG + "&folder=" + teamId,
        bobCookie,
      );
      assert.deepEqual(
        inTeam.resources.map((row) => row.resource_id),
        ["dres_org_board"],
      );
      assert.equal(inTeam.folder.folder_id, teamId);
      // The organization board is reported by selfhost_org_port_resources,
      // which is why the member sees it as the organization's data.
      assert.equal(
        site.sql(
          "SELECT organization_id FROM selfhost_org_port_resources WHERE resource_id='dres_org_board'",
        )[0].organization_id,
        ORG,
      );
      // Another scope's folder cannot receive this scope's folder or Resource.
      assertRefused(
        await api("PATCH", "/folders/" + workId, aliceCookie, {
          parent_id: teamId,
        }),
        409,
        "folder_scope_mismatch",
      );
      assertRefused(
        await api("PUT", "/placements/dres_alice_other", aliceCookie, {
          folder_id: teamId,
        }),
        409,
        "folder_scope_mismatch",
      );
    });

    await t.test("one person's tree and a non-member's organization stay out of reach", async () => {
      assertRefused(
        await api("GET", "/folders?scope=user:" + aliceId, bobCookie),
        404,
        "folder_not_found",
      );
      assertRefused(
        await api("GET", "/contents?scope=user:" + aliceId, bobCookie),
        404,
        "folder_not_found",
      );
      assertRefused(
        await api("GET", "/contents?scope=organization:" + ORG, daveCookie),
        404,
        "folder_not_found",
      );
      assertRefused(
        await api("GET", "/folders?scope=nonsense", aliceCookie),
        400,
        "invalid_scope",
      );
      assertRefused(
        await api("GET", "/contents?scope=user:" + aliceId + "&sort=sideways", aliceCookie),
        400,
        "invalid_list_query",
      );
      assertRefused(
        await api("GET", "/contents?scope=user:" + aliceId + "&folder=dfol_missing", aliceCookie),
        404,
        "folder_not_found",
      );
    });

    await t.test("search finds folders in every visible scope and readable Resources", async () => {
      const found = await allowed("GET", "/search?q=report", aliceCookie);
      assert.deepEqual(
        found.folders.map((folder) => [folder.name, folder.scope]),
        [["Reports 2026", "user:" + aliceId]],
      );
      assert.equal(found.folders[0].path.length, 2);
      const orgFolder = await allowed("GET", "/search?q=Team", bobCookie);
      assert.deepEqual(
        orgFolder.folders.map((folder) => [folder.name, folder.scope]),
        [["Team", "organization:" + ORG]],
      );
      const board = await allowed(
        "GET",
        "/search?q=" + encodeURIComponent("Task Team"),
        bobCookie,
      );
      assert.ok(
        board.resources.some((row) => row.resource_id === "dres_org_board"),
      );
      // Bob's own search never shows Alice's personal Resource.
      const privateSearch = await allowed("GET", "/search?q=Alpha", bobCookie);
      assert.deepEqual(privateSearch.resources, []);
      const missingQuery = await api("GET", "/search?q=", aliceCookie);
      assert.equal(missingQuery.status, 400);
    });

    await t.test("offers candidate Apps and stores the default one", async () => {
      const apps = await allowed(
        "GET",
        "/resources/dres_alice_mine/apps",
        aliceCookie,
      );
      assert.equal(apps.default_instance_id, null);
      const byId = new Map(
        apps.candidates.map((candidate) => [candidate.instance_id, candidate]),
      );
      assert.deepEqual([...byId.keys()].sort(), ["cinst-board", "cinst-reader"]);
      assert.equal(byId.get("cinst-board").connected, true);
      assert.equal(byId.get("cinst-reader").connected, false);
      assert.equal(byId.get("cinst-board").display_name, "Task Board");
      const set = await allowed(
        "PUT",
        "/resources/dres_alice_mine/default-app",
        aliceCookie,
        { instance_id: "cinst-reader" },
      );
      assert.equal(set.default_instance_id, "cinst-reader");
      assert.equal(
        (
          await allowed("GET", "/resources/dres_alice_mine/apps", aliceCookie)
        ).default_instance_id,
        "cinst-reader",
      );
      // Only a candidate may become the default.
      assertRefused(
        await api("PUT", "/resources/dres_alice_mine/default-app", aliceCookie, {
          instance_id: "cinst-nope",
        }),
        409,
        "app_not_candidate",
      );
      // A member who cannot read the Resource cannot ask for Apps either.
      assertRefused(
        await api("GET", "/resources/dres_alice_mine/apps", bobCookie),
        404,
        "data_resource_unavailable",
      );
      const cleared = await allowed(
        "PUT",
        "/resources/dres_alice_mine/default-app",
        aliceCookie,
        { instance_id: null },
      );
      assert.equal(cleared.default_instance_id, null);
    });

    await t.test("deleting a folder moves its Resources instead of deleting them", async () => {
      const deleted = await allowed("DELETE", "/folders/" + workId, aliceCookie);
      assert.deepEqual(deleted, {
        deleted_folders: 2,
        moved_resources: 1,
        moved_to: null,
      });
      const contents = await allowed(
        "GET",
        "/contents?scope=user:" + aliceId + "&limit=100",
        aliceCookie,
      );
      const item = contents.resources.find(
        (row) => row.resource_id === "dres_alice_mine",
      );
      assert.equal(item.folder_id, null);
      assert.equal(
        site.sql("SELECT status FROM data_resources WHERE id='dres_alice_mine'")[0]
          .status,
        "active",
      );
    });

    await t.test("a suspended account is refused like every self-hosted route", async () => {
      site.sql(
        "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,datetime('now'))",
        bobId,
      );
      const response = await api("GET", "/roots", bobCookie);
      assertRefused(response, 403, "account_suspended");
      site.sql("DELETE FROM selfhost_user_suspensions WHERE user_id=?", bobId);
    });

    await t.test("a restart on the same directory keeps folders and placements", async () => {
      const persisted = await allowed("POST", "/folders", aliceCookie, {
        scope: "user:" + aliceId,
        name: "Persisted",
      });
      const persistedChild = await allowed("POST", "/folders", aliceCookie, {
        scope: "user:" + aliceId,
        parent_id: persisted.folder.folder_id,
        name: "Persisted child",
      });
      await allowed("PUT", "/placements/dres_alice_other", aliceCookie, {
        folder_id: persistedChild.folder.folder_id,
      });
      const before = store();
      assert.ok(before.folders.length >= 3, JSON.stringify(before));
      assert.deepEqual(
        before.placements.map((row) => row.resource_id).sort(),
        ["dres_alice_other", "dres_org_board"],
      );
      await site.stop();
      await site.start();
      assert.deepEqual(store(), before);
      // The placement written before the restart is served again.
      const afterRestart = await allowed(
        "GET",
        "/contents?scope=user:" + aliceId + "&folder=" +
          persistedChild.folder.folder_id,
        aliceCookie,
      );
      assert.deepEqual(
        afterRestart.resources.map((row) => row.resource_id),
        ["dres_alice_other"],
      );
      // The re-created session still works and the tree is served from disk.
      const folders = await allowed(
        "GET",
        "/folders?scope=organization:" + ORG,
        carolCookie,
      );
      assert.equal(folders.can_manage, true);
      assert.deepEqual(
        folders.folders.map((folder) => folder.name),
        ["Team"],
      );
      const teamId = folders.folders[0].folder_id;
      const contents = await allowed(
        "GET",
        "/contents?scope=organization:" + ORG + "&folder=" + teamId,
        bobCookie,
      );
      assert.deepEqual(
        contents.resources.map((row) => row.resource_id),
        ["dres_org_board"],
      );
    });

    await site.assertNoSecretsLogged();
  },
);
