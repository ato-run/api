/**
 * The first-party Data Explorer API on a self-hosted Coordinator.
 *
 * One installation, several signed-in people and a seeded directory. The fixture
 * rows are what the upload/validation and provisioning paths write; the server
 * owns every table before it starts. What is under test is the
 * /v1/data-resources entrance: who may list, inspect, read, export, rename,
 * delete and revoke, and what it refuses.
 *
 * Rows under test, all seeded before the server starts:
 *
 *   dres_alice_alpha   Alice personal, one connected App (Task Board)
 *   dres_alice_bravo   Alice personal
 *   dres_alice_zulu    Alice personal
 *   dres_alice_shared  Alice personal; Bob a full document grant, Carol an
 *                      operation-only grant
 *   dres_org_board     organization-owned (org-task); Alice owner, Bob member,
 *                      Carol admin
 *   dres_org_delete    organization-owned scratch Resource for the delete path
 *   dres_remote        a relay pointer (remote authority) owned by Alice
 *   dres_bob_private   Bob personal, invisible to everyone else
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
const SHARED_DOCUMENT = JSON.stringify({ marker: "shared-body" });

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

/** The session token behind the cookie, as a plain HTTP client presents it. */
function tokenOf(cookie) {
  return decodeURIComponent(cookie.slice(cookie.indexOf("=") + 1));
}

/** A same-origin GET (the entrance requires the first-party origin). */
function get(site, path, cookie, headers = {}) {
  return site.call("GET", path, undefined, {
    ...(cookie ? { cookie } : {}),
    origin: site.origin,
    ...headers,
  });
}

/** A same-origin mutation (the listener sets no Origin for non-GET by itself). */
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

async function listPage(site, cookie, query = "") {
  const response = await get(site, "/v1/data-resources" + query, cookie);
  assert.equal(response.status, 200, response.text);
  return response.json;
}

/** Follow next_cursor until it is null, asserting no duplicate row. */
async function allPages(site, cookie, query) {
  const rows = [];
  let cursor = null;
  for (let page = 0; page < 20; page += 1) {
    const separator = query.includes("?") ? "&" : "?";
    const body = await listPage(
      site,
      cookie,
      query + (cursor ? separator + "after=" + cursor : ""),
    );
    rows.push(...body.resources);
    if (!body.next_cursor) return rows;
    assert.notEqual(body.next_cursor, cursor, "the cursor advances");
    cursor = body.next_cursor;
  }
  throw new Error("pagination did not terminate");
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
  // The provisioning path revokes the storage owner's personal stand-in grant:
  // every member, the creator included, reaches the Resource through the
  // organization grant and their current membership only.
  site.sql(
    "UPDATE data_resource_grants SET status='revoked' WHERE id=?",
    "grant-self-" + spec.id,
  );
  // The ownership and grant triggers stamp updated_at with the current time;
  // the fixture date is what the sort assertions name.
  site.sql(
    "UPDATE data_resources SET updated_at=? WHERE id=?",
    spec.updatedAt,
    spec.id,
  );
}

test(
  "the Data Explorer entrance lists, inspects and manages only what the person may access",
  { timeout: 300000 },
  async (t) => {
    const site = await installation(t, { ATO_DATA_RESOURCES: "on" });
    const passwords = new Map([
      [BOB, BOB_PASSWORD],
      [CAROL, CAROL_PASSWORD],
      [DAVE, DAVE_PASSWORD],
    ]);
    for (const [email, password] of passwords) {
      const created = await site.cli(["create-user", email, "--name", email.split("@")[0]], password + "\n");
      assert.equal(created.status, 0, created.stderr);
    }
    const userId = (email) => site.sql("SELECT id FROM user WHERE email=?", email)[0].id;
    const aliceId = site.sql("SELECT id FROM user WHERE email=?", site.email)[0].id;
    const bobId = userId(BOB);
    const carolId = userId(CAROL);
    const daveId = userId(DAVE);
    const personName = (id) =>
      site.sql("SELECT COALESCE(name,email) AS name FROM user WHERE id=?", id)[0].name;

    // ── The fixture: organizations, an App, the Resources, grants, a binding ─
    site.sql(
      "INSERT INTO organization(id,name,slug) VALUES(?,?,?)",
      ORG,
      "Task Team",
      "task-team",
    );
    site.sql("INSERT INTO member(id,organizationId,userId,role) VALUES(?,?,?,'owner')", "member-alice", ORG, aliceId);
    site.sql("INSERT INTO member(id,organizationId,userId,role) VALUES(?,?,?,'member')", "member-bob", ORG, bobId);
    site.sql("INSERT INTO member(id,organizationId,userId,role) VALUES(?,?,?,'admin')", "member-carol", ORG, carolId);

    site.sql("INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES('compute-board',?,'local_upload','Task Board')", aliceId);
    site.sql("INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES('schema-board','compute-board','rev','mat')");
    site.sql("INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES('cinst-board',?,'compute-board','schema-board',?)", aliceId, APP_HOST_SLUG);
    site.sql("INSERT INTO compute_instance_members(instance_id,user_id,role) VALUES('cinst-board',?,'owner')", aliceId);
    site.sql("INSERT INTO compute_schema_data_ports(schema_id,port_name,protocol_ref,max_access,scope,required) VALUES('schema-board','tasks','ato.data.json@1','read_write','user',1)");

    seedDocumentResource(site, {
      id: "dres_alice_alpha",
      ownerId: aliceId,
      displayName: "Alpha Board",
      updatedAt: "2026-11-01 00:00:01",
    });
    seedDocumentResource(site, {
      id: "dres_alice_bravo",
      ownerId: aliceId,
      displayName: "Bravo Notes",
      updatedAt: "2026-11-03 00:00:00",
    });
    seedDocumentResource(site, {
      id: "dres_alice_zulu",
      ownerId: aliceId,
      displayName: "Zulu Tasks",
      updatedAt: "2026-11-02 00:00:00",
    });
    seedDocumentResource(site, {
      id: "dres_alice_shared",
      ownerId: aliceId,
      displayName: "Shared Board",
      updatedAt: "2026-11-04 00:00:00",
      document: SHARED_DOCUMENT,
    });
    seedOrganizationResource(site, {
      id: "dres_org_board",
      ownerId: aliceId,
      displayName: "Task Team",
      updatedAt: "2026-11-05 00:00:00",
      organizationId: ORG,
    });
    seedOrganizationResource(site, {
      id: "dres_org_delete",
      ownerId: aliceId,
      displayName: "Team Scratch",
      updatedAt: "2026-11-06 00:00:00",
      organizationId: ORG,
    });
    seedDocumentResource(site, {
      id: "dres_bob_private",
      ownerId: bobId,
      displayName: "Bob Private",
      updatedAt: "2026-11-08 00:00:00",
    });

    site.sql(
      "INSERT INTO data_relay_origins(id,user_id,token_hash,origin_epoch) VALUES('relay-main',?,'hash',0)",
      aliceId,
    );
    site.sql(
      "INSERT INTO data_resources(id,owner_kind,owner_id,billing_user_id,lifecycle,protocol_ref,backend_kind,display_name,listing_mode,authority_kind,relay_origin_id,remote_resource_id,updated_at) VALUES('dres_remote','user',?,?,'independent','todo.board@1','document','Remote Board','listed','relay','relay-main','remote-board','2026-11-07 00:00:00')",
      aliceId,
      aliceId,
    );
    site.sql(
      "INSERT INTO data_resource_grants(id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,can_manage,granted_by_user_id) VALUES('grant-self-remote','dres_remote','user',?,1,1,1,1,?)",
      aliceId,
      aliceId,
    );

    // One App connected to Alice's Alpha Board through a user-scope Binding.
    site.sql(
      "INSERT INTO instance_data_bindings(id,instance_id,port_name,resource_id,approved_schema_id,scope,user_id,max_access,approved_by_user_id,parent_grant_id) VALUES('binding-alice-board','cinst-board','tasks','dres_alice_alpha','schema-board','user',?,'read_write',?,'grant-self-dres_alice_alpha')",
      aliceId,
      aliceId,
    );

    // The grants under test: Bob a full document grant, Carol an operation-only
    // grant that lists exactly one operation.
    site.sql(
      "INSERT INTO data_resource_grants(id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,can_manage,granted_by_user_id) VALUES('grant-bob-full','dres_alice_shared','user',?,1,0,1,0,?)",
      bobId,
      aliceId,
    );
    site.sql(
      "INSERT INTO data_resource_grants(id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,can_manage,scope_kind,granted_by_user_id) VALUES('grant-carol-ops','dres_alice_shared','user',?,1,0,0,0,'operations',?)",
      carolId,
      aliceId,
    );
    site.sql(
      "INSERT INTO data_resource_operation_grants(resource_id,grant_id,operation) VALUES('dres_alice_shared','grant-carol-ops','todo_list')",
    );

    // The ownership, grant and binding triggers stamp updated_at with the
    // moment of the write; the fixture dates are what the sort assertions name.
    for (const [id, updatedAt] of [
      ["dres_alice_alpha", "2026-11-01 00:00:01"],
      ["dres_alice_bravo", "2026-11-03 00:00:00"],
      ["dres_alice_zulu", "2026-11-02 00:00:00"],
      ["dres_alice_shared", "2026-11-04 00:00:00"],
      ["dres_org_board", "2026-11-05 00:00:00"],
      ["dres_org_delete", "2026-11-06 00:00:00"],
      ["dres_bob_private", "2026-11-08 00:00:00"],
      ["dres_remote", "2026-11-07 00:00:00"],
    ])
      site.sql("UPDATE data_resources SET updated_at=? WHERE id=?", updatedAt, id);
    for (const [id, updatedAt] of [
      ["dres_alice_alpha", "2026-11-01 00:00:01"],
      ["dres_alice_bravo", "2026-11-03 00:00:00"],
      ["dres_alice_zulu", "2026-11-02 00:00:00"],
      ["dres_alice_shared", "2026-11-04 00:00:00"],
      ["dres_org_board", "2026-11-05 00:00:00"],
      ["dres_org_delete", "2026-11-06 00:00:00"],
      ["dres_bob_private", "2026-11-08 00:00:00"],
      ["dres_remote", "2026-11-07 00:00:00"],
    ])
      site.sql("UPDATE data_document_heads SET updated_at=? WHERE resource_id=?", updatedAt, id);

    await site.start();
    const aliceCookie = await signIn(site, site.email, site.password);
    const bobCookie = await signIn(site, BOB, BOB_PASSWORD);
    const carolCookie = await signIn(site, CAROL, CAROL_PASSWORD);
    const daveCookie = await signIn(site, DAVE, DAVE_PASSWORD);

    await t.test("only the first-party session may call the entrance", async () => {
      const signedOut = await get(site, "/v1/data-resources");
      assert.deepEqual([signedOut.status, signedOut.json.error], [
        401,
        "auth_required",
      ]);
      const noOrigin = await site.call("GET", "/v1/data-resources", undefined, {
        cookie: aliceCookie,
      });
      assert.deepEqual([noOrigin.status, noOrigin.json], [
        403,
        { error: "first_party_origin_required" },
      ]);
      // The same session as a Bearer is accepted, exactly as the rest of the
      // self-hosted API accepts it.
      const bearer = await site.call("GET", "/v1/data-resources", undefined, {
        authorization: "Bearer " + tokenOf(aliceCookie),
        origin: site.origin,
      });
      assert.equal(bearer.status, 200, bearer.text);
      // A management-MCP/OAuth client credential is not this installation's
      // session: requireAuth refuses the delegated prefix.
      const delegated = await site.call("GET", "/v1/data-resources", undefined, {
        authorization: "Bearer ato_mcp_at_" + "a".repeat(48),
        origin: site.origin,
      });
      assert.deepEqual([delegated.status, delegated.json], [
        403,
        { error: "delegated_credential_not_allowed" },
      ]);
      // An App host never reaches the Coordinator's management API.
      const appHost = APP_HOST_SLUG + ".apps." + site.host;
      const fromAppHost = await get(site, "/v1/data-resources", aliceCookie, {
        host: appHost,
      });
      assert.notEqual(fromAppHost.status, 200);
      assert.ok(!fromAppHost.text.includes("next_cursor"));
      // A mutation from another origin is refused before any service runs.
      const crossOrigin = await site.call(
        "PATCH",
        "/v1/data-resources/dres_alice_alpha",
        { display_name: "Hijacked", expected_epoch: 0 },
        { cookie: aliceCookie, origin: "https://evil.example.invalid" },
      );
      assert.deepEqual([crossOrigin.status, crossOrigin.json], [
        403,
        { error: "origin_rejected" },
      ]);
      // Nothing that connects a Resource to an App is served here.
      for (const [method, path, body] of [
        ["POST", "/v1/data-resources", { display_name: "New" }],
        ["POST", "/v1/data-resources/dres_alice_alpha/operations", {}],
        ["POST", "/v1/data-resources/dres_alice_alpha/grants", {}],
        ["GET", "/v1/data-resources/instances/cinst-board/requirements"],
      ]) {
        const response = await mutate(site, method, path, aliceCookie, body);
        assert.deepEqual([path, response.status], [path, 404]);
      }
    });

    await t.test("the list contains only accessible Resources", async () => {
      const aliceList = await listPage(site, aliceCookie, "?limit=100");
      const aliceIds = aliceList.resources.map((row) => row.resource_id);
      assert.deepEqual(aliceIds.sort(), [
        "dres_alice_alpha",
        "dres_alice_bravo",
        "dres_alice_shared",
        "dres_alice_zulu",
        "dres_org_board",
        "dres_org_delete",
        "dres_remote",
      ]);
      const bobList = await listPage(site, bobCookie, "?limit=100");
      assert.deepEqual(bobList.resources.map((row) => row.resource_id).sort(), [
        "dres_bob_private",
        "dres_org_board",
        "dres_org_delete",
      ]);
      const daveList = await listPage(site, daveCookie, "?limit=100");
      assert.deepEqual(daveList.resources, []);
    });

    await t.test("each item names its owner, type and connected App count", async () => {
      const body = await listPage(site, aliceCookie, "?limit=100");
      const byId = new Map(body.resources.map((row) => [row.resource_id, row]));
      assert.deepEqual(byId.get("dres_alice_alpha").owner, {
        kind: "personal",
        display_name: personName(aliceId),
      });
      assert.equal(byId.get("dres_alice_alpha").protocol_ref, "ato.data.json@1");
      assert.equal(byId.get("dres_alice_alpha").connected_app_count, 1);
      assert.deepEqual(byId.get("dres_alice_alpha").connected_apps, [
        { instance_id: "cinst-board", display_name: "Task Board" },
      ]);
      assert.equal(byId.get("dres_alice_alpha").updated_at, "2026-11-01 00:00:01");
      assert.deepEqual(byId.get("dres_org_board").owner, {
        kind: "organization",
        display_name: "Task Team",
      });
      assert.equal(byId.get("dres_org_board").connected_app_count, 0);
      assert.deepEqual(byId.get("dres_org_board").connected_apps, []);
      assert.deepEqual(byId.get("dres_remote").owner, {
        kind: "remote",
        display_name: personName(aliceId),
      });
    });

    await t.test("pagination is bounded and the cursor advances", async () => {
      const rows = await allPages(site, aliceCookie, "?limit=3");
      assert.equal(rows.length, 7);
      assert.equal(new Set(rows.map((row) => row.resource_id)).size, 7);
      const first = await listPage(site, aliceCookie, "?limit=2");
      assert.equal(first.resources.length, 2);
      assert.ok(first.next_cursor);
      const second = await listPage(
        site,
        aliceCookie,
        "?limit=2&after=" + first.next_cursor,
      );
      assert.equal(second.resources.length, 2);
      assert.notEqual(
        second.resources[0].resource_id,
        first.resources[0].resource_id,
      );
      for (const query of ["?limit=0", "?limit=101", "?sort=sideways"]) {
        const response = await get(site, "/v1/data-resources" + query, aliceCookie);
        assert.deepEqual([query, response.status], [query, 400]);
      }
      const badCursor = await get(
        site,
        "/v1/data-resources?sort=updated_desc&after=garbage",
        aliceCookie,
      );
      assert.deepEqual([badCursor.status, badCursor.json], [
        400,
        { error: "invalid_list_cursor" },
      ]);
    });

    await t.test("search, filters and sort run before pagination", async () => {
      const search = await listPage(site, aliceCookie, "?q=BOARD&limit=100");
      assert.deepEqual(search.resources.map((row) => row.resource_id).sort(), [
        "dres_alice_alpha",
        "dres_alice_shared",
        "dres_remote",
      ]);
      const one = await listPage(site, aliceCookie, "?q=alpha&limit=100");
      assert.deepEqual(one.resources.map((row) => row.resource_id), [
        "dres_alice_alpha",
      ]);
      const personal = await listPage(site, aliceCookie, "?owner=personal&limit=100");
      assert.deepEqual(personal.resources.map((row) => row.owner.kind), [
        "personal",
        "personal",
        "personal",
        "personal",
      ]);
      const organization = await listPage(
        site,
        aliceCookie,
        "?owner=organization&limit=100",
      );
      assert.deepEqual(organization.resources.map((row) => row.owner.kind), [
        "organization",
        "organization",
      ]);
      // 共有データ is what the team (and, below, another person) shares with the
      // viewer; マイデータ is the viewer's own. A remote pointer is the narrower
      // authority-kind filter, not the whole shared view.
      const shared = await listPage(site, aliceCookie, "?owner=shared&limit=100");
      assert.deepEqual(shared.resources.map((row) => row.resource_id), [
        "dres_org_board",
        "dres_org_delete",
      ]);
      const remote = await listPage(site, aliceCookie, "?owner=remote&limit=100");
      assert.deepEqual(remote.resources.map((row) => row.resource_id), [
        "dres_remote",
      ]);
      const protocol = await listPage(
        site,
        aliceCookie,
        "?protocol=todo.board@1&limit=100",
      );
      assert.deepEqual(protocol.resources.map((row) => row.resource_id), [
        "dres_remote",
      ]);
      const nameAsc = await allPages(site, aliceCookie, "?sort=name_asc&limit=2");
      assert.deepEqual(nameAsc.map((row) => row.display_name), [
        "Alpha Board",
        "Bravo Notes",
        "Remote Board",
        "Shared Board",
        "Task Team",
        "Team Scratch",
        "Zulu Tasks",
      ]);
      const updatedDesc = await allPages(
        site,
        aliceCookie,
        "?sort=updated_desc&limit=2",
      );
      assert.deepEqual(updatedDesc.slice(0, 2).map((row) => row.display_name), [
        "Remote Board",
        "Team Scratch",
      ]);
      assert.equal(updatedDesc.length, 7);
      assert.equal(new Set(updatedDesc.map((row) => row.resource_id)).size, 7);
    });

    await t.test("a personal Resource is the owner's alone", async () => {
      const read = await get(site, "/v1/data-resources/dres_alice_alpha", aliceCookie);
      assert.equal(read.status, 200, read.text);
      assert.deepEqual(read.json.document, { value: 1, marker: "document-body" });
      for (const [method, path, body] of [
        ["GET", "/v1/data-resources/dres_alice_alpha"],
        ["GET", "/v1/data-resources/dres_alice_alpha/details"],
        ["GET", "/v1/data-resources/dres_alice_alpha/export"],
        ["DELETE", "/v1/data-resources/dres_alice_alpha", { expected_epoch: 0, confirmed_bindings: 0 }],
      ]) {
        const response = await mutate(site, method, path, bobCookie, body);
        assert.deepEqual([method, path, response.status], [method, path, 404]);
        assert.equal(response.json.error, "data_resource_unavailable");
      }
      // Rename answers its own conflict code when the manage authorization is
      // absent, exactly as the hosted route does.
      const rename = await mutate(
        site,
        "PATCH",
        "/v1/data-resources/dres_alice_alpha",
        bobCookie,
        { display_name: "Hijacked", expected_epoch: 0 },
      );
      assert.deepEqual([rename.status, rename.json], [
        409,
        { error: "data_resource_conflict" },
      ]);
    });

    await t.test("details carry connections, grants and viewer_can", async () => {
      const owner = await get(
        site,
        "/v1/data-resources/dres_alice_alpha/details",
        aliceCookie,
      );
      assert.equal(owner.status, 200, owner.text);
      assert.deepEqual(owner.json.viewer_can, {
        read: true,
        manage: true,
        delete: true,
        export: true,
      });
      assert.deepEqual(owner.json.connected_apps, [
        {
          binding_id: "binding-alice-board",
          instance_id: "cinst-board",
          app_display_name: "Task Board",
          port_name: "tasks",
          scope: "user",
          max_access: "read_write",
          scope_kind: "document",
          operations: [],
        },
      ]);
      const selfGrant = owner.json.grants.items.find(
        (item) => item.grant_id === "grant-self-dres_alice_alpha",
      );
      assert.deepEqual(selfGrant.permissions, {
        read: true,
        write: true,
        connect: true,
        manage: true,
      });
      assert.equal(owner.json.grants.hidden_count, 0);
      assert.equal(owner.json.binding_count, 1);

      const full = await get(
        site,
        "/v1/data-resources/dres_alice_shared/details",
        bobCookie,
      );
      assert.equal(full.status, 200, full.text);
      assert.deepEqual(full.json.viewer_can, {
        read: true,
        manage: false,
        delete: false,
        export: true,
      });
      assert.deepEqual(
        full.json.grants.items.map((item) => item.grant_id),
        ["grant-bob-full"],
      );
      assert.equal(full.json.grants.hidden_count, 2);
    });

    await t.test("a full grant may read and export but not manage", async () => {
      const read = await get(site, "/v1/data-resources/dres_alice_shared", bobCookie);
      assert.equal(read.status, 200, read.text);
      assert.deepEqual(read.json.document, { marker: "shared-body" });
      const exported = await get(
        site,
        "/v1/data-resources/dres_alice_shared/export",
        bobCookie,
      );
      assert.equal(exported.status, 200);
      assert.equal(exported.headers["content-type"], "application/zip");
      const readable = await get(
        site,
        "/v1/data-resources/dres_alice_shared/description",
        bobCookie,
      );
      assert.equal(readable.status, 200, readable.text);
      const epoch = (await get(
        site,
        "/v1/data-resources/dres_alice_shared/details",
        aliceCookie,
      )).json.access_epoch;
      const rename = await mutate(
        site,
        "PATCH",
        "/v1/data-resources/dres_alice_shared",
        bobCookie,
        { display_name: "Hijacked", expected_epoch: epoch },
      );
      assert.deepEqual([rename.status, rename.json], [
        409,
        { error: "data_resource_conflict" },
      ]);
      const remove = await mutate(
        site,
        "DELETE",
        "/v1/data-resources/dres_alice_shared",
        bobCookie,
        { expected_epoch: epoch, confirmed_bindings: 0 },
      );
      assert.deepEqual([remove.status, remove.json], [
        404,
        { error: "data_resource_unavailable" },
      ]);
      const editDescription = await mutate(
        site,
        "PUT",
        "/v1/data-resources/dres_alice_shared/description",
        bobCookie,
        { description: "{}", expected_version: 0 },
      );
      assert.deepEqual([editDescription.status, editDescription.json], [
        404,
        { error: "data_resource_unavailable" },
      ]);
    });

    await t.test("an operation-only grant never yields the document", async () => {
      for (const path of [
        "/v1/data-resources/dres_alice_shared",
        "/v1/data-resources/dres_alice_shared/export",
        "/v1/data-resources/dres_alice_shared/details",
      ]) {
        const response = await get(site, path, carolCookie);
        assert.deepEqual([path, response.status], [path, 404]);
        assert.equal(response.json.error, "data_resource_unavailable");
        assert.ok(
          !response.text.includes("shared-body"),
          "no document bytes on an operation-only grant",
        );
      }
    });

    await t.test("another person's document grant is in the shared view", async () => {
      // 共有データ is what another person shared with the viewer: the grant is
      // document-scoped, so the document itself is readable (and the details
      // say so). The owner is a person, named without their e-mail address.
      const bobShared = await listPage(site, bobCookie, "?owner=shared&limit=100");
      const sharedItem = bobShared.resources.find(
        (row) => row.resource_id === "dres_alice_shared",
      );
      assert.ok(sharedItem, "the document grant appears in the shared view");
      assert.deepEqual(sharedItem.owner, { kind: "user", display_name: "owner" });
      const details = await get(
        site,
        "/v1/data-resources/dres_alice_shared/details",
        bobCookie,
      );
      assert.equal(details.status, 200, details.text);
      assert.deepEqual(details.json.viewer_can, {
        read: true,
        manage: false,
        delete: false,
        export: true,
      });
      const document = await get(
        site,
        "/v1/data-resources/dres_alice_shared",
        bobCookie,
      );
      assert.equal(document.status, 200, document.text);
      assert.deepEqual(document.json.document, { marker: "shared-body" });
      // The default list is unchanged: a grant does not make the Resource the
      // viewer's own, so it stays out of the unfiltered directory.
      const bobDefault = await listPage(site, bobCookie, "?limit=100");
      assert.deepEqual(bobDefault.resources.map((row) => row.resource_id).sort(), [
        "dres_bob_private",
        "dres_org_board",
        "dres_org_delete",
      ]);
      // An operation-only grant gives no document read, so Carol never sees it.
      const carolShared = await listPage(site, carolCookie, "?owner=shared&limit=100");
      assert.ok(
        !carolShared.resources.some(
          (row) => row.resource_id === "dres_alice_shared",
        ),
      );
      // The storage owner's own pane is マイデータ, not 共有データ.
      const aliceShared = await listPage(site, aliceCookie, "?owner=shared&limit=100");
      assert.ok(
        !aliceShared.resources.some(
          (row) => row.resource_id === "dres_alice_shared",
        ),
      );
    });

    await t.test("the owner renames, edits the description and revokes a grant", async () => {
      const before = await get(
        site,
        "/v1/data-resources/dres_alice_alpha/details",
        aliceCookie,
      );
      const renamed = await mutate(
        site,
        "PATCH",
        "/v1/data-resources/dres_alice_alpha",
        aliceCookie,
        { display_name: "Alpha Board Renamed", expected_epoch: before.json.access_epoch },
      );
      assert.equal(renamed.status, 200, renamed.text);
      assert.equal(renamed.json.display_name, "Alpha Board Renamed");
      const written = await mutate(
        site,
        "PUT",
        "/v1/data-resources/dres_alice_shared/description",
        aliceCookie,
        { description: "{\"type\":\"object\"}", expected_version: 0 },
      );
      assert.equal(written.status, 200, written.text);
      const readable = await get(
        site,
        "/v1/data-resources/dres_alice_shared/description",
        bobCookie,
      );
      assert.equal(readable.json.description, "{\"type\":\"object\"}");
      const details = await get(
        site,
        "/v1/data-resources/dres_alice_shared/details",
        aliceCookie,
      );
      const revoked = await mutate(
        site,
        "DELETE",
        "/v1/data-resources/dres_alice_shared/grants/grant-bob-full",
        aliceCookie,
        { expected_epoch: details.json.access_epoch },
      );
      assert.deepEqual([revoked.status, revoked.json], [
        200,
        { status: "revoked" },
      ]);
      const after = await get(site, "/v1/data-resources/dres_alice_shared", bobCookie);
      assert.deepEqual([after.status, after.json], [
        404,
        { error: "data_resource_unavailable" },
      ]);
      // A revoked grant disappears from the shared view on the next request.
      const sharedAfterRevoke = await listPage(
        site,
        bobCookie,
        "?owner=shared&limit=100",
      );
      assert.ok(
        !sharedAfterRevoke.resources.some(
          (row) => row.resource_id === "dres_alice_shared",
        ),
      );
    });

    await t.test("an organization Resource follows the current membership", async () => {
      const memberRead = await get(
        site,
        "/v1/data-resources/dres_org_board",
        bobCookie,
      );
      assert.equal(memberRead.status, 200, memberRead.text);
      const memberDetails = await get(
        site,
        "/v1/data-resources/dres_org_board/details",
        bobCookie,
      );
      assert.equal(memberDetails.status, 200, memberDetails.text);
      assert.deepEqual(memberDetails.json.viewer_can, {
        read: true,
        manage: false,
        delete: false,
        export: true,
      });
      assert.ok(
        memberDetails.json.grants.items.some(
          (item) => item.subject_kind === "organization",
        ),
      );
      const memberRename = await mutate(
        site,
        "PATCH",
        "/v1/data-resources/dres_org_board",
        bobCookie,
        { display_name: "Member Rename", expected_epoch: memberDetails.json.access_epoch },
      );
      assert.deepEqual([memberRename.status, memberRename.json], [
        409,
        { error: "data_resource_conflict" },
      ]);
      const memberDelete = await mutate(
        site,
        "DELETE",
        "/v1/data-resources/dres_org_board",
        bobCookie,
        { expected_epoch: memberDetails.json.access_epoch, confirmed_bindings: 0 },
      );
      assert.deepEqual([memberDelete.status, memberDelete.json], [
        404,
        { error: "data_resource_unavailable" },
      ]);

      // The organization admin manages it; an outsider sees nothing.
      const adminDetails = await get(
        site,
        "/v1/data-resources/dres_org_board/details",
        carolCookie,
      );
      assert.equal(adminDetails.status, 200, adminDetails.text);
      assert.deepEqual(adminDetails.json.viewer_can, {
        read: true,
        manage: true,
        delete: true,
        export: true,
      });
      const adminRename = await mutate(
        site,
        "PATCH",
        "/v1/data-resources/dres_org_board",
        carolCookie,
        { display_name: "Task Team Renamed", expected_epoch: adminDetails.json.access_epoch },
      );
      assert.equal(adminRename.status, 200, adminRename.text);
      const adminDelete = await get(
        site,
        "/v1/data-resources/dres_org_delete/details",
        carolCookie,
      );
      const removedOrg = await mutate(
        site,
        "DELETE",
        "/v1/data-resources/dres_org_delete",
        carolCookie,
        { expected_epoch: adminDelete.json.access_epoch, confirmed_bindings: 0 },
      );
      assert.deepEqual([removedOrg.status, removedOrg.json], [
        200,
        { status: "deleted" },
      ]);
      for (const path of [
        "/v1/data-resources/dres_org_board",
        "/v1/data-resources/dres_org_board/details",
      ]) {
        const refused = await get(site, path, daveCookie);
        assert.deepEqual([path, refused.status], [path, 404]);
      }
      assert.deepEqual((await listPage(site, daveCookie, "?limit=100")).resources, []);
    });

    await t.test("a removed member loses the organization Resource at once", async () => {
      site.sql(
        "DELETE FROM member WHERE organizationId=? AND userId=?",
        ORG,
        bobId,
      );
      const read = await get(site, "/v1/data-resources/dres_org_board", bobCookie);
      assert.deepEqual([read.status, read.json], [
        404,
        { error: "data_resource_unavailable" },
      ]);
      const details = await get(
        site,
        "/v1/data-resources/dres_org_board/details",
        bobCookie,
      );
      assert.equal(details.status, 404);
      const list = await listPage(site, bobCookie, "?limit=100");
      assert.deepEqual(list.resources.map((row) => row.resource_id), [
        "dres_bob_private",
      ]);
    });

    await t.test("a remote Resource is inspected locally, never dialled", async () => {
      // The relay origin has no data capability, so any attempt to resolve the
      // remote authority would fail with 502. Listing and details must not.
      const list = await listPage(site, aliceCookie, "?owner=remote&limit=100");
      assert.equal(list.resources.length, 1);
      assert.deepEqual(list.resources[0].owner, {
        kind: "remote",
        display_name: personName(aliceId),
      });
      const details = await get(
        site,
        "/v1/data-resources/dres_remote/details",
        aliceCookie,
      );
      assert.equal(details.status, 200, details.text);
      assert.deepEqual(details.json.viewer_can, {
        read: true,
        manage: true,
        delete: true,
        export: false,
      });
      assert.equal(details.json.can_export, false);
      assert.ok(!details.text.includes("remote-board"), "no remote head is fetched");
      const read = await get(site, "/v1/data-resources/dres_remote", aliceCookie);
      assert.deepEqual([read.status, read.json], [
        502,
        { error: "data_authority_unavailable" },
      ]);
    });

    await t.test("an App's own internal state stays out of the Explorer's views", async () => {
      // The state an App keeps for itself (its filesystem) is owned by and
      // bound to the Instance and provisioned as internal.
      site.sql(
        "INSERT INTO data_resources(id,owner_kind,owner_id,billing_user_id,lifecycle,lifecycle_instance_id,protocol_ref,backend_kind,display_name,listing_mode,updated_at) VALUES('dres_app_state','instance','cinst-board',?,'instance_bound','cinst-board','ato.state.filesystem@1','document','Board state','internal','2026-11-09 00:00:00')",
        aliceId,
      );
      for (const owner of ["personal", "shared"]) {
        const view = await listPage(site, aliceCookie, `?owner=${owner}&limit=100`);
        assert.ok(
          !view.resources.some((row) => row.resource_id === "dres_app_state"),
          owner,
        );
      }
      const withInternal = await listPage(
        site,
        aliceCookie,
        "?owner=personal&internal=true&limit=100",
      );
      assert.ok(
        withInternal.resources.some((row) => row.resource_id === "dres_app_state"),
      );
      // Team data provisioned as internal is organization-owned and stays
      // (dres_org_board is seeded internal; the shared-view tests above list it).
      site.sql("DELETE FROM data_resources WHERE id='dres_app_state'");
    });

    await t.test("a row names first the App that does the most with the data", async () => {
      // A second App that only reads the board, with a name that sorts first.
      site.sql("INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES('compute-reader',?,'local_upload','Aardvark Calendar')", aliceId);
      site.sql("INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES('cinst-reader',?,'compute-reader','schema-board','reader-slug')", aliceId);
      site.sql("INSERT INTO compute_instance_members(instance_id,user_id,role) VALUES('cinst-reader',?,'owner')", aliceId);
      site.sql(
        "INSERT INTO instance_data_bindings(id,instance_id,port_name,resource_id,approved_schema_id,scope,user_id,max_access,approved_by_user_id,parent_grant_id) VALUES('binding-alice-reader','cinst-reader','tasks','dres_alice_alpha','schema-board','user',?,'read',?,'grant-self-dres_alice_alpha')",
        aliceId,
        aliceId,
      );
      const body = await listPage(site, aliceCookie, "?owner=personal&limit=100");
      const alpha = body.resources.find((row) => row.resource_id === "dres_alice_alpha");
      assert.deepEqual(alpha.connected_apps, [
        { instance_id: "cinst-board", display_name: "Task Board" },
        { instance_id: "cinst-reader", display_name: "Aardvark Calendar" },
      ]);
      site.sql("DELETE FROM instance_data_bindings WHERE id='binding-alice-reader'");
      site.sql("DELETE FROM compute_instance_members WHERE instance_id='cinst-reader'");
      site.sql("DELETE FROM compute_instances WHERE id='cinst-reader'");
      site.sql("DELETE FROM computes WHERE id='compute-reader'");
    });

    await t.test("the person's own data an App provisioned as internal is in My data", async () => {
      // A personal Task Board is user-owned, independent and internal.
      site.sql(
        "INSERT INTO data_resources(id,owner_kind,owner_id,billing_user_id,lifecycle,protocol_ref,backend_kind,display_name,listing_mode,updated_at) VALUES('dres_alice_board','user',?,?,'independent','todo.board@1','document','Task Board','internal','2026-11-09 00:00:00')",
        aliceId,
        aliceId,
      );
      const mine = await listPage(site, aliceCookie, "?owner=personal&limit=100");
      assert.ok(mine.resources.some((row) => row.resource_id === "dres_alice_board"));
      // It is Alice's alone, and the list without a view keeps its contract.
      const bobs = await listPage(site, bobCookie, "?owner=personal&limit=100");
      assert.ok(!bobs.resources.some((row) => row.resource_id === "dres_alice_board"));
      const bobShared = await listPage(site, bobCookie, "?owner=shared&limit=100");
      assert.ok(!bobShared.resources.some((row) => row.resource_id === "dres_alice_board"));
      const plain = await listPage(site, aliceCookie, "?limit=100");
      assert.ok(!plain.resources.some((row) => row.resource_id === "dres_alice_board"));
      site.sql("DELETE FROM data_resources WHERE id='dres_alice_board'");
    });

    await t.test("the organization owner revokes the organization grant from the Explorer", async () => {
      const before = await get(
        site,
        "/v1/data-resources/dres_org_board/details",
        aliceCookie,
      );
      assert.equal(before.status, 200, before.text);
      const revoked = await mutate(
        site,
        "DELETE",
        "/v1/data-resources/dres_org_board/organization-grants/grant-org-dres_org_board",
        aliceCookie,
        { expected_epoch: before.json.access_epoch },
      );
      // The organization-grant revoke answers with the revoked grant's id.
      assert.deepEqual([revoked.status, revoked.json], [
        200,
        { grant_id: "grant-org-dres_org_board" },
      ]);
      const after = await get(
        site,
        "/v1/data-resources/dres_org_board/details",
        aliceCookie,
      );
      assert.equal(after.status, 200, after.text);
      assert.ok(
        !(after.json.grants?.items ?? []).some(
          (grant) =>
            grant.grant_id === "grant-org-dres_org_board" && grant.status === "active",
        ),
        JSON.stringify(after.json.grants),
      );
    });

    await t.test("a suspended account is refused like the other routes", async () => {
      site.sql(
        "INSERT INTO selfhost_user_suspensions(user_id,suspended_at,suspended_by) VALUES(?,datetime('now'),?)",
        bobId,
        aliceId,
      );
      const list = await get(site, "/v1/data-resources", bobCookie);
      assert.deepEqual([list.status, list.json], [
        403,
        { error: "account_suspended" },
      ]);
      const read = await get(site, "/v1/data-resources/dres_bob_private", bobCookie);
      assert.deepEqual([read.status, read.json], [
        403,
        { error: "account_suspended" },
      ]);
    });
  },
);
