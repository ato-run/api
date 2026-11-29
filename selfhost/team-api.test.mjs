/**
 * A team's owners and admins manage their own team.
 *
 * A team is an existing organization. This suite drives the real Coordinator
 * over its listening sockets: it signs in as the host administrator, an owner,
 * an admin, a member and an outsider, then exercises
 * /v1/selfhost/teams/:teamId exactly as the tests of the other entrances do.
 *
 * The rules under test are the ones the design makes specific: the caller's
 * CURRENT role is read on every request, only an owner may give or take owner,
 * the last owner stays, a manager shares only an App they own, app-account
 * links only reach this team's members on this team's Apps, a suspended person
 * is refused, a non-member sees no team, and every mutation records a team
 * event with the actor's session.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import { installation } from "./auth-harness.mjs";

const TEAMS = "/v1/selfhost/teams";
const ADMIN = "/v1/selfhost/admin";

/** Rows an Instance needs: ownership is the only thing the Library reads here. */
function seedInstance(site, instanceId, ownerUserId) {
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload',?)",
    "compute-" + instanceId,
    ownerUserId,
    "App " + instanceId,
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)",
    "schema-" + instanceId,
    "compute-" + instanceId,
    "portable:test-bundle",
    "portable_static_test",
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)",
    instanceId,
    ownerUserId,
    "compute-" + instanceId,
    "schema-" + instanceId,
    instanceId,
  );
}

// Better Auth limits password sign-ins to three in a ten-second window per
// client. The suite signs in as several people; pace them rather than widen a
// limit the product keeps on purpose.
let recentSignIns = 0;
async function signIn(site, address, password) {
  if (recentSignIns >= 3) {
    await new Promise((done) => setTimeout(done, 11_000));
    recentSignIns = 0;
  }
  recentSignIns += 1;
  return site.call("POST", "/api/auth/sign-in/email", {
    email: address,
    password,
  });
}

/**
 * A plain HTTP client: no Origin, no Cookie and no Sec-Fetch-Site, exactly as
 * a Harness or curl would send. The session travels as a Bearer token.
 */
function plainCall(site, method, path, { headers = {}, body } = {}) {
  return new Promise((accept, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port: site.port,
        path,
        method,
        headers: { host: site.host, ...headers },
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
          accept({
            status: response.statusCode,
            headers: response.headers,
            text,
            json,
          });
        });
      },
    );
    req.on("error", reject);
    req.end(
      body === undefined
        ? undefined
        : typeof body === "string"
          ? body
          : JSON.stringify(body),
    );
  });
}

/** The Bearer token behind a session cookie: the cookie value is the token. */
function bearerOf(cookie) {
  const value = cookie.slice(cookie.indexOf("=") + 1);
  return decodeURIComponent(value);
}

test("a team's owners and admins manage the team and nothing outside it", { timeout: 240000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call, sql, email: hostEmail, password: hostPassword } = site;
  const hostOwner = sql("SELECT user_id FROM selfhost_host_owner")[0].user_id;
  const TEAM_APP = "cinst-team-app";
  const OTHER_APP = "cinst-other-app";

  // Every account exists before the team API is used: creating accounts stays
  // the host administrator's own power.
  async function createUser(address, name) {
    const password = randomBytes(24).toString("hex");
    site.secrets.add(password);
    const created = await site.cli(
      ["create-user", address, "--name", name],
      password + "\n",
    );
    assert.equal(created.status, 0, created.stderr);
    const [row] = sql("SELECT id FROM user WHERE email=?", address);
    return { id: row.id, email: address, password };
  }

  const teamOwner = await createUser("owner@team.invalid", "Team Owner");
  const teamAdmin = await createUser("admin@team.invalid", "Team Admin");
  const teamMember = await createUser("member@team.invalid", "Team Member");
  const invited = await createUser("invited@team.invalid", "Invited Person");
  const otherOwner = await createUser("other@team.invalid", "Other Owner");
  const stranger = await createUser("stranger@team.invalid", "Stranger");

  seedInstance(site, TEAM_APP, teamAdmin.id);
  seedInstance(site, OTHER_APP, otherOwner.id);
  await site.start();

  const hostLogin = await signIn(site, hostEmail, hostPassword);
  assert.equal(hostLogin.status, 200, hostLogin.text);
  const adminCookie = site.sessionCookie(hostLogin);
  const asAdmin = (method, path, body) =>
    call(method, ADMIN + path, body, { cookie: adminCookie });

  /** Sign in and return both the cookie and the API path helper it uses. */
  async function signInAs(account) {
    const response = await signIn(site, account.email, account.password);
    assert.equal(response.status, 200, response.text);
    const cookie = site.sessionCookie(response);
    return {
      cookie,
      call: (method, path, body, headers = {}) =>
        call(method, TEAMS + path, body, { cookie, ...headers }),
    };
  }

  const owner = await signInAs(teamOwner);
  const admin = await signInAs(teamAdmin);
  const member = await signInAs(teamMember);
  const outsider = await signInAs(stranger);

  const createdTeam = await asAdmin("POST", "/organizations", {
    name: "Alpha Team",
    owner_user_id: teamOwner.id,
  });
  assert.equal(createdTeam.status, 201, createdTeam.text);
  const teamId = createdTeam.json.organization.id;
  // The roster the test starts from: an owner, an admin and a member.
  assert.equal(
    (
      await asAdmin("POST", "/organizations/" + teamId + "/members", {
        user_id: teamAdmin.id,
        role: "admin",
      })
    ).status,
    201,
  );
  assert.equal(
    (
      await asAdmin("POST", "/organizations/" + teamId + "/members", {
        user_id: teamMember.id,
        role: "member",
      })
    ).status,
    201,
  );

  await t.test("signed-out callers and non-members see no team", async () => {
    assert.deepEqual((await call("GET", TEAMS + "/" + teamId)).json, {
      error: "auth_required",
    });
    const missing = await outsider.call("GET", "/" + teamId);
    assert.deepEqual([missing.status, missing.json], [
      404,
      { error: "team_not_found" },
    ]);
    const refused = await outsider.call("PATCH", "/" + teamId, {
      name: "Hijacked",
    });
    assert.deepEqual([refused.status, refused.json], [
      404,
      { error: "team_not_found" },
    ]);
    assert.equal(
      sql("SELECT name FROM organization WHERE id=?", teamId)[0].name,
      "Alpha Team",
    );
  });

  await t.test("any current member reads the team, and only a manager changes it", async () => {
    const read = await member.call("GET", "/" + teamId);
    assert.equal(read.status, 200, read.text);
    const team = read.json.team;
    assert.deepEqual(Object.keys(team).sort(), [
      "apps",
      "id",
      "members",
      "my_role",
      "name",
    ]);
    assert.equal(team.id, teamId);
    assert.equal(team.name, "Alpha Team");
    assert.equal(team.my_role, "member");
    assert.deepEqual(
      team.members.map((entry) => [
        entry.email,
        entry.name,
        entry.role,
      ]),
      [
        ["admin@team.invalid", "Team Admin", "admin"],
        ["member@team.invalid", "Team Member", "member"],
        ["owner@team.invalid", "Team Owner", "owner"],
      ],
    );
    assert.deepEqual(Object.keys(team.members[0]).sort(), [
      "email",
      "image",
      "name",
      "role",
      "user_id",
    ]);
    // No one in this fixture has set an account picture.
    assert.equal(team.members[0].image, null);
    assert.deepEqual(team.apps, []);

    const mutations = [
      ["PATCH", "/" + teamId, { name: "Member Renamed" }],
      ["POST", "/" + teamId + "/members", { user_id: invited.id }],
      [
        "PATCH",
        "/" + teamId + "/members/" + teamMember.id,
        { role: "admin" },
      ],
      ["DELETE", "/" + teamId + "/members/" + teamMember.id],
      ["PUT", "/" + teamId + "/apps/" + TEAM_APP],
      ["DELETE", "/" + teamId + "/apps/" + TEAM_APP],
      ["GET", "/" + teamId + "/apps/" + TEAM_APP + "/accounts"],
      [
        "PUT",
        "/" + teamId + "/apps/" + TEAM_APP + "/accounts/" + teamMember.id,
        { account: "member-account" },
      ],
    ];
    for (const [method, path, body] of mutations) {
      const refused = await member.call(method, path, body);
      assert.deepEqual([refused.status, refused.json], [
        403,
        { error: "manager_required" },
      ]);
    }
    // Nothing the member attempted changed the roster or the name.
    assert.equal(
      sql("SELECT name FROM organization WHERE id=?", teamId)[0].name,
      "Alpha Team",
    );
    assert.deepEqual(
      sql(
        "SELECT role FROM member WHERE organizationId=? AND userId=?",
        teamId,
        teamMember.id,
      ).map((row) => row.role),
      ["member"],
    );
  });

  await t.test("an admin renames, adds, changes roles and removes members", async () => {
    const renamed = await admin.call("PATCH", "/" + teamId, {
      name: "Alpha Renamed",
    });
    assert.equal(renamed.status, 200, renamed.text);
    assert.equal(renamed.json.team.name, "Alpha Renamed");
    assert.equal(
      sql("SELECT name FROM organization WHERE id=?", teamId)[0].name,
      "Alpha Renamed",
    );

    // The account must already exist; the team entrance cannot create one.
    const unknown = await admin.call("POST", "/" + teamId + "/members", {
      email: "nobody@team.invalid",
    });
    assert.deepEqual([unknown.status, unknown.json], [
      404,
      { error: "account_not_found" },
    ]);

    const added = await admin.call("POST", "/" + teamId + "/members", {
      email: invited.email,
      role: "member",
    });
    assert.equal(added.status, 201, added.text);
    assert.ok(
      added.json.team.members.some(
        (entry) => entry.user_id === invited.id && entry.role === "member",
      ),
    );
    const duplicate = await admin.call(
      "POST",
      "/" + teamId + "/members",
      { user_id: invited.id },
    );
    assert.deepEqual([duplicate.status, duplicate.json], [
      409,
      { error: "already_member" },
    ]);

    // An admin moves people between member and admin.
    const promoted = await admin.call(
      "PATCH",
      "/" + teamId + "/members/" + invited.id,
      { role: "admin" },
    );
    assert.equal(promoted.status, 200, promoted.text);
    assert.equal(
      promoted.json.team.members.find((entry) => entry.user_id === invited.id)
        .role,
      "admin",
    );
    const demoted = await admin.call(
      "PATCH",
      "/" + teamId + "/members/" + invited.id,
      { role: "member" },
    );
    assert.equal(demoted.json.team.members.find((entry) => entry.user_id === invited.id).role, "member");

    // Giving or taking owner is not an admin's decision.
    const grantOwner = await admin.call(
      "PATCH",
      "/" + teamId + "/members/" + teamMember.id,
      { role: "owner" },
    );
    assert.deepEqual([grantOwner.status, grantOwner.json], [
      403,
      { error: "owner_required" },
    ]);
    const takeOwner = await admin.call(
      "PATCH",
      "/" + teamId + "/members/" + teamOwner.id,
      { role: "member" },
    );
    assert.deepEqual([takeOwner.status, takeOwner.json], [
      403,
      { error: "owner_required" },
    ]);
    const removeOwner = await admin.call(
      "DELETE",
      "/" + teamId + "/members/" + teamOwner.id,
    );
    assert.deepEqual([removeOwner.status, removeOwner.json], [
      403,
      { error: "owner_required" },
    ]);
    const addOwner = await admin.call("POST", "/" + teamId + "/members", {
      user_id: stranger.id,
      role: "owner",
    });
    assert.deepEqual([addOwner.status, addOwner.json], [
      403,
      { error: "owner_required" },
    ]);

    const removed = await admin.call(
      "DELETE",
      "/" + teamId + "/members/" + invited.id,
    );
    assert.equal(removed.status, 204, removed.text);
    assert.equal(
      sql(
        "SELECT count(*) AS n FROM member WHERE organizationId=? AND userId=?",
        teamId,
        invited.id,
      )[0].n,
      0,
    );
  });

  await t.test("the last owner cannot be demoted or removed", async () => {
    const demote = await owner.call(
      "PATCH",
      "/" + teamId + "/members/" + teamOwner.id,
      { role: "member" },
    );
    assert.deepEqual([demote.status, demote.json], [
      409,
      { error: "last_owner" },
    ]);
    const remove = await owner.call(
      "DELETE",
      "/" + teamId + "/members/" + teamOwner.id,
    );
    assert.deepEqual([remove.status, remove.json], [
      409,
      { error: "last_owner" },
    ]);
  });

  await t.test("an owner gives and takes owner; the last owner rule still holds", async () => {
    const grant = await owner.call(
      "PATCH",
      "/" + teamId + "/members/" + teamAdmin.id,
      { role: "owner" },
    );
    assert.equal(grant.status, 200, grant.text);
    assert.equal(
      sql(
        "SELECT count(*) AS n FROM member WHERE organizationId=? AND role='owner'",
        teamId,
      )[0].n,
      2,
    );
    // The new owner may now demote the original one.
    const demote = await admin.call(
      "PATCH",
      "/" + teamId + "/members/" + teamOwner.id,
      { role: "member" },
    );
    assert.equal(demote.status, 200, demote.text);
    assert.equal(
      sql(
        "SELECT role FROM member WHERE organizationId=? AND userId=?",
        teamId,
        teamOwner.id,
      )[0].role,
      "member",
    );
    // The only remaining owner cannot leave the team without an owner.
    const lastDemote = await admin.call(
      "PATCH",
      "/" + teamId + "/members/" + teamAdmin.id,
      { role: "member" },
    );
    assert.deepEqual([lastDemote.status, lastDemote.json], [
      409,
      { error: "last_owner" },
    ]);
    // Restore the starting roster: owner and admin.
    assert.equal(
      (
        await admin.call(
          "PATCH",
          "/" + teamId + "/members/" + teamOwner.id,
          { role: "owner" },
        )
      ).status,
      200,
    );
    assert.equal(
      (
        await owner.call(
          "PATCH",
          "/" + teamId + "/members/" + teamAdmin.id,
          { role: "admin" },
        )
      ).status,
      200,
    );
  });

  await t.test("an admin shares an App they own, never somebody else's", async () => {
    const shared = await admin.call("PUT", "/" + teamId + "/apps/" + TEAM_APP);
    assert.equal(shared.status, 200, shared.text);
    assert.deepEqual(shared.json.team.apps, [
      {
        instance_id: TEAM_APP,
        name: "App " + TEAM_APP,
        owner_user_id: teamAdmin.id,
      },
    ]);
    assert.deepEqual(
      sql(
        "SELECT organization_id AS id FROM compute_instance_organizations WHERE instance_id=?",
        TEAM_APP,
      ).map((row) => row.id),
      [teamId],
    );

    const foreign = await admin.call(
      "PUT",
      "/" + teamId + "/apps/" + OTHER_APP,
    );
    assert.deepEqual([foreign.status, foreign.json], [
      403,
      { error: "instance_owner_required" },
    ]);
    assert.equal(
      sql(
        "SELECT count(*) AS n FROM compute_instance_organizations WHERE instance_id=?",
        OTHER_APP,
      )[0].n,
      0,
    );

    // Every member sees the shared App, and only this team does.
    const read = await member.call("GET", "/" + teamId);
    assert.deepEqual(read.json.team.apps, [
      {
        instance_id: TEAM_APP,
        name: "App " + TEAM_APP,
        owner_user_id: teamAdmin.id,
      },
    ]);
  });

  await t.test("app accounts link only this team's members on its Apps", async () => {
    const linked = await admin.call(
      "PUT",
      "/" + teamId + "/apps/" + TEAM_APP + "/accounts/" + teamMember.id,
      { account: "member-account" },
    );
    assert.equal(linked.status, 200, linked.text);
    assert.deepEqual(linked.json, {
      account: {
        user_id: teamMember.id,
        email: teamMember.email,
        account: "member-account",
      },
    });
    assert.deepEqual(
      sql(
        "SELECT user_id,account,source FROM selfhost_app_accounts WHERE instance_id=?",
        TEAM_APP,
      ).map((row) => ({ ...row })),
      [
        {
          user_id: teamMember.id,
          account: "member-account",
          source: "admin",
        },
      ],
    );

    // The listing covers every member, with the unlinked ones empty.
    const listed = await admin.call(
      "GET",
      "/" + teamId + "/apps/" + TEAM_APP + "/accounts",
    );
    assert.equal(listed.status, 200, listed.text);
    assert.deepEqual(listed.json.accounts, [
      {
        user_id: teamAdmin.id,
        email: teamAdmin.email,
        account: null,
      },
      {
        user_id: teamMember.id,
        email: teamMember.email,
        account: "member-account",
      },
      {
        user_id: teamOwner.id,
        email: teamOwner.email,
        account: null,
      },
    ]);

    // A manager may not reach a person outside the team, nor an App outside
    // the team's shares.
    const strangerLink = await admin.call(
      "PUT",
      "/" + teamId + "/apps/" + TEAM_APP + "/accounts/" + stranger.id,
      { account: "stranger-account" },
    );
    assert.deepEqual([strangerLink.status, strangerLink.json], [
      404,
      { error: "member_not_found" },
    ]);
    const unshared = await admin.call(
      "PUT",
      "/" + teamId + "/apps/" + OTHER_APP + "/accounts/" + teamMember.id,
      { account: "elsewhere-account" },
    );
    assert.deepEqual([unshared.status, unshared.json], [
      404,
      { error: "not_shared" },
    ]);
    const listUnshared = await admin.call(
      "GET",
      "/" + teamId + "/apps/" + OTHER_APP + "/accounts",
    );
    assert.deepEqual([listUnshared.status, listUnshared.json], [
      404,
      { error: "not_shared" },
    ]);

    const invalid = await admin.call(
      "PUT",
      "/" + teamId + "/apps/" + TEAM_APP + "/accounts/" + teamMember.id,
      { account: "bad account" },
    );
    assert.deepEqual([invalid.status, invalid.json], [
      400,
      { error: "invalid_account" },
    ]);
    const duplicate = await admin.call(
      "PUT",
      "/" + teamId + "/apps/" + TEAM_APP + "/accounts/" + teamMember.id,
      { account: "another-account" },
    );
    assert.deepEqual([duplicate.status, duplicate.json], [
      409,
      { error: "already_linked" },
    ]);
    const taken = await admin.call(
      "PUT",
      "/" + teamId + "/apps/" + TEAM_APP + "/accounts/" + teamOwner.id,
      { account: "member-account" },
    );
    assert.deepEqual([taken.status, taken.json], [
      409,
      { error: "account_taken" },
    ]);

    const removed = await admin.call(
      "DELETE",
      "/" + teamId + "/apps/" + TEAM_APP + "/accounts/" + teamMember.id,
    );
    assert.equal(removed.status, 204, removed.text);
    assert.equal(
      sql(
        "SELECT count(*) AS n FROM selfhost_app_accounts WHERE instance_id=?",
        TEAM_APP,
      )[0].n,
      0,
    );
    const again = await admin.call(
      "DELETE",
      "/" + teamId + "/apps/" + TEAM_APP + "/accounts/" + teamMember.id,
    );
    assert.deepEqual([again.status, again.json], [
      404,
      { error: "not_linked" },
    ]);
  });

  await t.test("a suspended manager is refused on the next request", async () => {
    sql(
      "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
      teamAdmin.id,
      new Date().toISOString(),
    );
    try {
      const read = await admin.call("GET", "/" + teamId);
      assert.deepEqual([read.status, read.json], [
        403,
        { error: "account_suspended" },
      ]);
      const rename = await admin.call("PATCH", "/" + teamId, {
        name: "Suspended Rename",
      });
      assert.deepEqual([rename.status, rename.json], [
        403,
        { error: "account_suspended" },
      ]);
    } finally {
      sql(
        "DELETE FROM selfhost_user_suspensions WHERE user_id=?",
        teamAdmin.id,
      );
    }
    assert.equal((await admin.call("GET", "/" + teamId)).status, 200);
  });

  await t.test("a role change takes effect on the next request", async () => {
    const demoted = await owner.call(
      "PATCH",
      "/" + teamId + "/members/" + teamAdmin.id,
      { role: "member" },
    );
    assert.equal(demoted.status, 200, demoted.text);
    const refused = await admin.call("PATCH", "/" + teamId, {
      name: "Demoted Rename",
    });
    assert.deepEqual([refused.status, refused.json], [
      403,
      { error: "manager_required" },
    ]);
    // The roster read reflects the new role at once, too.
    assert.equal(
      (await admin.call("GET", "/" + teamId)).json.team.my_role,
      "member",
    );
    assert.equal(
      (
        await owner.call(
          "PATCH",
          "/" + teamId + "/members/" + teamAdmin.id,
          { role: "admin" },
        )
      ).status,
      200,
    );
    assert.equal(
      (
        await admin.call("PATCH", "/" + teamId, {
          name: "Alpha Renamed",
        })
      ).status,
      200,
    );
  });

  await t.test("a host administrator keeps every power in the team", async () => {
    const renamed = await asAdmin("GET", "/organizations");
    const before = renamed.json.organizations.find(
      (entry) => entry.id === teamId,
    );
    assert.ok(before);
    const viaTeam = await call(
      "PATCH",
      TEAMS + "/" + teamId,
      { name: "Alpha Host" },
      { cookie: adminCookie },
    );
    assert.equal(viaTeam.status, 200, viaTeam.text);
    assert.equal(viaTeam.json.team.name, "Alpha Host");
    assert.equal(viaTeam.json.team.my_role, null);

    // A host administrator shares an App they do not own, and links accounts.
    const shared = await call(
      "PUT",
      TEAMS + "/" + teamId + "/apps/" + OTHER_APP,
      undefined,
      { cookie: adminCookie },
    );
    assert.equal(shared.status, 200, shared.text);
    const linked = await call(
      "PUT",
      TEAMS + "/" + teamId + "/apps/" + OTHER_APP + "/accounts/" + teamMember.id,
      { account: "host-linked" },
      { cookie: adminCookie },
    );
    assert.equal(linked.status, 200, linked.text);
    assert.equal(
      sql(
        "SELECT account FROM selfhost_app_accounts WHERE instance_id=? AND user_id=?",
        OTHER_APP,
        teamMember.id,
      )[0].account,
      "host-linked",
    );
    const unshared = await call(
      "DELETE",
      TEAMS + "/" + teamId + "/apps/" + OTHER_APP,
      undefined,
      { cookie: adminCookie },
    );
    assert.equal(unshared.status, 204, unshared.text);

    // And may give owner, which an admin could not.
    const grant = await call(
      "PATCH",
      TEAMS + "/" + teamId + "/members/" + stranger.id,
      { role: "owner" },
      { cookie: adminCookie },
    );
    assert.equal(grant.status, 404, "the stranger is not a member yet");
    assert.equal(
      (
        await call(
          "POST",
          TEAMS + "/" + teamId + "/members",
          { user_id: stranger.id, role: "member" },
          { cookie: adminCookie },
        )
      ).status,
      201,
    );
    const ownerNow = await call(
      "PATCH",
      TEAMS + "/" + teamId + "/members/" + stranger.id,
      { role: "owner" },
      { cookie: adminCookie },
    );
    assert.equal(ownerNow.status, 200, ownerNow.text);
    assert.equal(
      (
        await call(
          "DELETE",
          TEAMS + "/" + teamId + "/members/" + stranger.id,
          undefined,
          { cookie: adminCookie },
        )
      ).status,
      204,
    );
  });

  await t.test("a Bearer client without Origin is allowed; a cross-site browser is not", async () => {
    const token = bearerOf(admin.cookie);
    const read = await plainCall(site, "GET", TEAMS + "/" + teamId, {
      headers: { authorization: "Bearer " + token },
    });
    assert.equal(read.status, 200, read.text);
    const renamed = await plainCall(site, "PATCH", TEAMS + "/" + teamId, {
      headers: {
        authorization: "Bearer " + token,
        "content-type": "application/json",
      },
      body: { name: "Alpha Bearer" },
    });
    assert.equal(renamed.status, 200, renamed.text);
    assert.equal(
      sql("SELECT name FROM organization WHERE id=?", teamId)[0].name,
      "Alpha Bearer",
    );
    const crossOrigin = await owner.call(
      "PATCH",
      "/" + teamId,
      { name: "Cross Site" },
      { origin: "https://evil.example.invalid" },
    );
    assert.deepEqual([crossOrigin.status, crossOrigin.json], [
      403,
      { error: "origin_rejected" },
    ]);
    assert.equal(
      (
        await owner.call("PATCH", "/" + teamId, { name: "Alpha Renamed" })
      ).status,
      200,
    );
  });

  await t.test("every team mutation is recorded with the actor and its session", async () => {
    const events = sql(
      "SELECT actor_user_id,actor_session_id,action,detail_json FROM selfhost_admin_events ORDER BY created_at,rowid",
    );
    const teamEvents = events.filter((event) => {
      if (!event.detail_json) return false;
      try {
        return JSON.parse(event.detail_json).via === "team";
      } catch {
        return false;
      }
    });
    assert.ok(teamEvents.length > 10, "the team actions are recorded");
    for (const event of teamEvents) {
      assert.ok(event.actor_user_id, "a team action names its actor");
      assert.ok(event.actor_session_id, "a team action names its session");
      assert.equal(JSON.parse(event.detail_json).team_id, teamId);
    }
    const [adminSession] = sql(
      "SELECT id FROM session WHERE userId=? ORDER BY createdAt DESC LIMIT 1",
      teamAdmin.id,
    );
    const rename = teamEvents.find(
      (event) =>
        event.action === "organization.rename" &&
        event.actor_user_id === teamAdmin.id,
    );
    assert.ok(rename, "an admin's rename is recorded");
    assert.equal(rename.actor_session_id, adminSession.id);
    assert.deepEqual(JSON.parse(rename.detail_json), {
      name: "Alpha Renamed",
      team_id: teamId,
      via: "team",
    });
    const linked = teamEvents.find(
      (event) =>
        event.action === "app.link_account" &&
        event.actor_user_id === teamAdmin.id,
    );
    assert.ok(linked, "an app account link is recorded");
    assert.equal(JSON.parse(linked.detail_json).account, "member-account");
    // A CLI action keeps its own shape: it is not a team entrance action.
    const cliTeamish = events.find(
      (event) =>
        event.action === "organization.add_member" &&
        event.actor_user_id === null,
    );
    assert.equal(cliTeamish, undefined);
    site.assertNoSecretsLogged();
  });
});
