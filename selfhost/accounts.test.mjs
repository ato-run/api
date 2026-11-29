import assert from "node:assert/strict";
import test from "node:test";
import { randomBytes } from "node:crypto";
import { installation } from "./auth-harness.mjs";

const ADMIN = "/v1/selfhost/admin";
const INSTANCE = "cinst-accounts";
const HOST_SLUG = "cinst-accounts";

/** The rows an Instance needs, owned by ownerUserId, outside the API. */
function seedInstance(site, instanceId, hostSlug, ownerUserId) {
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload','Accounts App')",
    "compute-" + instanceId,
    ownerUserId,
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)",
    "schema-" + instanceId,
    "compute-" + instanceId,
    "revision-" + instanceId,
    "materialization-" + instanceId,
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)",
    instanceId,
    ownerUserId,
    "compute-" + instanceId,
    "schema-" + instanceId,
    hostSlug,
  );
}

function signIn(site, address, password) {
  return site.call("POST", "/api/auth/sign-in/email", { email: address, password });
}

test("the host CLI records people, memberships and events", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call, sql, email, cli } = site;
  const owner = sql("SELECT user_id FROM selfhost_host_owner")[0]?.user_id;
  assert.ok(owner, "create-owner records the host owner");
  assert.deepEqual(
    sql("SELECT user_id FROM admin_users WHERE is_active=1").map((row) => row.user_id),
    [owner],
  );
  seedInstance(site, INSTANCE, HOST_SLUG, owner);
  await site.start();

  const personEmail = "alex@example.invalid";
  const personPassword = randomBytes(24).toString("hex");
  site.secrets.add(personPassword);
  const organization = JSON.parse(
    (await cli(["create-org", "Support", "--owner", email])).stdout,
  );
  assert.ok(organization.organization_id);
  assert.equal(organization.slug, "support");
  assert.deepEqual(
    sql(
      "SELECT userId, role FROM member WHERE organizationId=?",
      organization.organization_id,
    ).map((row) => ({ ...row })),
    [{ userId: owner, role: "owner" }],
  );

  await t.test("create-user still reads a password from stdin without flags", async () => {
    const refused = await cli(["create-user", "nopassword@example.invalid"], "");
    assert.notEqual(refused.status, 0);
    assert.match(refused.stderr, /Password must be one line/);
    assert.doesNotMatch(refused.stderr, /^\s+at\s/m);
    assert.equal(
      sql("SELECT count(*) AS n FROM user WHERE email='nopassword@example.invalid'")[0].n,
      0,
    );
  });

  await t.test("create-user takes a name, a title, organizations and Apps", async () => {
    const created = await cli(
      [
        "create-user",
        personEmail,
        "--name",
        "Alex",
        "--title",
        " サポート担当 ",
        "--org",
        organization.organization_id + ":member",
        "--app",
        INSTANCE,
      ],
      personPassword + "\n",
    );
    assert.equal(created.status, 0, created.stderr);
    assert.equal(created.stdout.trim().split("\n").length, 1);
    assert.match(created.stdout, /Created the user alex@example\.invalid/);
    const [person] = sql("SELECT id, name FROM user WHERE email=?", personEmail);
    assert.equal(person.name, "Alex");
    assert.deepEqual(
      { ...sql("SELECT title FROM selfhost_user_profiles WHERE user_id=?", person.id)[0] },
      { title: "サポート担当" },
    );
    assert.deepEqual(
      sql("SELECT role FROM member WHERE organizationId=? AND userId=?", organization.organization_id, person.id)
        .map((row) => ({ ...row })),
      [{ role: "member" }],
    );
    assert.deepEqual(
      sql("SELECT role FROM compute_instance_members WHERE instance_id=? AND user_id=?", INSTANCE, person.id)
        .map((row) => ({ ...row })),
      [{ role: "editor" }],
    );
    const duplicate = await cli(["create-user", personEmail], personPassword + "\n");
    assert.notEqual(duplicate.status, 0);
    assert.match(duplicate.stderr, /already has that email address/);
    const tooLong = await cli(
      ["create-user", "longtitle@example.invalid", "--title", "x".repeat(121), "--no-password"],
    );
    assert.notEqual(tooLong.status, 0);
    assert.match(tooLong.stderr, /at most 120/);
    assert.equal(
      sql("SELECT count(*) AS n FROM user WHERE email='longtitle@example.invalid'")[0].n,
      0,
    );
  });

  await t.test("create-user --no-password makes an account without a credential", async () => {
    const created = await cli(["create-user", "nopassword@example.invalid", "--no-password"]);
    assert.equal(created.status, 0, created.stderr);
    const [person] = sql("SELECT id FROM user WHERE email='nopassword@example.invalid'");
    assert.ok(person);
    assert.equal(
      sql("SELECT count(*) AS n FROM account WHERE userId=?", person.id)[0].n,
      0,
    );
  });

  await t.test("list-users shows name, title, admin, owner and suspension", async () => {
    const listed = JSON.parse((await cli(["list-users"])).stdout);
    const person = listed.find((entry) => entry.email === personEmail);
    assert.deepEqual(Object.keys(person), [
      "id",
      "email",
      "verified",
      "name",
      "title",
      "is_admin",
      "is_owner",
      "suspended_at",
    ]);
    assert.equal(person.name, "Alex");
    assert.equal(person.title, "サポート担当");
    assert.equal(person.is_admin, false);
    assert.equal(person.is_owner, false);
    assert.equal(person.suspended_at, null);
    const hostOwner = listed.find((entry) => entry.email === email);
    assert.equal(hostOwner.is_admin, true);
    assert.equal(hostOwner.is_owner, true);
  });

  await t.test("set-user-profile changes and clears the title", async () => {
    const renamed = await cli(["set-user-profile", personEmail, "--name", "Alexandra"]);
    assert.equal(renamed.status, 0, renamed.stderr);
    assert.equal(JSON.parse(renamed.stdout).name, "Alexandra");
    const cleared = await cli(["set-user-profile", personEmail, "--clear-title"]);
    assert.equal(cleared.status, 0, cleared.stderr);
    assert.equal(JSON.parse(cleared.stdout).title, null);
    assert.equal(
      sql("SELECT count(*) AS n FROM selfhost_user_profiles")[0].n,
      0,
    );
    const both = await cli([
      "set-user-profile",
      personEmail,
      "--title",
      "x",
      "--clear-title",
    ]);
    assert.notEqual(both.status, 0);
    assert.match(both.stderr, /Usage: set-user-profile/);
  });

  await t.test("every CLI mutation records one event and no secret value", async () => {
    const events = JSON.parse((await cli(["list-admin-events"])).stdout);
    assert.ok(events.length > 0);
    const [person] = sql("SELECT id FROM user WHERE email=?", personEmail);
    const created = events.find(
      (event) => event.action === "user.create" && event.target_id === person.id,
    );
    assert.ok(created, "the CLI create-user event is recorded");
    assert.equal(created.actor, null, "a CLI action has no signed-in actor");
    assert.ok(
      events.some((event) => event.action === "organization.create"),
      "create-org records an event",
    );
    assert.ok(
      events.some(
        (event) => event.action === "user.update_profile" && event.target_id === person.id,
      ),
      "set-user-profile records an event",
    );
    // Nothing secret ever reaches detail_json.
    const details = sql("SELECT detail_json FROM selfhost_admin_events")
      .map((row) => row.detail_json ?? "")
      .join("\n");
    for (const secret of site.secrets)
      assert.equal(details.includes(secret), false, "a secret reached the events");
    assert.doesNotMatch(details, /passwordHash|credential/i);
  });

  await t.test("only an administrator sees the administrator surface", async () => {
    assert.deepEqual((await call("GET", ADMIN + "/users")).json, {
      error: "auth_required",
    });
    const personLogin = await signIn(site, personEmail, personPassword);
    assert.equal(personLogin.status, 200);
    const personCookie = site.sessionCookie(personLogin);
    const refused = await call("GET", ADMIN + "/users", undefined, {
      cookie: personCookie,
    });
    assert.deepEqual([refused.status, refused.json], [403, { error: "admin_required" }]);
  });

  await t.test("the host owner row is backfilled from one admin_users row", async () => {
    sql("DELETE FROM selfhost_host_owner");
    const restored = await cli(["list-users"]);
    assert.equal(restored.status, 0, restored.stderr);
    assert.deepEqual(
      sql("SELECT user_id FROM selfhost_host_owner").map((row) => row.user_id),
      [owner],
    );
    // Two active administrators are ambiguous: nothing is guessed.
    const [person] = sql("SELECT id FROM user WHERE email=?", personEmail);
    sql(
      "INSERT INTO admin_users(id,user_id,is_active) VALUES('second-admin',?,1)",
      person.id,
    );
    sql("DELETE FROM selfhost_host_owner");
    assert.equal((await cli(["list-users"])).status, 0);
    assert.deepEqual(sql("SELECT user_id FROM selfhost_host_owner"), []);
    // Leave the installation coherent for the rest of the run.
    sql("DELETE FROM admin_users WHERE id='second-admin'");
    assert.equal((await cli(["list-users"])).status, 0);
    assert.deepEqual(
      sql("SELECT user_id FROM selfhost_host_owner").map((row) => row.user_id),
      [owner],
    );
  });

  site.assertNoSecretsLogged();
});

test("the administrator REST API manages people, organizations and Apps", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call, sql, email, password } = site;
  const owner = sql("SELECT user_id FROM selfhost_host_owner")[0].user_id;
  seedInstance(site, INSTANCE, HOST_SLUG, owner);
  seedInstance(site, "cinst-other", "cinst-other", owner);
  await site.start();
  const login = await signIn(site, email, password);
  assert.equal(login.status, 200, login.text);
  const adminCookie = site.sessionCookie(login);
  const asAdmin = (method, path, body, headers = {}) =>
    call(method, ADMIN + path, body, { cookie: adminCookie, ...headers });
  /** The signed-in non-administrator's cookie, for the refusal check below. */
  let nonAdminCookie;

  await t.test("signed out, non-admin and cross-origin requests are refused", async () => {
    assert.deepEqual((await call("GET", ADMIN + "/users")).json, {
      error: "auth_required",
    });
    const personEmail = "viewer@example.invalid";
    const personPassword = randomBytes(24).toString("hex");
    site.secrets.add(personPassword);
    assert.equal(
      (await site.cli(["create-user", personEmail], personPassword + "\n")).status,
      0,
    );
    const personLogin = await signIn(site, personEmail, personPassword);
    const personCookie = site.sessionCookie(personLogin);
    nonAdminCookie = personCookie;
    const nonAdmin = await call("GET", ADMIN + "/users", undefined, {
      cookie: personCookie,
    });
    assert.deepEqual([nonAdmin.status, nonAdmin.json], [403, { error: "admin_required" }]);
    const crossOrigin = await asAdmin("POST", "/users", {}, {
      origin: "https://evil.example.invalid",
    });
    assert.deepEqual([crossOrigin.status, crossOrigin.json], [403, { error: "origin_rejected" }]);
  });

  let personId;
  await t.test("a person is created with display name, title and organizations", async () => {
    const created = await asAdmin("POST", "/users", {
      email: "member@example.invalid",
      name: "Member",
      title: "Support",
      organizations: [{ id: "missing-organization", role: "member" }],
    });
    assert.deepEqual([created.status, created.json], [
      404,
      { error: "organization_not_found" },
    ]);
    const invalid = await asAdmin("POST", "/users", {
      email: "member@example.invalid",
      extra: true,
    });
    assert.deepEqual([invalid.status, invalid.json], [400, { error: "invalid_request" }]);
    const organization = await asAdmin("POST", "/organizations", {
      name: "Support Team",
      owner_user_id: owner,
    });
    assert.equal(organization.status, 201, organization.text);
    const createdMember = await asAdmin("POST", "/users", {
      email: "member@example.invalid",
      name: "Member",
      title: "Support",
      organizations: [
        { id: organization.json.organization.id, role: "member" },
      ],
      apps: [INSTANCE],
    });
    assert.equal(createdMember.status, 201, createdMember.text);
    const person = createdMember.json.user;
    personId = person.id;
    assert.deepEqual(Object.keys(person).sort(), [
      "created_at",
      "email",
      "id",
      "is_admin",
      "is_owner",
      "name",
      "organizations",
      "suspended_at",
      "title",
    ]);
    assert.equal(person.name, "Member");
    assert.equal(person.title, "Support");
    assert.deepEqual(person.organizations, [
      { id: organization.json.organization.id, name: "Support Team", role: "member" },
    ]);
    assert.deepEqual(
      sql("SELECT role FROM compute_instance_members WHERE instance_id=? AND user_id=?", INSTANCE, person.id)
        .map((row) => ({ ...row })),
      [{ role: "editor" }],
    );
    const duplicate = await asAdmin("POST", "/users", { email: "member@example.invalid" });
    assert.deepEqual([duplicate.status, duplicate.json], [409, { error: "email_taken" }]);
  });

  await t.test("the list and the profile update use the exact shapes", async () => {
    const listed = await asAdmin("GET", "/users");
    assert.equal(listed.status, 200);
    // The list carries the accounts and whether an invitation can arrive;
    // this host has no mail, so the setup code stays the hand-over.
    assert.deepEqual(Object.keys(listed.json), ["users", "invitations"]);
    assert.deepEqual(listed.json.invitations, { available: false });
    const person = listed.json.users.find((entry) => entry.id === personId);
    assert.equal(person.email, "member@example.invalid");
    const patched = await asAdmin("PATCH", "/users/" + personId, {
      name: "Renamed",
      title: "Owner",
    });
    assert.equal(patched.status, 200, patched.text);
    assert.deepEqual([patched.json.user.name, patched.json.user.title], ["Renamed", "Owner"]);
    const cleared = await asAdmin("PATCH", "/users/" + personId, { title: null });
    assert.equal(cleared.json.user.title, null);
    const empty = await asAdmin("PATCH", "/users/" + personId, {});
    assert.deepEqual([empty.status, empty.json], [400, { error: "invalid_request" }]);
    assert.deepEqual(
      (await asAdmin("PATCH", "/users/nobody", { name: "x" })).json,
      { error: "user_not_found" },
    );
  });

  await t.test("organizations add, change and remove members; the last owner stays", async () => {
    const created = await asAdmin("POST", "/organizations", {
      name: "Second Team",
      owner_user_id: personId,
    });
    assert.equal(created.status, 201, created.text);
    const organization = created.json.organization;
    assert.deepEqual(Object.keys(organization).sort(), ["apps", "id", "members", "name"]);
    assert.deepEqual(
      organization.members.map((member) => [member.user_id, member.role]),
      [[personId, "owner"]],
    );
    const demote = await asAdmin("PATCH", "/organizations/" + organization.id + "/members/" + personId, {
      role: "member",
    });
    assert.deepEqual([demote.status, demote.json], [409, { error: "last_owner" }]);
    const remove = await asAdmin("DELETE", "/organizations/" + organization.id + "/members/" + personId);
    assert.deepEqual([remove.status, remove.json], [409, { error: "last_owner" }]);
    const added = await asAdmin("POST", "/organizations/" + organization.id + "/members", {
      user_id: owner,
      role: "owner",
    });
    assert.equal(added.status, 201, added.text);
    assert.deepEqual(
      added.json.organization.members.map((member) => member.role).sort(),
      ["owner", "owner"],
    );
    const duplicate = await asAdmin("POST", "/organizations/" + organization.id + "/members", {
      user_id: owner,
    });
    assert.deepEqual([duplicate.status, duplicate.json], [409, { error: "already_member" }]);
    const changed = await asAdmin("PATCH", "/organizations/" + organization.id + "/members/" + personId, {
      role: "member",
    });
    assert.equal(changed.status, 200, changed.text);
    assert.deepEqual(
      changed.json.organization.members.map((member) => [member.user_id, member.role]).sort(),
      [[owner, "owner"], [personId, "member"]].sort(),
    );
    assert.deepEqual(
      (await asAdmin("POST", "/organizations/nope/members", { user_id: owner })).json,
      { error: "organization_not_found" },
    );
    assert.deepEqual(
      (await asAdmin("DELETE", "/organizations/" + organization.id + "/members/nobody")).json,
      { error: "user_not_found" },
    );
    const removed = await asAdmin("DELETE", "/organizations/" + organization.id + "/members/" + personId);
    assert.equal(removed.status, 204, removed.text);
    const listed = await asAdmin("GET", "/organizations");
    const stored = listed.json.organizations.find((entry) => entry.id === organization.id);
    assert.deepEqual(stored.members.map((member) => [member.user_id, member.role]), [[owner, "owner"]]);
    assert.deepEqual(stored.apps, []);
  });

  await t.test("Apps list their owner and members, and are shared with one organization", async () => {
    const listed = await asAdmin("GET", "/apps");
    assert.equal(listed.status, 200);
    const app = listed.json.apps.find((entry) => entry.instance_id === INSTANCE);
    assert.deepEqual(Object.keys(app).sort(), [
      "account_rule",
      "instance_id",
      "members",
      "name",
      "organization",
      "owner",
    ]);
    assert.equal(app.name, "Accounts App");
    assert.deepEqual(app.owner, { id: owner, email });
    assert.deepEqual(app.organization, null);
    const [viewer] = sql("SELECT id FROM user WHERE email='viewer@example.invalid'");
    const added = await asAdmin("POST", "/apps/" + INSTANCE + "/members", { user_id: viewer.id });
    assert.equal(added.status, 201, added.text);
    assert.deepEqual(
      added.json.app.members.find((member) => member.user_id === viewer.id),
      { user_id: viewer.id, email: "viewer@example.invalid", role: "editor" },
    );
    const duplicate = await asAdmin("POST", "/apps/" + INSTANCE + "/members", { user_id: viewer.id });
    assert.deepEqual([duplicate.status, duplicate.json], [409, { error: "already_member" }]);
    assert.deepEqual(
      (await asAdmin("POST", "/apps/" + INSTANCE + "/members", { user_id: owner })).json,
      { error: "already_owner" },
    );
    const created = await asAdmin("POST", "/organizations", { name: "App Team" });
    const organizationId = created.json.organization.id;
    const shared = await asAdmin("PUT", "/apps/" + INSTANCE + "/organization", {
      organization_id: organizationId,
    });
    assert.equal(shared.status, 200, shared.text);
    assert.deepEqual(shared.json.app.organization, { id: organizationId, name: "App Team" });
    const unshared = await asAdmin("DELETE", "/apps/" + INSTANCE + "/organization");
    assert.equal(unshared.status, 204, unshared.text);
    const twice = await asAdmin("DELETE", "/apps/" + INSTANCE + "/organization");
    assert.deepEqual([twice.status, twice.json], [409, { error: "not_shared" }]);
    assert.deepEqual(
      (await asAdmin("POST", "/apps/nope/members", { user_id: personId })).json,
      { error: "instance_not_found" },
    );
    const removed = await asAdmin("DELETE", "/apps/" + INSTANCE + "/members/" + viewer.id);
    assert.equal(removed.status, 204, removed.text);
    assert.deepEqual(
      (await asAdmin("GET", "/apps")).json.apps.find((entry) => entry.instance_id === INSTANCE).members,
      [{ user_id: personId, email: "member@example.invalid", role: "editor" }],
    );
  });

  await t.test("the App list and App mutations follow the Library, not every Instance", async () => {
    // Two rows the old list showed anyway: one the owner took out of the
    // Library and one that is no longer active. Neither is an App the Library
    // lists, so neither may be listed or acted on.
    const removedApp = "cinst-removed";
    const inactiveApp = "cinst-inactive";
    seedInstance(site, removedApp, removedApp, owner);
    seedInstance(site, inactiveApp, inactiveApp, owner);
    sql(
      "UPDATE compute_instances SET library_removed_at=? WHERE id=?",
      new Date().toISOString(),
      removedApp,
    );
    sql("UPDATE compute_instances SET status='deleting' WHERE id=?", inactiveApp);

    const listed = await asAdmin("GET", "/apps");
    assert.equal(listed.status, 200);
    assert.deepEqual(Object.keys(listed.json), ["apps"]);
    const ids = listed.json.apps.map((entry) => entry.instance_id);
    assert.ok(ids.includes(INSTANCE), "an active App in the Library is listed");
    assert.ok(!ids.includes(removedApp), "an App taken out of the Library is not listed");
    assert.ok(!ids.includes(inactiveApp), "an App that is no longer active is not listed");
    for (const app of listed.json.apps)
      assert.deepEqual(Object.keys(app).sort(), [
        "account_rule",
        "instance_id",
        "members",
        "name",
        "organization",
        "owner",
      ]);

    const created = await asAdmin("POST", "/organizations", {
      name: "Stale App Team",
    });
    const organizationId = created.json.organization.id;
    // The inactive App keeps a share from before it went inactive: a mutation
    // must refuse the App, not act on the stale share.
    sql(
      "INSERT INTO compute_instance_organizations(instance_id,organization_id,assigned_by_user_id) VALUES(?,?,?)",
      inactiveApp,
      organizationId,
      owner,
    );
    for (const instanceId of [removedApp, inactiveApp]) {
      const added = await asAdmin("POST", "/apps/" + instanceId + "/members", {
        user_id: personId,
      });
      assert.deepEqual([added.status, added.json], [404, { error: "app_not_found" }]);
      const removed = await asAdmin(
        "DELETE",
        "/apps/" + instanceId + "/members/" + personId,
      );
      assert.deepEqual([removed.status, removed.json], [404, { error: "app_not_found" }]);
      const shared = await asAdmin("PUT", "/apps/" + instanceId + "/organization", {
        organization_id: organizationId,
      });
      assert.deepEqual([shared.status, shared.json], [404, { error: "app_not_found" }]);
      const unshared = await asAdmin(
        "DELETE",
        "/apps/" + instanceId + "/organization",
      );
      assert.deepEqual([unshared.status, unshared.json], [404, { error: "app_not_found" }]);
    }
    // Nothing the refused mutations named was written or removed.
    assert.equal(
      sql(
        "SELECT count(*) AS n FROM compute_instance_members WHERE instance_id IN (?,?) AND user_id=?",
        removedApp,
        inactiveApp,
        personId,
      )[0].n,
      0,
    );
    assert.deepEqual(
      sql(
        "SELECT instance_id, organization_id FROM compute_instance_organizations WHERE instance_id IN (?,?)",
        removedApp,
        inactiveApp,
      ).map((row) => ({ ...row })),
      [{ instance_id: inactiveApp, organization_id: organizationId }],
    );
  });

  await t.test("the App list says how each App derives an account from an address", async () => {
    // One App per rule: header delivery with one domain, OIDC with the local
    // part and no domain, and header delivery that links nobody automatically.
    const noRuleApp = "cinst-no-rule";
    seedInstance(site, noRuleApp, noRuleApp, owner);
    const identityRow =
      "INSERT INTO selfhost_app_identity(instance_id,mode,account_header,email_header,auto_account,provision_path,auto_domain,updated_at) VALUES(?,?,?,?,?,?,?,?)";
    sql(
      identityRow,
      INSTANCE,
      "headers",
      "X-Ato-Account",
      null,
      "email",
      null,
      "mail.ato.run",
      0,
    );
    sql(
      identityRow,
      noRuleApp,
      "headers",
      "X-Ato-Account",
      null,
      "none",
      null,
      "mail.ato.run",
      0,
    );
    sql(
      "INSERT INTO selfhost_oidc_clients(instance_id,client_id,secret_hash,auto_account,deliver_email,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
      "cinst-other",
      "client-rule-other",
      "secret-hash-rule-other",
      "email_local",
      0,
      0,
      0,
    );

    const listed = await asAdmin("GET", "/apps");
    assert.equal(listed.status, 200);
    const byId = new Map(listed.json.apps.map((app) => [app.instance_id, app]));
    assert.deepEqual(byId.get(INSTANCE).account_rule, {
      policy: "email",
      domain: "mail.ato.run",
    });
    assert.deepEqual(byId.get("cinst-other").account_rule, {
      policy: "email_local",
      domain: null,
    });
    assert.equal(byId.get(noRuleApp).account_rule, null);
    // The rule names neither a header nor the OIDC client's own details.
    assert.doesNotMatch(
      listed.text,
      /X-Ato-Account|client-rule-other|secret-hash-rule-other/,
    );
    // A non-administrator still gets the administrator surface's refusal.
    const refused = await call("GET", ADMIN + "/apps", undefined, {
      cookie: nonAdminCookie,
    });
    assert.deepEqual([refused.status, refused.json], [403, { error: "admin_required" }]);
  });

  await t.test("administrators are granted and revoked, and the owner and last admin stay", async () => {
    const granted = await asAdmin("POST", "/users/" + personId + "/admin");
    assert.equal(granted.status, 200, granted.text);
    assert.equal(granted.json.user.is_admin, true);
    const revoked = await asAdmin("DELETE", "/users/" + personId + "/admin");
    assert.equal(revoked.status, 200, revoked.text);
    assert.equal(revoked.json.user.is_admin, false);
    assert.deepEqual(
      (await asAdmin("DELETE", "/users/" + owner + "/admin")).json,
      { error: "host_owner" },
    );
    assert.deepEqual(
      (await asAdmin("POST", "/users/" + owner + "/suspend")).json,
      { error: "host_owner" },
    );
    const again = await asAdmin("DELETE", "/users/" + personId + "/admin");
    assert.deepEqual([again.status, again.json], [409, { error: "not_admin" }]);
    // The last active administrator cannot be revoked even when the host
    // owner's own admin row is not active any more.
    await asAdmin("POST", "/users/" + personId + "/admin");
    sql("UPDATE admin_users SET is_active=0 WHERE user_id=?", owner);
    const last = await site.cli(["revoke-admin", "member@example.invalid"]);
    assert.notEqual(last.status, 0);
    assert.match(last.stderr, /last active administrator/);
    sql("UPDATE admin_users SET is_active=1 WHERE user_id=?", owner);
    await asAdmin("DELETE", "/users/" + personId + "/admin");
  });

  await t.test("suspension ends sessions and resume restores the same access", async () => {
    const personEmail = "suspended@example.invalid";
    const personPassword = randomBytes(24).toString("hex");
    site.secrets.add(personPassword);
    assert.equal(
      (await site.cli(["create-user", personEmail], personPassword + "\n")).status,
      0,
    );
    const [person] = sql("SELECT id FROM user WHERE email=?", personEmail);
    assert.equal((await asAdmin("POST", "/users/" + person.id + "/admin")).status, 200);
    const organization = (await asAdmin("GET", "/organizations")).json.organizations[0];
    assert.equal(
      (await asAdmin("POST", "/organizations/" + organization.id + "/members", {
        user_id: person.id,
      })).status,
      201,
    );
    const login = await signIn(site, personEmail, personPassword);
    assert.equal(login.status, 200);
    const cookie = site.sessionCookie(login);
    assert.ok(await site.signedIn(cookie));
    const suspended = await asAdmin("POST", "/users/" + person.id + "/suspend");
    assert.equal(suspended.status, 200, suspended.text);
    assert.match(suspended.json.user.suspended_at, /^\d{4}-/);
    assert.equal(
      sql("SELECT count(*) AS n FROM session WHERE userId=?", person.id)[0].n,
      0,
    );
    assert.equal(await site.signedIn(cookie), false);
    const refused = await signIn(site, personEmail, personPassword);
    assert.deepEqual([refused.status, refused.json], [403, { error: "account_suspended" }]);
    assert.equal(
      (await asAdmin("GET", "/users")).json.users.find((entry) => entry.id === person.id).suspended_at,
      suspended.json.user.suspended_at,
    );
    const memberships = sql(
      "SELECT organizationId, role FROM member WHERE userId=?",
      person.id,
    ).length;
    const resumed = await asAdmin("POST", "/users/" + person.id + "/resume");
    assert.equal(resumed.status, 200, resumed.text);
    assert.equal(resumed.json.user.suspended_at, null);
    // A fresh process clears Better Auth's in-memory sign-in limiter.
    await site.stop();
    await site.start();
    assert.equal((await signIn(site, personEmail, personPassword)).status, 200);
    assert.equal(
      sql("SELECT organizationId, role FROM member WHERE userId=?", person.id).length,
      memberships,
    );
    // A lingering session of a suspended administrator is refused by the
    // administrator gate, which reads the suspension on every request.
    const lingeringLogin = await signIn(site, personEmail, personPassword);
    const lingeringCookie = site.sessionCookie(lingeringLogin);
    sql(
      "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
      person.id,
      new Date().toISOString(),
    );
    const gate = await call("GET", ADMIN + "/users", undefined, { cookie: lingeringCookie });
    assert.deepEqual([gate.status, gate.json], [403, { error: "admin_required" }]);
    sql("DELETE FROM selfhost_user_suspensions WHERE user_id=?", person.id);
    assert.equal(
      (await call("GET", ADMIN + "/users", undefined, { cookie: lingeringCookie })).status,
      200,
    );
    await asAdmin("DELETE", "/users/" + person.id + "/admin");
  });

  await t.test("delete refuses a person with access and removes one without", async () => {
    const personEmail = "deletable@example.invalid";
    const personPassword = randomBytes(24).toString("hex");
    site.secrets.add(personPassword);
    assert.equal(
      (await site.cli(["create-user", personEmail], personPassword + "\n")).status,
      0,
    );
    const [person] = sql("SELECT id FROM user WHERE email=?", personEmail);
    const organization = (await asAdmin("GET", "/organizations")).json.organizations[0];
    assert.equal(
      (await asAdmin("POST", "/organizations/" + organization.id + "/members", {
        user_id: person.id,
      })).status,
      201,
    );
    const refused = await asAdmin("DELETE", "/users/" + person.id);
    assert.deepEqual([refused.status, refused.json], [409, { error: "member_of_organization" }]);
    sql("DELETE FROM member WHERE userId=?", person.id);
    const deleted = await asAdmin("DELETE", "/users/" + person.id);
    assert.equal(deleted.status, 204, deleted.text);
    assert.equal(sql("SELECT count(*) AS n FROM user WHERE id=?", person.id)[0].n, 0);
  });

  await t.test("the event log is bounded and names the signed-in administrator", async () => {
    const listed = await asAdmin("GET", "/events?limit=2");
    assert.equal(listed.status, 200);
    assert.equal(listed.json.events.length, 2);
    const all = await asAdmin("GET", "/events");
    assert.equal(all.status, 200);
    assert.ok(all.json.events.length > 2);
    const rest = all.json.events.find((event) => event.action === "user.update_profile");
    assert.deepEqual(rest.actor, { id: owner, email });
    assert.deepEqual(Object.keys(rest).sort(), [
      "action",
      "actor",
      "created_at",
      "id",
      "target_id",
      "target_kind",
    ]);
    const bounded = await asAdmin("GET", "/events?limit=1000");
    assert.equal(bounded.status, 200);
    assert.ok(bounded.json.events.length <= 200);
    // No response ever carries a password.
    assert.doesNotMatch(all.text, /password/i);
  });

  await t.test("get-session adds is_admin and title without changing the rest", async () => {
    const session = await call("GET", "/api/auth/get-session", undefined, {
      cookie: adminCookie,
    });
    assert.equal(session.status, 200);
    assert.equal(session.json.user.email, email);
    assert.equal(session.json.user.is_admin, true);
    assert.equal(session.json.user.title, null);
    assert.ok(session.json.session.id);
    const personEmail = "titled@example.invalid";
    const personPassword = randomBytes(24).toString("hex");
    site.secrets.add(personPassword);
    assert.equal(
      (await site.cli(["create-user", personEmail, "--title", "Engineer"], personPassword + "\n")).status,
      0,
    );
    const [person] = sql("SELECT id FROM user WHERE email=?", personEmail);
    assert.equal((await asAdmin("POST", "/users/" + person.id + "/admin")).status, 200);
    await site.stop();
    await site.start();
    const personLogin = await signIn(site, personEmail, personPassword);
    assert.equal(personLogin.status, 200, personLogin.text);
    const cookie = site.sessionCookie(personLogin);
    const personSession = await call("GET", "/api/auth/get-session", undefined, { cookie });
    assert.equal(personSession.json.user.is_admin, true);
    assert.equal(personSession.json.user.title, "Engineer");
    assert.equal(personSession.json.user.name, personEmail, "the display name stays Better Auth's");
  });

  site.assertNoSecretsLogged();
});
