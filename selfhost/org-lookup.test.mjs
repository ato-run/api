/**
 * One team reference for every host command.
 *
 * A team has an id, a slug derived from its name, and the name an operator
 * typed. The CLI accepts all three - the name case-insensitively - and refuses
 * an ambiguous name with the matching ids instead of guessing. The reported
 * case is the one that used to fail: a team created by the older
 * "create-org Ato" has the slug "ato", so "create-user EMAIL --org Ato:member"
 * answered "No organization Ato". One resolver in the account service decides
 * for every command, so the tests drive the real CLI over one installation.
 */
import assert from "node:assert/strict";
import test from "node:test";

import { installation } from "./auth-harness.mjs";

const INSTANCE = "cinst-org-lookup";
const HOST_SLUG = "orglookup";

/** An Instance row the share commands can resolve; no App is opened here. */
function seedInstance(site, ownerUserId) {
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES('compute-org-lookup',?,'local_upload','Org Lookup')",
    ownerUserId,
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES('schema-org-lookup','compute-org-lookup','portable:org-lookup','portable_static_org_lookup')",
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,'compute-org-lookup','schema-org-lookup',?)",
    INSTANCE,
    ownerUserId,
    HOST_SLUG,
  );
}

test("every host command finds a team by its id, slug or exact name", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { cli, sql } = site;
  const owner = sql("SELECT user_id FROM selfhost_host_owner")[0].user_id;
  seedInstance(site, owner);
  await site.start();

  /** A command that must succeed; its JSON output. */
  const json = async (args) => {
    const result = await cli(args);
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  /** A command that must be refused; its one-line reason. */
  const refused = async (args) => {
    const result = await cli(args);
    assert.equal(result.status, 1, result.stdout);
    return result.stderr.trim();
  };
  const members = async (reference) =>
    (await json(["list-org-members", reference])).members
      .map((row) => row.email)
      .sort();

  // The older way: the slug is derived, and it is not the name an operator
  // reads in list-orgs, so every command below has to look past exact slugs.
  const team = await json(["create-org", "Ato"]);
  assert.equal(team.name, "Ato");
  assert.equal(team.slug, "ato");

  await t.test("the reported create-user --org NAME now finds the team", async () => {
    const created = await cli([
      "create-user",
      "by-name@example.invalid",
      "--no-password",
      "--org",
      "Ato:member",
    ]);
    assert.equal(created.status, 0, created.stderr);
    assert.deepEqual(await members("Ato"), ["by-name@example.invalid"]);
  });

  await t.test("create-user --org accepts the slug, the id and any name case", async () => {
    for (const [email, reference] of [
      ["by-slug@example.invalid", "ato"],
      ["by-id@example.invalid", team.organization_id],
      ["by-case@example.invalid", "aTO"],
    ]) {
      const created = await cli([
        "create-user",
        email,
        "--no-password",
        "--org",
        reference + ":member",
      ]);
      assert.equal(created.status, 0, created.stderr + " " + reference);
    }
    assert.deepEqual(await members(team.slug), [
      "by-case@example.invalid",
      "by-id@example.invalid",
      "by-name@example.invalid",
      "by-slug@example.invalid",
    ]);
  });

  await t.test("the member commands accept the name, the slug and the id", async () => {
    const created = await cli([
      "create-user",
      "managed@example.invalid",
      "--no-password",
    ]);
    assert.equal(created.status, 0, created.stderr);
    const added = await json([
      "add-org-member",
      "Ato",
      "--user",
      "managed@example.invalid",
      "--role",
      "member",
    ]);
    assert.equal(added.organization_id, team.organization_id);
    const promoted = await json([
      "set-org-member-role",
      team.slug,
      "--user",
      "managed@example.invalid",
      "--role",
      "admin",
    ]);
    assert.equal(promoted.role, "admin");
    // The case-insensitive name and the id read the same roster.
    assert.deepEqual(await members("aTo"), await members(team.organization_id));
    const removed = await json([
      "remove-org-member",
      "ato",
      "--user",
      "managed@example.invalid",
    ]);
    assert.equal(removed.organization_id, team.organization_id);
    assert.equal((await members("Ato")).includes("managed@example.invalid"), false);
  });

  await t.test("sharing an App accepts the name and unsharing the id", async () => {
    const shared = await json(["share-app-with-org", INSTANCE, "Ato"]);
    assert.equal(shared.organization_id, team.organization_id);
    assert.equal(
      sql(
        "SELECT organization_id FROM compute_instance_organizations WHERE instance_id=?",
        INSTANCE,
      )[0].organization_id,
      team.organization_id,
    );
    const unshared = await json([
      "unshare-app-with-org",
      INSTANCE,
      team.organization_id,
    ]);
    assert.equal(unshared.organization_id, team.organization_id);
    assert.equal(
      sql(
        "SELECT count(*) AS n FROM compute_instance_organizations WHERE instance_id=?",
        INSTANCE,
      )[0].n,
      0,
    );
  });

  await t.test("an ambiguous name is refused with the matching ids", async () => {
    const second = await json(["create-org", "Ato"]);
    assert.equal(second.slug, "ato-2");
    for (const args of [
      ["list-org-members", "Ato"],
      ["add-org-member", "Ato", "--user", "by-name@example.invalid"],
      ["share-app-with-org", INSTANCE, "Ato"],
    ]) {
      const reason = await refused(args);
      assert.match(reason, /More than one organization is named "Ato"/);
      assert.ok(reason.includes(team.organization_id), reason);
      assert.ok(reason.includes(second.organization_id), reason);
    }
    // The id and the slug still name exactly one team.
    assert.equal(
      (await json(["list-org-members", team.organization_id])).organization_id,
      team.organization_id,
    );
    assert.equal((await json(["list-org-members", second.slug])).name, "Ato");
  });

  await t.test("a missing team keeps the same refusal", async () => {
    assert.match(
      await refused(["list-org-members", "no-such-team"]),
      /No organization/,
    );
    assert.match(
      await refused(["share-app-with-org", INSTANCE, "no-such-team"]),
      /No organization/,
    );
  });

  site.assertNoSecretsLogged();
});
