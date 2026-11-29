/**
 * A team's shared Apps appear as that team's Space in the Library.
 *
 * A self-hosted organization shares an App by naming the organization, not by
 * adding every member to the App, so the Library's per-person membership table
 * never sees the team's Apps. This test proves the installed organization Space
 * policy: a current member of the organization finds the shared App, marked as
 * an editor and carrying the Space it belongs to; a person outside the
 * organization does not; the owner sees the Space on the App it shared; the
 * Shared App appears once even when the viewer also has a membership row; and
 * `GET /v1/selfhost/spaces` names the organizations the viewer belongs to.
 * Removing somebody from the organization removes the App from their Library
 * on the next request.
 */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";

import { installation } from "./auth-harness.mjs";

const MEMBER_EMAIL = "library-member@example.invalid";
const MEMBER_PASSWORD = randomBytes(24).toString("hex");
const THIRD_EMAIL = "library-third@example.invalid";
const THIRD_PASSWORD = randomBytes(24).toString("hex");
const OUTSIDER_EMAIL = "library-outsider@example.invalid";
const OUTSIDER_PASSWORD = randomBytes(24).toString("hex");

/** Sign one person in and return the cookie a browser would send. */
async function signIn(site, email, password) {
  const response = await site.call(
    "POST",
    "/api/auth/sign-in/email",
    { email, password },
    { origin: site.origin },
  );
  assert.equal(response.status, 200, response.text);
  return response.headers["set-cookie"]
    .map((value) => value.split(";")[0])
    .join("; ");
}

/** The Library as one signed-in person sees it. */
async function library(site, cookie) {
  const response = await site.call(
    "GET",
    "/v1/compute-instances",
    undefined,
    { cookie },
  );
  assert.equal(response.status, 200, response.text);
  return response.json.instances;
}

/** The Spaces endpoint as one signed-in person sees it. */
async function spaces(site, cookie) {
  const response = await site.call(
    "GET",
    "/v1/selfhost/spaces",
    undefined,
    { cookie },
  );
  assert.equal(response.status, 200, response.text);
  return response.json;
}

/** The rows the import/lifecycle pipeline would have written for one App. */
function seedApp(site, { instanceId, ownerId, title }) {
  const suffix = instanceId.toLowerCase();
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES (?,?,'local_upload',?)",
    "cmp_" + instanceId,
    ownerId,
    title,
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES (?,?,?,?)",
    "csch_" + instanceId,
    "cmp_" + instanceId,
    "portable:" + instanceId,
    "portable_" + instanceId,
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug,status) VALUES (?,?,?,?,?,'active')",
    instanceId,
    ownerId,
    "cmp_" + instanceId,
    "csch_" + instanceId,
    "cinst-" + suffix,
  );
}

test(
  "a team's shared App appears as that team's Space in the Library",
  { timeout: 180000 },
  async (t) => {
    const site = await installation(t);
    for (const [email, password] of [
      [MEMBER_EMAIL, MEMBER_PASSWORD],
      [THIRD_EMAIL, THIRD_PASSWORD],
      [OUTSIDER_EMAIL, OUTSIDER_PASSWORD],
    ]) {
      const created = await site.cli(["create-user", email], password + "\n");
      assert.equal(created.status, 0, created.stderr);
    }
    const user = (email) =>
      site.sql("SELECT id FROM user WHERE email=?", email)[0];
    const owner = user(site.email);
    const member = user(MEMBER_EMAIL);
    const third = user(THIRD_EMAIL);
    const outsider = user(OUTSIDER_EMAIL);
    assert.ok(owner && member && third && outsider);

    const SHARED = "cinst_library_shared";
    const PRIVATE = "cinst_library_private";
    seedApp(site, { instanceId: SHARED, ownerId: owner.id, title: "Shared App" });
    seedApp(site, { instanceId: PRIVATE, ownerId: owner.id, title: "Private App" });
    // A second way in: this person is also a member of the App itself, so the
    // Shared App reaches them through both branches and must appear once.
    site.sql(
      "INSERT INTO compute_instance_members(instance_id,user_id,role) VALUES (?,?,'editor')",
      SHARED,
      third.id,
    );

    await site.start();
    const ownerCookie = await signIn(site, site.email, site.password);
    const memberCookie = await signIn(site, MEMBER_EMAIL, MEMBER_PASSWORD);
    const thirdCookie = await signIn(site, THIRD_EMAIL, THIRD_PASSWORD);
    // Better Auth allows three sign-ins per ten-second window from one
    // address; the outsider signs in after that window has moved.
    const signInWindowStarted = Date.now();

    const cliOk = async (args) => {
      const result = await site.cli(args);
      assert.equal(result.status, 0, result.stderr);
      return JSON.parse(result.stdout);
    };
    const organization = await cliOk(["create-org", "Library Team"]);
    assert.equal(organization.slug, "library-team");
    await cliOk([
      "add-org-member",
      organization.organization_id,
      "--user",
      site.email,
      "--role",
      "admin",
    ]);
    for (const email of [MEMBER_EMAIL, THIRD_EMAIL]) {
      await cliOk([
        "add-org-member",
        organization.organization_id,
        "--user",
        email,
      ]);
    }
    await cliOk(["share-app-with-org", SHARED, organization.slug]);

    const space = {
      organization_id: organization.organization_id,
      name: "Library Team",
      slug: "library-team",
    };

    // The owner sees both its own Apps, and only the shared one names a Space.
    const ownerLibrary = await library(site, ownerCookie);
    assert.deepEqual(
      ownerLibrary.map((entry) => entry.instance_id).sort(),
      [PRIVATE, SHARED].sort(),
    );
    const ownerShared = ownerLibrary.find(
      (entry) => entry.instance_id === SHARED,
    );
    assert.equal(ownerShared.role, "owner");
    assert.deepEqual(ownerShared.space, space);
    assert.equal(
      ownerLibrary.find((entry) => entry.instance_id === PRIVATE).space,
      undefined,
    );

    // The member has no per-Instance membership row at all; the organization
    // share is the whole reason the App is in the Library.
    assert.equal(
      site.sql(
        "SELECT count(*) AS n FROM compute_instance_members WHERE instance_id=? AND user_id=?",
        SHARED,
        member.id,
      )[0].n,
      0,
    );
    const memberLibrary = await library(site, memberCookie);
    const memberEntries = memberLibrary.filter(
      (entry) => entry.instance_id === SHARED,
    );
    assert.equal(memberEntries.length, 1, "the shared App appears once");
    assert.equal(memberEntries[0].role, "editor");
    assert.deepEqual(memberEntries[0].space, space);
    assert.equal(
      memberLibrary.some((entry) => entry.instance_id === PRIVATE),
      false,
      "a private App stays out of the member's Library",
    );

    // Reached through both branches, still exactly one entry.
    const thirdLibrary = await library(site, thirdCookie);
    assert.equal(
      thirdLibrary.filter((entry) => entry.instance_id === SHARED).length,
      1,
    );
    assert.deepEqual(
      thirdLibrary.find((entry) => entry.instance_id === SHARED).space,
      space,
    );

    // An outsider sees neither App, and belongs to no Space.
    await new Promise((done) =>
      setTimeout(
        done,
        Math.max(0, 10_500 - (Date.now() - signInWindowStarted)),
      ),
    );
    const outsiderCookie = await signIn(
      site,
      OUTSIDER_EMAIL,
      OUTSIDER_PASSWORD,
    );
    const outsiderLibrary = await library(site, outsiderCookie);
    assert.equal(
      outsiderLibrary.some((entry) => entry.instance_id === SHARED),
      false,
    );
    assert.deepEqual(await spaces(site, outsiderCookie), []);

    // GET /v1/selfhost/spaces names the viewer's own organizations and role.
    assert.deepEqual(await spaces(site, ownerCookie), [
      { ...space, role: "admin" },
    ]);
    assert.deepEqual(await spaces(site, memberCookie), [
      { ...space, role: "member" },
    ]);
    const unauthenticated = await site.call("GET", "/v1/selfhost/spaces");
    assert.equal(unauthenticated.status, 401);

    // Removing the member ends the share on the next request.
    await cliOk([
      "remove-org-member",
      organization.organization_id,
      "--user",
      MEMBER_EMAIL,
    ]);
    const afterRemoval = await library(site, memberCookie);
    assert.equal(
      afterRemoval.some((entry) => entry.instance_id === SHARED),
      false,
    );
    assert.deepEqual(await spaces(site, memberCookie), []);
    // The remaining members keep it.
    assert.equal(
      (await library(site, thirdCookie)).filter(
        (entry) => entry.instance_id === SHARED,
      ).length,
      1,
    );
  },
);
