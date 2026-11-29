/**
 * The Library's add sources, as a host setting and as the public info document.
 *
 * The host administrator stores an ordered list of the ways a person may add
 * an App: the built-in import, or a link to somewhere the app is obtained.
 * /v1/selfhost/info serves it unauthenticated as library.add_sources, and the
 * CLI sets, shows and clears the same stored list. The tests drive the real
 * Coordinator and the real CLI over its SQLite, as the other self-host tests do.
 */
import assert from "node:assert/strict";
import test from "node:test";

import { installation } from "./auth-harness.mjs";

const INFO = "/v1/selfhost/info";
const DEFAULT = [{ kind: "import" }];
/** What an HTTP client is told about the account API; every path is real. */
const API = {
  setup: {
    method: "POST",
    path: "/v1/selfhost/auth/setup",
    body: {
      code: "string",
      session_label: "string, optional, at most 80 characters",
    },
    returns: "token (use as Authorization: Bearer), expires_at, account",
  },
  me: { path: "/v1/selfhost/me" },
  session_label: {
    method: "PATCH",
    path: "/v1/selfhost/me/sessions/current",
    body: { label: "string" },
  },
  password: {
    method: "POST",
    path: "/v1/selfhost/me/password",
    body: {
      new_password: "string",
      current_password: "string, when the account already has one",
    },
  },
  app_passwords: { path: "/v1/selfhost/me/apps/{instance_id}/app-passwords" },
  mcp: { path: "/v1/mcp", auth: "Authorization: Bearer <session token>" },
};

test("the public info describes the account API and the Library's add sources", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call, cli, sql } = site;
  await site.start();

  /** The unauthenticated info document. */
  const info = async () => {
    const response = await call("GET", INFO);
    assert.equal(response.status, 200, response.text);
    assert.equal(response.headers["cache-control"], "no-cache");
    return response;
  };
  /** One CLI command that must succeed; its JSON output. */
  const json = async (args, input) => {
    const result = await cli(args, input);
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };

  await t.test("the existing fields are unchanged and the API is described", async () => {
    const response = await info();
    assert.equal(response.json.name, "Ato");
    assert.deepEqual(response.json.sign_in, {
      methods: ["password"],
      password: "/api/auth/sign-in/email",
      setup: "/v1/selfhost/auth/setup",
    });
    assert.equal(response.json.me, "/v1/selfhost/me");
    assert.deepEqual(response.json.api, API);
    // The token description is a description: no credential value is served.
    for (const secret of site.secrets)
      assert.equal(response.text.includes(secret), false);
  });

  await t.test("a fresh installation offers the built-in import", async () => {
    assert.deepEqual((await info()).json.library, { add_sources: DEFAULT });
    assert.deepEqual(await json(["show-library-sources"]), DEFAULT);
    assert.equal(
      sql("SELECT count(*) AS n FROM selfhost_library_sources")[0].n,
      0,
    );
  });

  await t.test("the host administrator sets an ordered list", async () => {
    const sources = [
      {
        kind: "link",
        id: "registry",
        label: "App registry",
        url: "https://apps.example.invalid/library",
      },
      { kind: "import" },
      {
        kind: "link",
        id: "files",
        label: "Files",
        url: "https://files.example.invalid/?view=apps",
      },
    ];
    assert.deepEqual(
      await json(["set-library-sources"], JSON.stringify(sources)),
      sources,
    );
    assert.deepEqual((await info()).json.library, { add_sources: sources });
    assert.deepEqual(await json(["show-library-sources"]), sources);
    const rows = sql(
      "SELECT sources_json FROM selfhost_library_sources WHERE id=1",
    );
    assert.equal(rows.length, 1);
    assert.deepEqual(JSON.parse(rows[0].sources_json), sources);
    // The change is an admin event, and the event never holds a secret.
    const events = sql(
      "SELECT actor_user_id,actor_session_id,action,detail_json FROM selfhost_admin_events WHERE action LIKE 'library.%' ORDER BY created_at,rowid",
    ).map((row) => ({ ...row }));
    assert.deepEqual(
      events.map((event) => [event.action, event.actor_user_id, event.actor_session_id]),
      [["library.set_sources", null, null]],
    );
    assert.deepEqual(JSON.parse(events[0].detail_json), { sources });
  });

  await t.test("the stored list survives a restart", async () => {
    await site.start();
    assert.deepEqual((await info()).json.library.add_sources, [
      {
        kind: "link",
        id: "registry",
        label: "App registry",
        url: "https://apps.example.invalid/library",
      },
      { kind: "import" },
      {
        kind: "link",
        id: "files",
        label: "Files",
        url: "https://files.example.invalid/?view=apps",
      },
    ]);
  });

  await t.test("clearing goes back to the built-in import", async () => {
    assert.deepEqual(await json(["clear-library-sources"]), DEFAULT);
    assert.deepEqual((await info()).json.library, { add_sources: DEFAULT });
    assert.equal(
      sql("SELECT count(*) AS n FROM selfhost_library_sources")[0].n,
      0,
    );
    const actions = sql(
      "SELECT action FROM selfhost_admin_events WHERE action LIKE 'library.%' ORDER BY created_at,rowid",
    ).map((row) => row.action);
    assert.deepEqual(actions, ["library.set_sources", "library.clear_sources"]);
  });

  site.assertNoSecretsLogged();
});

test("invalid add sources are refused before anything is stored", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { cli, sql, call } = site;
  await site.start();
  const refused = async (input, pattern) => {
    const result = await cli(["set-library-sources"], input);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, pattern);
  };
  const link = (overrides) => ({
    kind: "link",
    id: "apps",
    label: "Apps",
    url: "https://apps.example.invalid/",
    ...overrides,
  });

  await t.test("the JSON itself must be a non-empty array of at most eight", async () => {
    await refused("", /Usage: set-library-sources/);
    await refused("not-json", /must be one JSON array on stdin/);
    await refused("{}", /must be a JSON array/);
    await refused("[]", /At least one add source/);
    await refused(
      JSON.stringify(Array.from({ length: 9 }, () => ({ kind: "import" }))),
      /At most 8 add sources/,
    );
  });

  await t.test("each entry is checked", async () => {
    await refused(JSON.stringify([{ kind: "store" }]), /kind import or link/);
    await refused(
      JSON.stringify([link({ id: "Bad ID" })]),
      /id must be 1-40 characters/,
    );
    await refused(
      JSON.stringify([link({ id: "x".repeat(41) })]),
      /id must be 1-40 characters/,
    );
    await refused(
      JSON.stringify([link({ label: "" })]),
      /label must be 1-60 characters/,
    );
    await refused(
      JSON.stringify([link({ label: "x".repeat(61) })]),
      /label must be 1-60 characters/,
    );
    await refused(
      JSON.stringify([link({ url: "http://apps.example.invalid/" })]),
      /URL must use https/,
    );
    await refused(
      JSON.stringify([link({ url: "javascript:alert(1)" })]),
      /URL must use https/,
    );
    await refused(JSON.stringify([link({ url: "not a url" })]), /https:\/\/ URL/);
    await refused(
      JSON.stringify([link({ id: "same" }), link({ id: "same" })]),
      /ids must be unique/,
    );
    await refused(
      JSON.stringify([{ kind: "import", url: "https://x.example" }]),
      /unknown field/,
    );
  });

  await t.test("nothing was stored and no event was recorded", async () => {
    assert.equal(
      sql("SELECT count(*) AS n FROM selfhost_library_sources")[0].n,
      0,
    );
    assert.equal(
      sql("SELECT count(*) AS n FROM selfhost_admin_events WHERE action LIKE 'library.%'")[0].n,
      0,
    );
    const info = await call("GET", INFO);
    assert.deepEqual(info.json.library, { add_sources: DEFAULT });
  });

  site.assertNoSecretsLogged();
});
