/**
 * The host administrator issues a Runner's one-time enrollment code.
 *
 * A Runner on a self-hosted installation enrolls by redeeming a single-use
 * code. The owner can issue one from the /runners page; the host administrator
 * may instead add the device from a terminal, for the owner, without opening a
 * browser and without the code ever being displayed. The CLI is another
 * entrance to the SAME service the browser route uses (one mint definition),
 * not a second way to mint authority: the code has the same owner, shape and
 * ten-minute expiry, stdout carries only the code, the diagnostics go to
 * stderr, and the event log never records the code itself.
 *
 * These tests drive the real Coordinator over its listening sockets, as the
 * other self-host tests do.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { installation } from "./auth-harness.mjs";

const ENROLL = "/v1/runners/enroll";

/** The one line the CLI prints: the single-use code and nothing else. */
function printedCode(printed) {
  assert.equal(printed.status, 0, printed.stderr);
  assert.match(printed.stdout, /^ato_enr_[A-Za-z0-9_-]{43}\n$/);
  return printed.stdout.slice(0, -1);
}

function sha256Hex(input) {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/** A refusal is one diagnostic line; Node's SQLite warning is runtime noise. */
function diagnosticLines(stderr) {
  return stderr
    .split("\n")
    .map((line) => line.trim())
    .filter(
      (line) =>
        line &&
        !line.includes("ExperimentalWarning") &&
        !line.includes("trace-warnings"),
    );
}

/** The enrollment row a code belongs to, by the hash the service stores. */
function enrollmentByCode(site, code) {
  const rows = site.sql(
    "SELECT id,user_id,intended_run_id,runner_kind,lane,region,isolation_profile,public_base_url,command_json,status,expires_at,token_hash FROM runner_enrollments WHERE token_hash=?",
    sha256Hex(code),
  );
  assert.equal(rows.length, 1, "exactly one row is the code's secret");
  return { ...rows[0] };
}

test("the host administrator issues a Runner enrollment code for an owner", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call, cli, sql, email: ownerEmail, password: ownerPassword } = site;
  const owner = sql("SELECT user_id FROM selfhost_host_owner")[0].user_id;
  assert.ok(owner);
  await site.start();
  // Every code shown to the operator, to prove none of them reached a log.
  const issuedCodes = [];

  await t.test("the CLI's code is the browser route's code, for that account and ten minutes", async () => {
    // The operator pipes stdout into the Runner's enrollment, so stdout is the
    // code alone. The human-readable line is a stderr diagnostic and does not
    // repeat the secret.
    const printed = await cli(
      ["issue-runner-enrollment", ownerEmail],
      undefined,
      {},
      true,
    );
    const code = printedCode(printed);
    issuedCodes.push(code);
    assert.ok(printed.stderr.trim(), "a diagnostic is written to stderr");
    assert.equal(printed.stderr.includes(code), false, "the code is not echoed");

    const enrollment = enrollmentByCode(site, code);
    assert.deepEqual(
      {
        user_id: enrollment.user_id,
        runner_kind: enrollment.runner_kind,
        lane: enrollment.lane,
        region: enrollment.region,
        isolation_profile: enrollment.isolation_profile,
        public_base_url: enrollment.public_base_url,
        command_json: enrollment.command_json,
        status: enrollment.status,
      },
      {
        user_id: owner,
        runner_kind: "connected_runner",
        lane: "dedicated-runner",
        region: "user",
        isolation_profile: "reported",
        public_base_url: null,
        command_json: null,
        status: "issued",
      },
    );
    assert.match(enrollment.intended_run_id, /^attach:/);
    const ttl = (Date.parse(enrollment.expires_at) - Date.now()) / 1000;
    assert.ok(ttl > 590 && ttl <= 600, "the code expires in ten minutes");
    // Only the hash is stored; the raw code is in no column of the row.
    assert.equal(enrollment.token_hash, sha256Hex(code));
    assert.equal(
      sql(
        "SELECT count(*) AS n FROM runner_enrollments WHERE token_hash=? OR intended_run_id=? OR IFNULL(public_base_url,'')=? OR IFNULL(command_json,'')=?",
        code,
        code,
        code,
        code,
      )[0].n,
      0,
    );

    // The owner's browser route still mints the same enrollment shape; the CLI
    // and the page share one definition, so the two rows differ only by id.
    const login = await call("POST", "/api/auth/sign-in/email", {
      email: ownerEmail,
      password: ownerPassword,
    });
    assert.equal(login.status, 200, login.text);
    const cookie = site.sessionCookie(login);
    assert.ok(cookie);
    const minted = await call(
      "POST",
      "/v1/runners/attach-enrollments",
      {},
      { cookie },
    );
    assert.equal(minted.status, 201, minted.text);
    const browser = minted.json;
    assert.match(browser.enrollment_id, /.+/);
    assert.match(browser.enrollment_token, /^ato_enr_/);
    const browserRow = {
      ...sql(
        "SELECT runner_kind,lane,region,isolation_profile,public_base_url,command_json,status,expires_at FROM runner_enrollments WHERE id=?",
        browser.enrollment_id,
      )[0],
    };
    assert.deepEqual(
      Object.fromEntries(
        [
          "runner_kind",
          "lane",
          "region",
          "isolation_profile",
          "public_base_url",
          "command_json",
          "status",
        ].map((field) => [field, browserRow[field]]),
      ),
      {
        runner_kind: "connected_runner",
        lane: "dedicated-runner",
        region: "user",
        isolation_profile: "reported",
        public_base_url: null,
        command_json: null,
        status: "issued",
      },
    );
    assert.ok(
      Math.abs(Date.parse(browserRow.expires_at) - Date.parse(enrollment.expires_at)) <
        5000,
      "both entrances use the same expiry",
    );
    assert.equal(
      sql("SELECT token_hash FROM runner_enrollments WHERE id=?", browser.enrollment_id)[0]
        .token_hash,
      sha256Hex(browser.enrollment_token),
    );

    // The administrator's event names the owner and the enrollment, never the
    // code.
    const events = sql(
      "SELECT actor_user_id,actor_session_id,action,target_kind,target_id,detail_json FROM selfhost_admin_events WHERE action='runner.enrollment_issued'",
    );
    assert.equal(events.length, 1);
    const [event] = events;
    assert.equal(event.actor_user_id, null, "the host CLI has no signed-in actor");
    assert.equal(event.actor_session_id, null);
    assert.equal(event.target_kind, "runner_enrollment");
    assert.equal(event.target_id, enrollment.id);
    const detail = JSON.parse(event.detail_json);
    assert.equal(detail.email, ownerEmail);
    assert.equal(detail.enrollment_id, enrollment.id);
    assert.equal(JSON.stringify(detail).includes(code), false);
    assert.equal(
      sql("SELECT count(*) AS n FROM selfhost_admin_events WHERE detail_json LIKE '%ato_enr_%'")[0]
        .n,
      0,
      "no event records a code",
    );
  });

  await t.test("the code redeems once, under that account, and a second redemption is refused", async () => {
    const printed = await cli(
      ["issue-runner-enrollment", ownerEmail],
      undefined,
      {},
      true,
    );
    const code = printedCode(printed);
    issuedCodes.push(code);
    const enrollment = enrollmentByCode(site, code);

    const enrolled = await call("POST", ENROLL, {
      enrollment_token: code,
      display_name: "Guest second Runner",
      capabilities: [],
    });
    assert.equal(enrolled.status, 201, enrolled.text);
    const { runner, runner_token } = enrolled.json;
    assert.ok(runner.id);
    assert.ok(runner_token);
    const [device] = sql(
      "SELECT user_id,display_name,kind,management_kind FROM runner_devices WHERE id=?",
      runner.id,
    );
    assert.deepEqual(
      { ...device },
      {
        user_id: owner,
        display_name: "Guest second Runner",
        kind: "connected_runner",
        management_kind: "user_managed",
      },
    );
    const [claimed] = sql(
      "SELECT status,runner_device_id,claimed_at FROM runner_enrollments WHERE id=?",
      enrollment.id,
    );
    assert.equal(claimed.status, "claimed");
    assert.equal(claimed.runner_device_id, runner.id);
    assert.ok(claimed.claimed_at);

    const again = await call("POST", ENROLL, {
      enrollment_token: code,
      display_name: "Second redemption",
      capabilities: [],
    });
    assert.notEqual(again.status, 201, "a one-time code works once");
    assert.equal(again.json?.error, "already_claimed");
    assert.equal(
      sql("SELECT count(*) AS n FROM runner_devices WHERE user_id=?", owner)[0].n,
      1,
      "the refused redemption created no device",
    );

    // The owner finds the Runner in their own list.
    const login = await call("POST", "/api/auth/sign-in/email", {
      email: ownerEmail,
      password: ownerPassword,
    });
    const cookie = site.sessionCookie(login);
    const listed = await call("GET", "/v1/runners", undefined, { cookie });
    assert.equal(listed.status, 200, listed.text);
    assert.ok(
      listed.json.runners.some((entry) => entry.id === runner.id),
      "the Runner is the account's",
    );
  });

  await t.test("an unknown address and a suspended account are refused without a code", async () => {
    const unknown = await cli(["issue-runner-enrollment", "nobody@example.invalid"]);
    assert.equal(unknown.status, 1);
    assert.equal(unknown.stdout, "");
    assert.deepEqual(diagnosticLines(unknown.stderr), [
      "No user has that email address",
    ]);
    assert.doesNotMatch(unknown.stderr, /^\s+at\s/m);

    const created = await cli(["create-user", "guest@example.invalid", "--no-password"]);
    assert.equal(created.status, 0, created.stderr);
    const suspended = await cli(["suspend-user", "guest@example.invalid"]);
    assert.equal(suspended.status, 0, suspended.stderr);
    const [guest] = sql("SELECT id FROM user WHERE email='guest@example.invalid'");
    const refused = await cli(["issue-runner-enrollment", "guest@example.invalid"]);
    assert.equal(refused.status, 1);
    assert.equal(refused.stdout, "");
    assert.deepEqual(diagnosticLines(refused.stderr), [
      "A suspended account cannot enroll a Runner",
    ]);
    assert.equal(
      sql("SELECT count(*) AS n FROM runner_enrollments WHERE user_id=?", guest.id)[0].n,
      0,
      "a refused account receives no enrollment",
    );
    assert.equal(
      sql(
        "SELECT count(*) AS n FROM selfhost_admin_events WHERE action='runner.enrollment_issued' AND json_extract(detail_json,'$.email')=?",
        "guest@example.invalid",
      )[0].n,
      0,
      "a refused account records no issued event",
    );
  });

  await t.test("--name labels the code's Runner in the event and stays out of stdout", async () => {
    const printed = await cli(
      ["issue-runner-enrollment", ownerEmail, "--name", "  Workshop guest  "],
      undefined,
      {},
      true,
    );
    const code = printedCode(printed);
    issuedCodes.push(code);
    const enrollment = enrollmentByCode(site, code);
    const [event] = sql(
      "SELECT detail_json FROM selfhost_admin_events WHERE action='runner.enrollment_issued' AND target_id=?",
      enrollment.id,
    );
    assert.deepEqual(JSON.parse(event.detail_json).display_name, "Workshop guest");

    const empty = await cli(
      ["issue-runner-enrollment", ownerEmail, "--name", ""],
      undefined,
      {},
      true,
    );
    assert.equal(empty.status, 1);
    assert.equal(empty.stdout, "");
    assert.match(empty.stderr, /Runner name cannot be empty/);
    const tooLong = await cli(
      ["issue-runner-enrollment", ownerEmail, "--name", "x".repeat(101)],
      undefined,
      {},
      true,
    );
    assert.equal(tooLong.status, 1);
    assert.equal(tooLong.stdout, "");
    assert.match(tooLong.stderr, /at most 100/);
  });

  // A code is shown to the operator on purpose, but it is never a log line.
  assert.ok(issuedCodes.length >= 3);
  for (const code of issuedCodes)
    assert.equal(site.logs().includes(code), false, "a code reached the logs");
  site.assertNoSecretsLogged();
});
