/**
 * Inviting a new account by e-mail.
 *
 * The owner's default hand-over: when mail is configured and e-mail codes are
 * an enabled sign-in method, an administrator sends one message that asks the
 * person to sign in with the address they already read, instead of passing on
 * a setup link and code. The message carries no code, token or parameterised
 * link, and the setup code stays for addresses that cannot receive mail yet.
 *
 * These tests drive the real Coordinator over its listening sockets, as the
 * other self-host tests do; the SMTP server is an in-process double.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { randomBytes } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { installation } from "./auth-harness.mjs";
import { fakeSmtp, testAuthority } from "./mail-test-double.mjs";

const ADMIN = "/v1/selfhost/admin";
const temporary = resolve(".tmp");
await mkdir(temporary, { recursive: true });

function signIn(site, address, password) {
  return site.call("POST", "/api/auth/sign-in/email", { email: address, password });
}

/**
 * A Coordinator that can deliver mail: e-mail codes are enabled, so the
 * invitation is a way into the same account the setup code opens.
 */
async function mailInstallation(t) {
  const root = await mkdtemp(join(temporary, "invite-mail-"));
  const authority = await testAuthority(root);
  const smtpPassword = randomBytes(18).toString("hex");
  const smtpUser = "relay@example.invalid";
  const smtp = await fakeSmtp(authority.context, {
    implicit: true,
    username: smtpUser,
    password: smtpPassword,
  });
  const secretFile = join(root, "smtp-password");
  await writeFile(secretFile, smtpPassword + "\n", { mode: 0o600 });
  const site = await installation(t, () => ({
    ATO_AUTH_METHODS: "password,email_otp",
    ATO_MAIL: "smtp",
    ATO_MAIL_SMTP_HOST: "localhost",
    ATO_MAIL_SMTP_PORT: String(smtp.port),
    ATO_MAIL_SMTP_TLS: "implicit",
    ATO_MAIL_SMTP_USERNAME: smtpUser,
    ATO_MAIL_SMTP_PASSWORD_FILE: secretFile,
    ATO_MAIL_SMTP_CA_FILE: authority.ca,
    ATO_MAIL_FROM: "ato@example.invalid",
  }));
  site.secrets.add(smtpPassword);
  t.after(async () => {
    await smtp.close();
    await rm(root, { recursive: true, force: true });
  });
  return { site, smtp };
}

/** Age the delivered invitations so the ten-minute window has elapsed. */
function ageInvitations(site) {
  site.sql(
    "UPDATE selfhost_admin_events SET created_at=? WHERE action='user.invite'",
    new Date(Date.now() - 11 * 60_000).toISOString(),
  );
}

test("an invitation is a mailed instruction, not a handed-over setup code", { timeout: 180000 }, async (t) => {
  const { site, smtp } = await mailInstallation(t);
  const { call, sql, email: ownerEmail, password: ownerPassword } = site;
  await site.start();

  const adminLogin = await signIn(site, ownerEmail, ownerPassword);
  assert.equal(adminLogin.status, 200, adminLogin.text);
  const adminCookie = site.sessionCookie(adminLogin);
  assert.ok(adminCookie, "the administrator signed in");
  const asAdmin = (method, path, body, headers = {}) =>
    call(method, ADMIN + path, body, { cookie: adminCookie, ...headers });

  const personEmail = "person@example.invalid";
  const created = await site.cli(["create-user", personEmail, "--no-password"]);
  assert.equal(created.status, 0, created.stderr);
  const person = sql("SELECT id FROM user WHERE email=?", personEmail)[0];
  assert.ok(person, "the account exists");

  await t.test("the account list says invitations can arrive", async () => {
    const listed = await asAdmin("GET", "/users");
    assert.equal(listed.status, 200, listed.text);
    assert.deepEqual(listed.json.invitations, { available: true });
    assert.ok(listed.json.users.some((user) => user.id === person.id));
  });

  await t.test("one message says where to sign in, and carries no code", async () => {
    const invited = await asAdmin("POST", "/users/" + person.id + "/invite");
    assert.equal(invited.status, 200, invited.text);
    assert.deepEqual(invited.json, { email: personEmail });
    const message = await smtp.mail();
    assert.ok(message, "the invitation did not arrive");
    assert.equal(message.from, "FROM:<ato@example.invalid>");
    assert.equal(message.to, "TO:<person@example.invalid>");
    const separator = message.data.indexOf("\n\n");
    assert.ok(separator > 0, "the message has headers and a body");
    const headers = message.data.slice(0, separator);
    const body = message.data.slice(separator + 2);
    assert.match(
      headers,
      /^Subject: Ato のアカウント \/ Your Ato account \(control\.example\.invalid\)$/m,
    );
    // Japanese and English in one message, both naming the installation.
    assert.match(
      body,
      /^control\.example\.invalid に Ato のアカウントが作成されました。https:\/\/control\.example\.invalid\/ を開き、このメールアドレスを入力すると、サインインのコードが届きます。$/m,
    );
    assert.match(
      body,
      /^An Ato account was created for you at control\.example\.invalid\. Open https:\/\/control\.example\.invalid\/ and enter this address to receive a sign-in code\.$/m,
    );
    // No code, no token, no parameterised link and no setup path: the code
    // is asked for on the sign-in screen, after this message.
    assert.doesNotMatch(body, /\b\d{6}\b/);
    assert.doesNotMatch(body, /code=|token=|#|\?|\/setup/i);
  });

  await t.test("the action is recorded, without the message", async () => {
    const events = sql(
      "SELECT actor_user_id,actor_session_id,action,target_kind,target_id,detail_json FROM selfhost_admin_events WHERE action='user.invite'",
    );
    assert.equal(events.length, 1);
    const owner = sql("SELECT user_id FROM selfhost_host_owner")[0].user_id;
    assert.equal(events[0].actor_user_id, owner);
    assert.ok(events[0].actor_session_id, "the administrator's session is recorded");
    assert.equal(events[0].target_kind, "user");
    assert.equal(events[0].target_id, person.id);
    assert.deepEqual(JSON.parse(events[0].detail_json), { email: personEmail });
    const secret = sql("SELECT count(*) AS n FROM selfhost_admin_events WHERE detail_json LIKE '%code=%'");
    assert.equal(secret[0].n, 0);
  });

  await t.test("one invitation per account per ten minutes", async () => {
    const again = await asAdmin("POST", "/users/" + person.id + "/invite");
    assert.equal(again.status, 429, again.text);
    assert.deepEqual(again.json, { error: "invite_rate_limited" });
    assert.ok(Number(again.headers["retry-after"]) > 0);
    assert.equal(smtp.state.messages.length, 0, "a refused invitation sends no mail");
    // The window counts what was delivered: once it has passed, a new
    // invitation may be sent.
    ageInvitations(site);
    const resent = await asAdmin("POST", "/users/" + person.id + "/invite");
    assert.equal(resent.status, 200, resent.text);
    assert.ok(await smtp.mail(), "the second invitation arrived");
  });

  await t.test("a suspended account is refused and no mail goes out", async () => {
    ageInvitations(site);
    const suspended = await asAdmin("POST", "/users/" + person.id + "/suspend");
    assert.equal(suspended.status, 200, suspended.text);
    const refused = await asAdmin("POST", "/users/" + person.id + "/invite");
    assert.equal(refused.status, 409, refused.text);
    assert.deepEqual(refused.json, { error: "account_suspended" });
    assert.equal(smtp.state.messages.length, 0, "a suspended account is not mailed");
    await asAdmin("POST", "/users/" + person.id + "/resume");
  });

  await t.test("only an administrator may invite", async () => {
    ageInvitations(site);
    const memberEmail = "member@example.invalid";
    const memberPassword = randomBytes(24).toString("hex");
    site.secrets.add(memberPassword);
    const added = await site.cli(
      ["create-user", memberEmail],
      memberPassword + "\n",
    );
    assert.equal(added.status, 0, added.stderr);
    const memberLogin = await signIn(site, memberEmail, memberPassword);
    assert.equal(memberLogin.status, 200, memberLogin.text);
    const memberCookie = site.sessionCookie(memberLogin);
    const refused = await call(
      "POST",
      ADMIN + "/users/" + person.id + "/invite",
      {},
      { cookie: memberCookie },
    );
    assert.equal(refused.status, 403, refused.text);
    assert.deepEqual(refused.json, { error: "admin_required" });
    assert.equal(smtp.state.messages.length, 0);
  });

  await t.test("an invitation written by another site is refused", async () => {
    ageInvitations(site);
    const refused = await asAdmin(
      "POST",
      "/users/" + person.id + "/invite",
      {},
      { origin: "https://evil.example" },
    );
    assert.equal(refused.status, 403, refused.text);
    assert.deepEqual(refused.json, { error: "origin_rejected" });
    assert.equal(smtp.state.messages.length, 0);
  });

  await t.test("a delivery failure is the failure class, never the server reply", async () => {
    ageInvitations(site);
    const refusedEmail = "refused@example.invalid";
    const refusedAccount = await site.cli([
      "create-user",
      refusedEmail,
      "--no-password",
    ]);
    assert.equal(refusedAccount.status, 0, refusedAccount.stderr);
    const refusedId = sql("SELECT id FROM user WHERE email=?", refusedEmail)[0].id;
    const failed = await asAdmin("POST", "/users/" + refusedId + "/invite");
    assert.equal(failed.status, 502, failed.text);
    assert.deepEqual(failed.json, {
      error: "invite_delivery_failed",
      reason: "recipient_rejected",
    });
    // Nothing the mail server said is repeated, and nothing is recorded as
    // delivered.
    assert.doesNotMatch(failed.text, /no such mailbox/i);
    assert.equal(
      sql(
        "SELECT count(*) AS n FROM selfhost_admin_events WHERE action='user.invite' AND target_id=?",
        refusedId,
      )[0].n,
      0,
    );
    assert.equal(smtp.state.messages.length, 0);
    // A refused delivery did not spend the window: it can be retried at once.
    const retried = await asAdmin("POST", "/users/" + refusedId + "/invite");
    assert.equal(retried.status, 502, retried.text);
  });

  site.assertNoSecretsLogged();
});

test("a host that cannot deliver mail offers no invitation", { timeout: 120000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call, sql, email: ownerEmail, password: ownerPassword } = site;
  await site.start();
  const adminLogin = await signIn(site, ownerEmail, ownerPassword);
  const adminCookie = site.sessionCookie(adminLogin);
  const asAdmin = (method, path, body) =>
    call(method, ADMIN + path, body, { cookie: adminCookie });

  const personEmail = "person@example.invalid";
  const created = await site.cli(["create-user", personEmail, "--no-password"]);
  assert.equal(created.status, 0, created.stderr);
  const person = sql("SELECT id FROM user WHERE email=?", personEmail)[0];

  const listed = await asAdmin("GET", "/users");
  assert.equal(listed.status, 200, listed.text);
  assert.deepEqual(listed.json.invitations, { available: false });

  const refused = await asAdmin("POST", "/users/" + person.id + "/invite");
  assert.equal(refused.status, 409, refused.text);
  assert.deepEqual(refused.json, { error: "invite_unavailable" });
  // The setup code remains the hand-over on this host.
  assert.equal(
    (await asAdmin("POST", "/users/" + person.id + "/setup-code")).status,
    201,
  );
});
