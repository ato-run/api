import assert from "node:assert/strict";
import test from "node:test";
import { once } from "node:events";
import { createServer as createTcpServer } from "node:net";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { request as httpRequest } from "node:http";
import { authConfig } from "./auth-config.mjs";
import { fakeSmtp, testAuthority } from "./mail-test-double.mjs";

const script = resolve("dist/selfhost/server.mjs");
const temporary = resolve(".tmp");
await mkdir(temporary, { recursive: true });

async function reservePort() {
  const reserved = createTcpServer();
  reserved.listen(0, "127.0.0.1");
  await once(reserved, "listening");
  const value = reserved.address().port;
  await new Promise((done) => reserved.close(done));
  return value;
}

test("sign-in configuration fails closed", async (t) => {
  const root = await mkdtemp(join(temporary, "auth-config-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const secret = join(root, "smtp-password");
  await writeFile(secret, "relay-secret\n", { mode: 0o600 });
  const mail = {
    ATO_MAIL: "smtp",
    ATO_MAIL_SMTP_HOST: "mail.example.invalid",
    ATO_MAIL_SMTP_TLS: "starttls",
    ATO_MAIL_SMTP_USERNAME: "relay",
    ATO_MAIL_SMTP_PASSWORD_FILE: secret,
    ATO_MAIL_FROM: "ato@example.invalid",
  };
  assert.deepEqual(authConfig({}), {
    methods: ["password"],
    auto: [],
    mail: null,
    proxy: { socket: undefined, peers: [], clientAddressHeader: undefined, identity: null },
  });
  const both = authConfig({ ...mail, ATO_AUTH_METHODS: "password, email_otp" });
  assert.deepEqual(both.methods, ["password", "email_otp"]);
  assert.equal(both.mail.port, 587);
  assert.equal(both.mail.password, "relay-secret");
  // The deployment this slice targets: the installation's own Ato Mail.
  const target = authConfig({
    ATO_AUTH_METHODS: "password,email_otp",
    ATO_MAIL: "ato_mail",
    ATO_MAIL_SMTP_HOST: "mail.ato.run",
    ATO_MAIL_SMTP_PORT: "465",
    ATO_MAIL_SMTP_TLS: "implicit",
    ATO_MAIL_SMTP_USERNAME: "no-reply@atousercontent.com",
    ATO_MAIL_SMTP_PASSWORD_FILE: secret,
    ATO_MAIL_FROM: "no-reply@atousercontent.com",
  }).mail;
  assert.deepEqual(
    [target.kind, target.host, target.port, target.tls, target.from, target.ca],
    ["ato_mail", "mail.ato.run", 465, "implicit", "no-reply@atousercontent.com", undefined],
  );
  for (const [env, message] of [
    [{ ATO_AUTH_METHODS: "password,magic" }, /unknown sign-in method "magic"/],
    [{ ATO_AUTH_METHODS: "" }, /at least one/],
    [{ ATO_AUTH_METHODS: "password,password" }, /twice/],
    [{ ATO_AUTH_METHODS: "email_otp" }, /email_otp requires ATO_MAIL/],
    [{ ATO_AUTH_METHODS: "no_auth,password" }, /no_auth cannot be combined/],
    [{ ATO_AUTH_AUTO_METHODS: "trusted_proxy" }, /trusted_proxy is not enabled/],
    [{ ATO_AUTH_AUTO_METHODS: "password" }, /cannot be tried automatically/],
    [{ ATO_AUTH_AUTO_METHODS: "sso" }, /unknown sign-in method/],
    [{ ATO_MAIL: "sendgrid" }, /ATO_MAIL must be/],
    [{ ATO_MAIL_SMTP_HOST: "mail.example.invalid" }, /set while ATO_MAIL is none/],
    [{ ...mail, ATO_MAIL_SMTP_TLS: "none" }, /implicit or starttls/],
    [{ ...mail, ATO_MAIL_SMTP_TLS: undefined }, /implicit or starttls/],
    [{ ...mail, ATO_MAIL_SMTP_PASSWORD_FILE: join(root, "absent") }, /could not be read/],
    [{ ...mail, ATO_MAIL_SMTP_PASSWORD_FILE: "relative" }, /absolute path/],
    [{ ...mail, ATO_MAIL_SMTP_USERNAME: undefined }, /USERNAME is required/],
    [{ ...mail, ATO_MAIL_FROM: "Ato <ato@example.invalid>" }, /ATO_MAIL_FROM/],
    [{ ...mail, ATO_MAIL_SMTP_PORT: "0" }, /Invalid ATO_MAIL_SMTP_PORT/],
  ]) {
    assert.throws(() => authConfig(env), (error) => {
      assert.match(error.message, message);
      assert.doesNotMatch(error.message, /relay-secret/);
      return true;
    });
  }
});

test(
  "registered people sign in with the methods the host enabled",
  { timeout: 120000 },
  async (t) => {
    const root = await mkdtemp(join(temporary, "auth-test-"));
    const authority = await testAuthority(root);
    const smtpPassword = randomBytes(18).toString("hex");
    const smtpUser = "relay@example.invalid";
    const smtp = await fakeSmtp(authority.context, {
      implicit: true,
      username: smtpUser,
      password: smtpPassword,
    });
    const startTls = await fakeSmtp(authority.context, {
      implicit: false,
      username: smtpUser,
      password: smtpPassword,
    });
    const secretFile = join(root, "smtp-password");
    await writeFile(secretFile, smtpPassword + "\n", { mode: 0o600 });
    const port = await reservePort();
    const host = "control.example.invalid";
    const origin = "https://" + host;
    const password = randomBytes(24).toString("hex");
    const email = "owner@example.invalid";
    const env = {
      PATH: process.env.PATH,
      ATO_PUBLIC_ORIGIN: origin,
      ATO_DATA_DIR: join(root, "data"),
      PORT: String(port),
      ATO_AUTH_METHODS: "password,email_otp",
      ATO_MAIL: "smtp",
      ATO_MAIL_SMTP_HOST: "localhost",
      ATO_MAIL_SMTP_PORT: String(smtp.port),
      ATO_MAIL_SMTP_TLS: "implicit",
      ATO_MAIL_SMTP_USERNAME: smtpUser,
      ATO_MAIL_SMTP_PASSWORD_FILE: secretFile,
      ATO_MAIL_SMTP_CA_FILE: authority.ca,
      ATO_MAIL_FROM: "ato@example.invalid",
    };
    const secrets = new Set([smtpPassword, password]);
    let logs = "";
    // Asynchronous: the mail server lives in this process's event loop.
    const cli = (args, input, overrides = {}) =>
      new Promise((accept, reject) => {
        const child = spawn(process.execPath, [script, ...args], {
          env: { ...env, ...overrides },
          stdio: ["pipe", "pipe", "pipe"],
        });
        const result = { stdout: "", stderr: "" };
        child.stdout.on("data", (data) => (result.stdout += data));
        child.stderr.on("data", (data) => (result.stderr += data));
        child.once("error", reject);
        child.once("close", (status) => {
          logs += result.stdout + result.stderr;
          accept({ ...result, status });
        });
        child.stdin.end(input ?? "");
      });
    let server;
    async function stop() {
      if (!server || server.exitCode !== null || server.signalCode !== null)
        return;
      const ended = once(server, "exit");
      server.kill();
      await ended;
    }
    async function start(overrides = {}) {
      const child = spawn(process.execPath, [script], {
        env: { ...env, ...overrides },
        stdio: ["ignore", "pipe", "pipe"],
      });
      let output = "";
      child.stderr.on("data", (data) => { logs += data; output += data; });
      const ready = new Promise((accept, reject) => {
        child.once("error", reject);
        child.once("exit", () => reject(new Error(output)));
        child.stdout.on("data", (data) => {
          logs += data;
          output += data;
          if (/listening on port/.test(output)) accept();
        });
      });
      server = child;
      await ready;
    }
    t.after(async () => {
      await stop();
      await smtp.close();
      await startTls.close();
      await rm(root, { recursive: true, force: true });
    });
    const call = (method, path, body, headers = {}) =>
      new Promise((accept, reject) => {
        const req = httpRequest(
          `http://127.0.0.1:${port}${path}`,
          {
            method,
            headers: {
              host,
              ...(method === "GET" ? {} : { origin, "content-type": "application/json" }),
              ...headers,
            },
          },
          (res) => {
            let text = "";
            res.setEncoding("utf8");
            res.on("data", (chunk) => (text += chunk));
            res.on("end", () => {
              let json = null;
              try { json = JSON.parse(text); } catch {}
              accept({ status: res.statusCode, headers: res.headers, text, json });
            });
          },
        );
        req.on("error", reject);
        req.end(body === undefined ? undefined : JSON.stringify(body));
      });
    const db = () => new DatabaseSync(join(env.ATO_DATA_DIR, "coordinator.sqlite"));
    function sql(statement, ...args) {
      const handle = db();
      try {
        return handle.prepare(statement).all(...args);
      } finally {
        handle.close();
      }
    }
    const resetLimits = () => sql("DELETE FROM managed_cloud_mvp_rate_limits");
    const sendCode = (address) =>
      call("POST", "/api/auth/email-otp/send-verification-otp", {
        email: address,
        type: "sign-in",
      });
    const checkCode = (address, otp) =>
      call("POST", "/api/auth/sign-in/email-otp", { email: address, otp });
    const sessionCookie = (response) =>
      response.headers["set-cookie"]?.find((value) =>
        value.startsWith("__Host-ato.session_token="),
      );
    const signedIn = async (cookie) =>
      (await call("GET", "/v1/runners", undefined, { cookie })).status === 200;
    async function issuedCode(address = email) {
      const sent = await sendCode(address);
      assert.equal(sent.status, 200, sent.text);
      const message = await smtp.mail();
      assert.ok(message, "no sign-in message arrived");
      const code = message.data.match(/code for control\.example\.invalid is (\d{6})\./)[1];
      secrets.add(code);
      return { code, message };
    }

    assert.equal((await cli(["create-owner", email], password + "\n")).status, 0);

    await t.test("startup refuses an inconsistent configuration", async () => {
      for (const [overrides, message] of [
        [{ ATO_MAIL: "none", ATO_MAIL_SMTP_HOST: undefined, ATO_MAIL_SMTP_PORT: undefined,
          ATO_MAIL_SMTP_TLS: undefined, ATO_MAIL_SMTP_USERNAME: undefined,
          ATO_MAIL_SMTP_PASSWORD_FILE: undefined, ATO_MAIL_SMTP_CA_FILE: undefined,
          ATO_MAIL_FROM: undefined }, /email_otp requires ATO_MAIL/],
        [{ ATO_AUTH_METHODS: "password,token" }, /unknown sign-in method/],
        [{ ATO_AUTH_AUTO_METHODS: "trusted_proxy" }, /not enabled/],
        [{ ATO_AUTH_METHODS: "no_auth,password" }, /cannot be combined/],
      ]) {
        const result = await cli([], undefined, overrides);
        assert.notEqual(result.status, 0);
        assert.match(result.stderr, message);
        assert.doesNotMatch(result.stdout, /listening/);
      }
    });

    await start();

    await t.test("the sign-in screen learns only the enabled methods", async () => {
      const methods = await call("GET", "/v1/selfhost/auth");
      assert.equal(methods.status, 200);
      assert.deepEqual(methods.json, { methods: ["password", "email_otp"] });
    });

    let cookie;
    await t.test("a mailed code signs the owner in with a host-only session", async () => {
      const { code, message } = await issuedCode(" Owner@Example.invalid ");
      assert.equal(message.from, "FROM:<ato@example.invalid>");
      assert.equal(message.to, "TO:<owner@example.invalid>");
      assert.match(message.data, /^Subject: Your Ato sign-in code$/m);
      assert.match(message.data, /expires in 10 minutes/);
      const stored = sql("SELECT value, expiresAt FROM verification");
      assert.equal(stored.length, 1);
      assert.ok(!stored[0].value.includes(code), "the code is stored hashed");
      const lifetime = stored[0].expiresAt - Date.now();
      assert.ok(lifetime > 9 * 60_000 && lifetime <= 10 * 60_000, String(lifetime));
      const login = await checkCode("OWNER@example.invalid", code);
      assert.equal(login.status, 200, login.text);
      const issued = sessionCookie(login);
      assert.match(issued, /; Secure/i);
      assert.match(issued, /; HttpOnly/i);
      assert.match(issued, /; SameSite=Lax/i);
      assert.match(issued, /; Path=\/(;|$)/i);
      assert.match(issued, /; Max-Age=2592000(;|$)/i);
      assert.doesNotMatch(issued, /; Domain=/i);
      cookie = issued.split(";")[0];
      secrets.add(decodeURIComponent(cookie.split("=")[1]));
      const session = await call("GET", "/api/auth/get-session", undefined, { cookie });
      assert.equal(session.json.user.email, email);
      const expires = Date.parse(session.json.session.expiresAt) - Date.now();
      assert.ok(Math.abs(expires - 30 * 86_400_000) < 60_000, String(expires));
      assert.ok(await signedIn(cookie));
      // A code is spent by its first use.
      assert.equal((await checkCode(email, code)).status, 401);
      assert.equal(sql("SELECT count(*) AS n FROM user")[0].n, 1);
    });

    await t.test("a session in use is extended", async () => {
      const [{ id }] = sql("SELECT id FROM session");
      const stale = Date.now() - 2 * 86_400_000;
      sql("UPDATE session SET updatedAt=?, expiresAt=? WHERE id=? RETURNING id",
        stale, stale + 30 * 86_400_000, id);
      const renewed = await call("GET", "/api/auth/get-session", undefined, { cookie });
      assert.match(sessionCookie(renewed), /; Max-Age=2592000(;|$)/i);
      const [{ expiresAt }] = sql("SELECT expiresAt FROM session WHERE id=?", id);
      assert.ok(Math.abs(expiresAt - Date.now() - 30 * 86_400_000) < 60_000);
    });

    await t.test("a code and a session survive an API restart", async () => {
      const { code } = await issuedCode();
      await stop();
      await start();
      assert.ok(await signedIn(cookie));
      const login = await checkCode(email, code);
      assert.equal(login.status, 200, login.text);
      assert.ok(await signedIn(sessionCookie(login).split(";")[0]));
    });

    let refusal;
    await t.test("three wrong codes lock the issued code", async () => {
      resetLimits();
      const { code } = await issuedCode();
      const wrong = code === "000000" ? "000001" : "000000";
      for (let attempt = 0; attempt < 3; attempt++) {
        refusal = await checkCode(email, wrong);
        assert.equal(refusal.status, 401);
        assert.deepEqual(refusal.json, { error: "invalid_code" });
        assert.equal(sessionCookie(refusal), undefined);
      }
      const locked = await checkCode(email, code);
      assert.equal(locked.status, 401);
      assert.equal(locked.text, refusal.text);
      // Still locked on the next try; only a newly issued code works.
      assert.equal((await checkCode(email, code)).status, 401);
      const fresh = await issuedCode();
      assert.equal((await checkCode(email, fresh.code)).status, 200);
    });

    await t.test("an expired code is refused like a wrong one", async () => {
      resetLimits();
      const { code } = await issuedCode();
      sql("UPDATE verification SET expiresAt=? RETURNING id", Date.now() - 1000);
      const expired = await checkCode(email, code);
      assert.equal(expired.status, 401);
      assert.equal(expired.text, refusal.text);
      for (const malformed of ["12345", "1234567", "abcdef", ""])
        assert.equal((await checkCode(email, malformed)).text, refusal.text);
    });

    await t.test("an address with no account is told so and never created", async () => {
      resetLimits();
      while (await smtp.mail());
      const stranger = "stranger@example.invalid";
      // A registered address still signs in, whatever its case.
      const known = await sendCode("OWNER@Example.Invalid");
      assert.equal(known.status, 200, known.text);
      assert.deepEqual(known.json, { success: true });
      assert.equal(known.headers["set-cookie"], undefined);
      const message = await smtp.mail();
      assert.ok(message, "no sign-in message arrived");
      assert.equal(message.to, `TO:<${email}>`);
      // An address no account has is told so, before Better Auth runs.
      const unknown = await sendCode(stranger);
      assert.equal(unknown.status, 404);
      assert.deepEqual(unknown.json, { error: "unknown_email" });
      assert.equal(unknown.headers["set-cookie"], undefined);
      await new Promise((done) => setTimeout(done, 300));
      assert.equal(smtp.state.messages.length, 0, "mail was sent to an unknown address");
      // The check route still answers a stranger like a wrong code, and keeps
      // answering alike past the attempt limit.
      const guess = await checkCode(stranger, "123456");
      assert.equal(guess.status, 401);
      assert.equal(guess.text, refusal.text);
      for (let attempt = 0; attempt < 4; attempt++)
        assert.equal((await checkCode(stranger, "123456")).text, refusal.text);
      assert.deepEqual(sql("SELECT email FROM user").map((row) => row.email), [email]);
      assert.equal(
        sql("SELECT count(*) AS n FROM verification WHERE identifier LIKE '%stranger%'")[0].n,
        0,
      );
    });

    await t.test("a malformed request for a code is still refused", async () => {
      resetLimits();
      for (const body of [
        undefined,
        {},
        { email: "stranger@example.invalid" },
        { email: "", type: "sign-in" },
        { email: "stranger@example.invalid", type: "email-verification" },
        { email: "x".repeat(255) + "@example.invalid", type: "sign-in" },
      ]) {
        const malformed = await call(
          "POST",
          "/api/auth/email-otp/send-verification-otp",
          body,
        );
        assert.equal(malformed.status, 400);
        assert.deepEqual(malformed.json, { error: "invalid_request" });
      }
      // Refused before the limits, so they were not spent.
      assert.equal((await sendCode("stranger@example.invalid")).status, 404);
    });

    await t.test("requests for a code are limited per address and per peer", async () => {
      // Three per address, whether or not the address has an account.
      for (const [address, answer] of [
        [email, 200],
        ["stranger@example.invalid", 404],
      ]) {
        resetLimits();
        const answers = [];
        for (let attempt = 0; attempt < 4; attempt++)
          answers.push(await sendCode(address));
        assert.deepEqual(
          answers.map((response) => response.status),
          [answer, answer, answer, 429],
        );
        assert.deepEqual(answers[3].json, { error: "rate_limited" });
        assert.ok(Number(answers[3].headers["retry-after"]) > 0);
      }
      while (await smtp.mail());
      // The limit outlives a restart.
      await stop();
      await start();
      assert.equal((await sendCode("stranger@example.invalid")).status, 429);
      resetLimits();
      const statuses = [];
      for (let attempt = 0; attempt < 11; attempt++)
        statuses.push((await sendCode(`person${attempt}@example.invalid`)).status);
      // Ten per peer, then the refusal; none of those addresses has an account.
      assert.deepEqual(statuses, [...Array(10).fill(404), 429]);
      resetLimits();
      const checks = [];
      for (let attempt = 0; attempt < 11; attempt++)
        checks.push((await checkCode(email, "000000")).status);
      assert.deepEqual(checks, [...Array(10).fill(401), 429]);
      resetLimits();
    });

    await t.test("a failed delivery answers the same and logs only its class", async () => {
      resetLimits();
      await stop();
      await start({ ATO_MAIL_SMTP_PORT: String(await reservePort()) });
      const sent = await sendCode(email);
      assert.equal(sent.status, 200);
      assert.equal(sent.text, '{"success":true}');
      for (let attempt = 0; attempt < 100 && !/delivery failed/.test(logs); attempt++)
        await new Promise((done) => setTimeout(done, 20));
      assert.match(logs, /Sign-in code delivery failed: connect_failed/);
      await stop();
      await start();
    });

    await t.test("password sign-in follows the enabled methods", async () => {
      const credentials = { email, password };
      const login = await call("POST", "/api/auth/sign-in/email", credentials);
      assert.equal(login.status, 200, login.text);
      assert.match(sessionCookie(login), /; SameSite=Lax/i);
      assert.equal(
        (await call("POST", "/api/auth/sign-in/email", { email, password: "wrong-password" })).status,
        401,
      );
      await stop();
      await start({ ATO_AUTH_METHODS: "email_otp" });
      assert.deepEqual((await call("GET", "/v1/selfhost/auth")).json, { methods: ["email_otp"] });
      assert.equal((await call("POST", "/api/auth/sign-in/email", credentials)).status, 404);
      const { code } = await issuedCode();
      assert.equal((await checkCode(email, code)).status, 200);
      await stop();
      // Without mail the code routes do not exist.
      const passwordOnly = Object.fromEntries(
        Object.keys(env).filter((key) => key.startsWith("ATO_MAIL")).map((key) => [key, undefined]),
      );
      await start({ ...passwordOnly, ATO_AUTH_METHODS: undefined });
      assert.deepEqual((await call("GET", "/v1/selfhost/auth")).json, { methods: ["password"] });
      assert.equal((await sendCode(email)).status, 404);
      assert.equal((await checkCode(email, "123456")).status, 404);
      assert.equal((await call("POST", "/api/auth/sign-in/email", credentials)).status, 200);
      await stop();
      await start();
    });

    await t.test("the host changes an address and a password", async () => {
      resetLimits();
      sql("INSERT INTO user (id,name,email,emailVerified) VALUES ('member','Member','member@example.invalid',0) RETURNING id");
      const login = await call("POST", "/api/auth/sign-in/email", { email, password });
      const before = sessionCookie(login).split(";")[0];
      assert.ok(await signedIn(before));
      const pending = await issuedCode();
      const renamed = "kohsuke@example.invalid";

      const taken = await cli(["set-user-email", email, "Member@example.invalid"]);
      assert.notEqual(taken.status, 0);
      assert.match(taken.stderr, /already has that email address/);
      assert.notEqual((await cli(["set-user-email", "absent@example.invalid", renamed])).status, 0);
      assert.notEqual((await cli(["set-user-email", email, "not-an-address"])).status, 0);
      assert.ok(await signedIn(before));

      const changed = await cli(["set-user-email", email, renamed]);
      assert.equal(changed.status, 0, changed.stderr);
      assert.equal(await signedIn(before), false);
      assert.equal(await signedIn(cookie), false);
      assert.equal(sql("SELECT count(*) AS n FROM session")[0].n, 0);
      // The old address and the code mailed to it no longer sign in.
      assert.equal((await checkCode(email, pending.code)).status, 401);
      assert.equal((await call("POST", "/api/auth/sign-in/email", { email, password })).status, 401);
      const listed = await cli(["list-users"]);
      assert.equal(listed.status, 0);
      assert.deepEqual(
        JSON.parse(listed.stdout).map(({ email, verified }) => [email, verified]),
        [[renamed, true], ["member@example.invalid", false]],
      );
      assert.deepEqual(Object.keys(JSON.parse(listed.stdout)[0]), [
        "id",
        "email",
        "verified",
        "name",
        "title",
        "is_admin",
        "is_owner",
        "suspended_at",
      ]);
      const viaCode = await issuedCode(renamed);
      assert.equal(viaCode.message.to, `TO:<${renamed}>`);
      assert.equal((await checkCode(renamed, viaCode.code)).status, 200);

      // Clears Better Auth's in-memory limit on password attempts.
      await stop();
      await start();
      const next = randomBytes(24).toString("hex");
      secrets.add(next);
      const held = sessionCookie(
        await call("POST", "/api/auth/sign-in/email", { email: renamed, password }),
      ).split(";")[0];
      assert.notEqual((await cli(["set-user-password", renamed], "short\n")).status, 0);
      const reset = await cli(["set-user-password", renamed], next + "\n");
      assert.equal(reset.status, 0, reset.stderr);
      assert.equal(await signedIn(held), false);
      assert.equal((await call("POST", "/api/auth/sign-in/email", { email: renamed, password })).status, 401);
      assert.equal((await call("POST", "/api/auth/sign-in/email", { email: renamed, password: next })).status, 200);
      assert.equal(sql("SELECT count(*) AS n FROM account WHERE providerId='credential'")[0].n, 1);
    });

    /** A refusal is non-zero, one line of explanation, and no throw site. */
    function assertRefusedOnce(result, pattern) {
      assert.notEqual(result.status, 0, result.stdout || result.stderr);
      assert.match(result.stderr, pattern);
      assert.doesNotMatch(result.stderr, /^\s+at\s/m);
      const lines = result.stderr
        .split("\n")
        .filter((line) => line.trim())
        .filter((line) => !/ExperimentalWarning|--trace-warnings/.test(line));
      assert.equal(
        lines.length,
        1,
        "expected one line: " + JSON.stringify(result.stderr),
      );
    }

    await t.test("delete-user removes a person who owns nothing", async () => {
      // A clean sign-in limiter: the earlier subtests spent the last window.
      await stop();
      await start();
      resetLimits();
      const [owner] = sql(
        "SELECT u.id AS id, u.email AS email FROM user u JOIN admin_users a ON a.user_id=u.id",
      );
      assert.ok(owner, "the installation has an owner");
      // An Instance owned by somebody else, so an account mapping can name
      // this person without giving them the Instance or a membership.
      sql(
        "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload','Delete test') RETURNING id",
        "compute-delete-test",
        owner.id,
      );
      sql(
        "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?) RETURNING id",
        "schema-delete-test",
        "compute-delete-test",
        "revision-delete-test",
        "materialization-delete-test",
      );
      sql(
        "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?) RETURNING id",
        "instance-delete-test",
        owner.id,
        "compute-delete-test",
        "schema-delete-test",
        "cinst-delete-test",
      );
      const personEmail = "removable@example.invalid";
      const personPassword = randomBytes(24).toString("hex");
      secrets.add(personPassword);
      const created = await cli(["create-user", personEmail], personPassword + "\n");
      assert.equal(created.status, 0, created.stderr);
      const [person] = sql("SELECT id FROM user WHERE email=?", personEmail);
      assert.ok(person, "create-user made the person");
      const login = await call("POST", "/api/auth/sign-in/email", {
        email: personEmail,
        password: personPassword,
      });
      assert.equal(login.status, 200, login.text);
      const cookie = sessionCookie(login).split(";")[0];
      assert.ok(await signedIn(cookie));
      assert.equal(
        sql("SELECT count(*) AS n FROM session WHERE userId=?", person.id)[0].n,
        1,
      );
      // The rest only identifies this person: a sign-in code in flight, the
      // pairing code a browser would use, a network identity, and an account
      // mapping on another person's Instance.
      assert.equal((await sendCode(personEmail)).status, 200);
      // Taken out of the queue here; the mail test later reads its own message.
      assert.ok(await smtp.mail(), "the sign-in code was delivered");
      const verificationRows = sql("SELECT count(*) AS n FROM verification")[0].n;
      sql(
        "INSERT INTO selfhost_pairing_codes(code_hash,user_id,expires_at) VALUES(?,?,?)",
        "pairing-code-for-deletion",
        person.id,
        Date.now() + 60_000,
      );
      const linkedIdentity = await cli([
        "link-identity",
        personEmail,
        "proxy",
        "removable-person",
      ]);
      assert.equal(linkedIdentity.status, 0, linkedIdentity.stderr);
      const linkedAccount = await cli([
        "link-app-account",
        "instance-delete-test",
        "--user",
        personEmail,
        "--account",
        "removable-account",
      ]);
      assert.equal(linkedAccount.status, 0, linkedAccount.stderr);

      const deleted = await cli(["delete-user", personEmail]);
      assert.equal(deleted.status, 0, deleted.stderr);
      const answers = deleted.stdout.trimEnd().split("\n");
      assert.equal(answers.length, 1, JSON.stringify(deleted.stdout));
      assert.deepEqual(JSON.parse(answers[0]), {
        deleted: true,
        email: personEmail,
      });
      // Only the person went; the Instance stays with its owner.
      assert.equal(
        sql("SELECT count(*) AS n FROM compute_instances WHERE id='instance-delete-test'")[0].n,
        1,
      );
      for (const [table, column] of [
        ["user", "id"],
        ["account", "userId"],
        ["session", "userId"],
        ["passkey", "userId"],
        ["selfhost_pairing_codes", "user_id"],
        ["selfhost_identity_links", "user_id"],
        ["selfhost_app_accounts", "user_id"],
        ["selfhost_oidc_codes", "user_id"],
        ["selfhost_oidc_tokens", "user_id"],
      ])
        assert.deepEqual(
          sql("SELECT * FROM " + table + " WHERE " + column + "=?", person.id),
          [],
          table,
        );
      assert.deepEqual(
        sql(
          "SELECT identifier FROM verification WHERE identifier IN (?,?)",
          "sign-in-otp-" + personEmail,
          personEmail,
        ),
        [],
      );
      // The one code in flight went with the person; anybody else's stays.
      assert.equal(
        sql("SELECT count(*) AS n FROM verification")[0].n,
        verificationRows - 1,
      );
      // The browser session that person held is over, and the password does
      // not sign in again.
      assert.equal(await signedIn(cookie), false);
      assert.equal(
        (
          await call("POST", "/api/auth/sign-in/email", {
            email: personEmail,
            password: personPassword,
          })
        ).status,
        401,
      );
    });

    await t.test("delete-user refuses the installation owner", async () => {
      const [owner] = sql(
        "SELECT u.id AS id, u.email AS email FROM user u JOIN admin_users a ON a.user_id=u.id",
      );
      const counts = () => ({
        users: sql("SELECT count(*) AS n FROM user")[0].n,
        accounts: sql("SELECT count(*) AS n FROM account")[0].n,
        sessions: sql("SELECT count(*) AS n FROM session")[0].n,
      });
      const before = counts();
      assertRefusedOnce(
        await cli(["delete-user", owner.email]),
        /installation owner/,
      );
      assert.deepEqual(counts(), before);
      assert.equal(
        sql("SELECT count(*) AS n FROM user WHERE id=?", owner.id)[0].n,
        1,
      );
    });

    await t.test("delete-user refuses a person who owns an Instance", async () => {
      const instanceOwnerEmail = "instance-owner@example.invalid";
      const password = randomBytes(24).toString("hex");
      secrets.add(password);
      const created = await cli(["create-user", instanceOwnerEmail], password + "\n");
      assert.equal(created.status, 0, created.stderr);
      const [instanceOwner] = sql(
        "SELECT id FROM user WHERE email=?",
        instanceOwnerEmail,
      );
      sql(
        "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload','Owned') RETURNING id",
        "compute-owned",
        instanceOwner.id,
      );
      sql(
        "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?) RETURNING id",
        "schema-owned",
        "compute-owned",
        "revision-owned",
        "materialization-owned",
      );
      // A removed App is still in the table and still the person's.
      sql(
        "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug,status) VALUES(?,?,?,?,?,'deleted') RETURNING id",
        "instance-owned",
        instanceOwner.id,
        "compute-owned",
        "schema-owned",
        "cinst-owned",
      );
      assertRefusedOnce(
        await cli(["delete-user", instanceOwnerEmail]),
        /owns an Instance/,
      );
      assert.equal(
        sql("SELECT count(*) AS n FROM user WHERE id=?", instanceOwner.id)[0].n,
        1,
      );
      assert.equal(
        sql("SELECT count(*) AS n FROM account WHERE userId=?", instanceOwner.id)[0].n,
        1,
      );
      assert.equal(
        sql(
          "SELECT count(*) AS n FROM compute_instances WHERE owner_user_id=?",
          instanceOwner.id,
        )[0].n,
        1,
      );
    });

    await t.test("delete-user refuses a person who is a member of an Instance", async () => {
      const memberEmail = "app-member@example.invalid";
      const password = randomBytes(24).toString("hex");
      secrets.add(password);
      const created = await cli(["create-user", memberEmail], password + "\n");
      assert.equal(created.status, 0, created.stderr);
      const [member] = sql("SELECT id FROM user WHERE email=?", memberEmail);
      assert.equal(
        sql(
          "INSERT INTO compute_instance_members(instance_id,user_id,role) VALUES(?,?,'editor') RETURNING user_id",
          "instance-delete-test",
          member.id,
        )[0].user_id,
        member.id,
      );
      assertRefusedOnce(
        await cli(["delete-user", memberEmail]),
        /member of an Instance/,
      );
      assert.equal(
        sql("SELECT count(*) AS n FROM user WHERE id=?", member.id)[0].n,
        1,
      );
      assert.equal(
        sql("SELECT count(*) AS n FROM compute_instance_members WHERE user_id=?", member.id)[0].n,
        1,
      );
    });

    await t.test("delete-user refuses a person who belongs to an organization", async () => {
      const created = await cli(["create-org", "Deletion Test"]);
      assert.equal(created.status, 0, created.stderr);
      const organization = JSON.parse(created.stdout);
      const memberEmail = "org-member@example.invalid";
      const orgOwnerEmail = "org-owner@example.invalid";
      for (const address of [memberEmail, orgOwnerEmail]) {
        const password = randomBytes(24).toString("hex");
        secrets.add(password);
        const made = await cli(["create-user", address], password + "\n");
        assert.equal(made.status, 0, made.stderr);
      }
      const added = await cli([
        "add-org-member",
        organization.slug,
        "--user",
        memberEmail,
      ]);
      assert.equal(added.status, 0, added.stderr);
      const [orgOwner] = sql(
        "SELECT id FROM user WHERE email=?",
        orgOwnerEmail,
      );
      // The member CLI shares an organization; only a member with the owner
      // role owns it, which is the row read here.
      sql(
        "INSERT INTO member(id,organizationId,userId,role,createdAt) VALUES(?,?,?,'owner',?) RETURNING userId",
        "org-owner-member",
        organization.organization_id,
        orgOwner.id,
        Date.now(),
      );
      assertRefusedOnce(
        await cli(["delete-user", memberEmail]),
        /member of an organization/,
      );
      assertRefusedOnce(
        await cli(["delete-user", orgOwnerEmail]),
        /owns an organization/,
      );
      assert.equal(sql("SELECT count(*) AS n FROM member")[0].n, 2);
      for (const address of [memberEmail, orgOwnerEmail])
        assert.equal(
          sql("SELECT count(*) AS n FROM user WHERE email=?", address)[0].n,
          1,
        );
    });

    await t.test("delete-user refuses an address with no account", async () => {
      const users = sql("SELECT count(*) AS n FROM user")[0].n;
      const accounts = sql("SELECT count(*) AS n FROM account")[0].n;
      assertRefusedOnce(
        await cli(["delete-user", "absent@example.invalid"]),
        /No user has that email address/,
      );
      assertRefusedOnce(await cli(["delete-user"]), /Usage: delete-user EMAIL/);
      assert.equal(sql("SELECT count(*) AS n FROM user")[0].n, users);
      assert.equal(sql("SELECT count(*) AS n FROM account")[0].n, accounts);
    });

    await t.test("the mail test reports the class of a failure", async () => {
      while (await smtp.mail());
      const recipient = "operator@example.invalid";
      const good = await cli(["mail-test", recipient]);
      assert.equal(good.status, 0, good.stderr);
      assert.match(good.stdout, /accepted the test message/);
      const message = await smtp.mail();
      assert.equal(message.to, `TO:<${recipient}>`);
      assert.match(message.data, /^Subject: Ato mail test$/m);

      const logins = startTls.state.logins;
      const upgraded = await cli(["mail-test", recipient], undefined, {
        ATO_MAIL: "ato_mail",
        ATO_MAIL_SMTP_TLS: "starttls",
        ATO_MAIL_SMTP_PORT: String(startTls.port),
      });
      assert.equal(upgraded.status, 0, upgraded.stderr);
      assert.equal(startTls.state.logins, logins + 1);
      assert.equal(startTls.state.plaintextCredentials, false);
      assert.match((await startTls.mail()).data, /test message from the Ato installation/);

      const wrongSecret = join(root, "wrong-password");
      await writeFile(wrongSecret, "not-the-password\n", { mode: 0o600 });
      for (const [overrides, kind, address = recipient] of [
        [{ ATO_MAIL_SMTP_PASSWORD_FILE: wrongSecret }, "auth_failed"],
        [{ ATO_MAIL_SMTP_CA_FILE: undefined }, "tls_failed"],
        [{ ATO_MAIL_SMTP_TLS: "starttls", ATO_MAIL_SMTP_PORT: String(startTls.port),
          ATO_MAIL_SMTP_CA_FILE: undefined }, "tls_failed"],
        [{ ATO_MAIL_SMTP_PORT: String(await reservePort()) }, "connect_failed"],
        [{}, "recipient_rejected", "refused@example.invalid"],
        [{}, "invalid_recipient", "not-an-address"],
      ]) {
        const failed = await cli(["mail-test", address], undefined, overrides);
        assert.equal(failed.status, 1, JSON.stringify(overrides));
        assert.deepEqual(
          failed.stderr.split("\n").filter((line) => line.startsWith("Mail test failed")),
          ["Mail test failed: " + kind],
        );
        assert.equal(failed.stdout, "");
      }
      assert.equal(startTls.state.plaintextCredentials, false);
      assert.equal(smtp.state.messages.length + startTls.state.messages.length, 0);
      const unset = await cli(["mail-test", recipient], undefined, Object.fromEntries(
        Object.keys(env).filter((key) => key.startsWith("ATO_MAIL")).map((key) => [key, undefined]),
      ));
      assert.notEqual(unset.status, 0);
      assert.match(unset.stderr, /ATO_MAIL is none/);
    });

    await t.test("a suspended address gets no code and no password session", async () => {
      resetLimits();
      // The address may have been renamed earlier; the host owner's row is
      // the person this test means.
      const [owner] = sql(
        "SELECT u.id AS id, u.email AS email FROM user u JOIN selfhost_host_owner h ON h.user_id=u.id",
      );
      sql(
        "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
        owner.id,
        new Date().toISOString(),
      );
      const noCode = await sendCode(owner.email);
      assert.deepEqual([noCode.status, noCode.json], [403, { error: "account_suspended" }]);
      // The refusal comes before the password is checked.
      const noPassword = await call("POST", "/api/auth/sign-in/email", {
        email: owner.email,
        password: "not-the-password",
      });
      assert.deepEqual([noPassword.status, noPassword.json], [403, { error: "account_suspended" }]);
      sql("DELETE FROM selfhost_user_suspensions WHERE user_id=?", owner.id);
      // Resuming sends a code again, and it signs in.
      const { code } = await issuedCode(owner.email);
      assert.equal((await checkCode(owner.email, code)).status, 200);
    });

    await stop();
    assert.ok(secrets.size > 8);
    for (const secret of secrets)
      assert.ok(!logs.includes(secret), "a secret reached the logs");
  },
);
