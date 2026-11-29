import assert from "node:assert/strict";
import test from "node:test";
import { once } from "node:events";
import { createServer } from "node:net";
import { mkdir, mkdtemp, rm, cp, readFile, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { request as httpRequest } from "node:http";
import { writeFile } from "node:fs/promises";
import { transaction } from "./sqlite.mjs";

test("an automatic SQLite rollback preserves the original error", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec("CREATE TABLE item(id INTEGER PRIMARY KEY)");
    assert.throws(() => transaction(db, () => {
      db.exec("INSERT INTO item VALUES (1)");
      db.exec("INSERT OR ROLLBACK INTO item VALUES (1)");
    }), /UNIQUE constraint failed/);
    assert.equal(db.isTransaction, false);
    assert.equal(db.prepare("SELECT count(*) AS total FROM item").get().total, 0);
  } finally {
    db.close();
  }
});

test(
  "independent Coordinator authenticates owner and Runner across a cold restore",
  { timeout: 45000 },
  async (t) => {
    const temporary = resolve(".tmp");
    await mkdir(temporary, { recursive: true });
    const root = await mkdtemp(join(temporary, "selfhost-test-"));
    async function reservePort() {
      const reserved = createServer();
      reserved.listen(0, "127.0.0.1");
      await once(reserved, "listening");
      const value = reserved.address().port;
      await new Promise((done) => reserved.close(done));
      return value;
    }
    const port = await reservePort();
    const publicOrigin = "http://127.0.0.1:" + port;
    const password = randomBytes(24).toString("hex");
    const email = "owner@example.invalid";
    const env = {
      PATH: process.env.PATH,
      ATO_PUBLIC_ORIGIN: publicOrigin,
      ATO_DATA_DIR: join(root, "original"),
      PORT: String(port),
    };
    const script = resolve("dist/selfhost/server.mjs");
    const seed = () =>
      spawnSync(process.execPath, [script, "create-owner", email], {
        env,
        input: password + "\n",
        encoding: "utf8",
      });
    let server;
    async function stop() {
      if (!server || server.exitCode !== null || server.signalCode !== null)
        return;
      const ended = once(server, "exit");
      server.kill();
      await ended;
    }
    t.after(async () => {
      await stop();
      await rm(root, { recursive: true, force: true });
    });
    const seeded = seed();
    assert.equal(seeded.status, 0, seeded.stderr);
    assert.notEqual(seed().status, 0);
    // A second local account exercises the real API boundary across owners.
    const secondEmail = "member@example.invalid";
    const fixture = new DatabaseSync(
      join(env.ATO_DATA_DIR, "coordinator.sqlite"),
    );
    assert.equal(fixture.prepare("SELECT enabled FROM platform_flags WHERE flag='persistent_state_volumes'").get().enabled, 1);
    fixture
      .prepare(
        "INSERT INTO user (id,name,email,emailVerified) VALUES ('member','Member',?,1)",
      )
      .run(secondEmail);
    fixture.exec(
      "INSERT INTO account (id,userId,accountId,providerId,password) SELECT 'member-account','member','member',providerId,password FROM account WHERE providerId='credential'",
    );
    fixture.close();

    let base;
    async function start() {
      server = spawn(process.execPath, [script], {
        env,
        stdio: ["ignore", "pipe", "pipe"],
      });
      const child = server;
      let output = "";
      let errors = "";
      child.stderr.on("data", (data) => {
        errors += data;
      });
      const port = await new Promise((accept, reject) => {
        child.once("error", reject);
        child.once("exit", () =>
          reject(new Error("Coordinator exited before ready: " + errors)),
        );
        child.stdout.on("data", (data) => {
          output += data;
          const port = output.match(/listening on port (\d+)/);
          if (port) accept(port[1]);
        });
      });
      base = "http://127.0.0.1:" + port;
    }
    let cookie = "";
    const get = (path, headers) => fetch(base + path, { headers });
    const post = (path, body, headers = {}) =>
      fetch(base + path, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify(body),
      });
    const owner = () => ({ cookie, origin: publicOrigin });
    await start();
    assert.equal((await get("/health")).status, 200);
    assert.equal((await get("/v1/runners")).status, 401);
    assert.equal(
      (await post("/api/auth/sign-up/email", { email, password })).status,
      404,
    );
    assert.equal((await post("/v1/runners/enrollments", {})).status, 404);
    assert.equal(
      (
        await post(
          "/api/auth/sign-in/email",
          { email, password: "wrong" },
          { origin: publicOrigin },
        )
      ).status,
      401,
    );
    const login = await post(
      "/api/auth/sign-in/email",
      { email, password },
      { origin: publicOrigin },
    );
    assert.equal(login.status, 200, await login.text());
    cookie = login.headers
      .getSetCookie()
      .map((v) => v.split(";")[0])
      .join("; ");
    assert.ok(cookie);
    assert.equal(
      (await (await get("/api/auth/get-session", owner())).json()).user.email,
      email,
    );
    assert.deepEqual(
      await (await get("/v1/compute-instances", owner())).json(),
      { instances: [] },
    );
    assert.equal(
      (
        await post(
          "/v1/runners/attach-enrollments",
          {},
          { ...owner(), origin: "https://other.invalid" },
        )
      ).status,
      403,
    );
    if (process.env.ATO_TEST_CONNECTED_RUNNER) {
      await t.test(
        "Rust daemon enrolls, heartbeats, and reconnects with its saved identity",
        async () => {
          const workRoot = join(root, "worker");
          await mkdir(workRoot, { mode: 0o700 });
          const credentials = join(workRoot, "runner-credentials.json");
          const enrollment = await post(
            "/v1/runners/attach-enrollments",
            {},
            owner(),
          );
          assert.equal(enrollment.status, 201);
          const { enrollment_token } = await enrollment.json();
          let previousHeartbeat;
          let previousId;
          for (const fresh of [true, false]) {
            const child = spawn(
              process.env.ATO_TEST_CONNECTED_RUNNER,
              [
                "--api-base",
                base,
                "--work-root",
                workRoot,
                "--runner-credentials-file",
                credentials,
                "--surface-target",
                "127.0.0.1:18421",
                "--surface-listen",
                "127.0.0.1:0",
                "--hidden-surface-listen",
                "[::1]:0",
                "--require-explicit-runtime-placement",
              ],
              {
                env: {
                  PATH: process.env.PATH,
                  ...(fresh
                    ? { ATO_RUNNER_ENROLLMENT_TOKEN: enrollment_token }
                    : {}),
                },
                stdio: ["ignore", "ignore", "pipe"],
              },
            );
            let diagnostics = "";
            child.stderr.on("data", (b) => {
              diagnostics = (diagnostics + b.toString()).slice(-2048);
            });
            try {
              let matched;
              for (let attempt = 0; attempt < 80; attempt++) {
                assert.equal(
                  child.exitCode,
                  null,
                  "Runner exited before heartbeat: " +
                    diagnostics.replace(/ato_[A-Za-z0-9_-]+/g, "[redacted]"),
                );
                const { runners } = await (
                  await get("/v1/runners", owner())
                ).json();
                matched = runners.find(
                  (r) =>
                    r.online &&
                    r.agent_version &&
                    r.last_seen_at !== previousHeartbeat,
                );
                if (matched) break;
                await new Promise((done) => setTimeout(done, 150));
              }
              assert.ok(
                matched?.agent_version,
                "No heartbeat with the actual Runner version",
              );
              if (!fresh) assert.equal(matched.id, previousId);
              assert.equal((await stat(credentials)).mode & 0o777, 0o600);
              assert.equal(
                JSON.parse(await readFile(credentials, "utf8")).runner_id,
                matched.id,
              );
              previousHeartbeat = matched.last_seen_at;
              previousId = matched.id;
            } finally {
              if (child.exitCode === null && child.signalCode === null) {
                const exited = once(child, "exit");
                child.kill();
                await exited;
              }
            }
          }
        },
      );
    }
    const mint = await post("/v1/runners/attach-enrollments", {}, owner());
    assert.equal(mint.status, 201);
    const { enrollment_token } = await mint.json();
    const enrollment = {
      enrollment_token,
      display_name: "Dedicated test Runner",
      capabilities: [],
    };
    const enrolled = await post("/v1/runners/enroll", enrollment);
    assert.equal(enrolled.status, 201);
    const { runner, runner_token } = await enrolled.json();
    assert.ok(runner.id);
    const bearer = { authorization: "Bearer " + runner_token };
    assert.notEqual((await post("/v1/runners/enroll", enrollment)).status, 201);
    const path = "/v1/runners/" + runner.id;
    assert.equal((await post(path + "/heartbeat", {}, bearer)).status, 200);
    assert.equal((await get(path + "/usage", bearer)).status, 401);
    assert.equal((await get(path + "/usage", owner())).status, 200);
    const memberLogin = await post(
      "/api/auth/sign-in/email",
      { email: secondEmail, password },
      { origin: publicOrigin },
    );
    assert.equal(memberLogin.status, 200);
    const memberCookie = memberLogin.headers
      .getSetCookie()
      .map((v) => v.split(";")[0])
      .join("; ");
    assert.equal(
      (await get(path + "/usage", { cookie: memberCookie })).status,
      404,
    );
    assert.equal(
      (
        await post(
          path + "/usage/drain",
          {},
          { cookie: memberCookie, origin: publicOrigin },
        )
      ).status,
      404,
    );
    assert.equal((await get(path + "/leases/open", bearer)).status, 200);
    assert.equal(
      (await (await get(path + "/leases/next", bearer)).json()).lease,
      null,
    );
    const drained = await post(path + "/usage/drain", {}, owner());
    assert.equal(drained.status, 200);
    await stop();
    const restored = join(root, "restored");
    await cp(env.ATO_DATA_DIR, restored, { recursive: true });
    env.ATO_DATA_DIR = restored;
    await start();
    assert.equal(
      (await (await get("/api/auth/get-session", owner())).json()).user.email,
      email,
    );
    assert.ok((await (await get(path + "/usage", owner())).json()).drained_at);
    assert.equal((await post(path + "/heartbeat", {}, bearer)).status, 200);
    assert.equal(
      (await post(path + "/usage/undrain", {}, owner())).status,
      200,
    );
    assert.equal((await post("/api/auth/sign-out", {}, owner())).status, 200);
    assert.equal((await get("/v1/runners", owner())).status, 401);
    await stop();
    env.ATO_PUBLIC_ORIGIN = "https://control.example.invalid:443";
    env.ATO_RUNNER_INGRESS_ORIGIN = "https://runner.example.invalid";
    env.VALIDATOR_PORT = String(await reservePort());
    env.CAPSULE_VALIDATOR_AGENT_TOKEN_FILE = join(root, "validator.key");
    const agentToken = randomBytes(32).toString("hex");
    await writeFile(env.CAPSULE_VALIDATOR_AGENT_TOKEN_FILE, agentToken, {
      mode: 0o600,
    });
    await start();
    const asProxy = (path, method, headers, body = undefined) =>
      new Promise((accept, reject) => {
        const req = httpRequest(
          base + path,
          { method, headers: { host: "control.example.invalid", ...headers } },
          (res) => {
            res.resume();
            res.on("end", () => accept(res));
          },
        );
        req.on("error", reject);
        req.end(body);
      });
    const secure = await asProxy(
      "/api/auth/sign-in/email",
      "POST",
      {
        origin: "https://control.example.invalid",
        "content-type": "application/json",
      },
      JSON.stringify({ email, password }),
    );
    assert.equal(secure.statusCode, 200);
    const sessionCookie = secure.headers["set-cookie"].find((v) =>
      v.startsWith("__Host-ato.session_token="),
    );
    assert.match(sessionCookie, /; Secure/i);
    assert.match(sessionCookie, /; HttpOnly/i);
    assert.match(sessionCookie, /; Path=\/(;|$)/i);
    assert.doesNotMatch(sessionCookie, /; Domain=/i);
    const validCookie = sessionCookie.split(";")[0];
    assert.equal(
      (await asProxy("/v1/runners", "GET", { cookie: validCookie })).statusCode,
      200,
    );
    assert.equal(
      (
        await asProxy("/v1/runners", "GET", {
          cookie: validCookie.replace("__Host-ato", "better-auth"),
        })
      ).statusCode,
      401,
    );
    assert.equal(
      (
        await asProxy("/v1/runners", "GET", {
          cookie: validCookie,
          host: "unknown.example.invalid",
          "x-forwarded-host": "control.example.invalid",
        })
      ).statusCode,
      421,
    );
    const claim = "/v1/capsule-bundles/validation-jobs/claim";
    const agentHeaders = {
      "content-type": "application/json",
      authorization: "Bearer " + agentToken,
    };
    const claimBody = JSON.stringify({ agent_id: "test", format_version: 4 });
    assert.equal(
      (await asProxy(claim, "POST", agentHeaders, claimBody)).statusCode,
      404,
    );
    const internal = "http://127.0.0.1:" + env.VALIDATOR_PORT;
    assert.equal(
      (
        await fetch(internal + claim, {
          method: "POST",
          headers: agentHeaders,
          body: claimBody,
        })
      ).status,
      204,
    );
    assert.equal((await fetch(internal + "/v1/runners")).status, 404);
    await (
      await import("./surface-acceptance.mjs")
    ).verifySurfaceGrants(base, env.ATO_DATA_DIR, validCookie, email);
  },
);
