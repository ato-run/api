import assert from "node:assert/strict";
import test from "node:test";
import { once } from "node:events";
import { createServer } from "node:net";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { DatabaseSync } from "node:sqlite";

const script = resolve("dist/selfhost/server.mjs");

async function coordinator(t) {
  const temporary = resolve(".tmp");
  await mkdir(temporary, { recursive: true });
  const root = await mkdtemp(join(temporary, "selfhost-lease-"));
  const reserved = createServer();
  reserved.listen(0, "127.0.0.1");
  await once(reserved, "listening");
  const port = reserved.address().port;
  await new Promise((done) => reserved.close(done));
  const origin = "http://127.0.0.1:" + port;
  const password = randomBytes(24).toString("hex");
  const email = "owner@example.invalid";
  const env = {
    PATH: process.env.PATH,
    ATO_PUBLIC_ORIGIN: origin,
    ATO_DATA_DIR: join(root, "data"),
    PORT: String(port),
  };
  const seeded = spawnSync(process.execPath, [script, "create-owner", email], {
    env,
    input: password + "\n",
    encoding: "utf8",
  });
  assert.equal(seeded.status, 0, seeded.stderr);
  const db = new DatabaseSync(join(env.ATO_DATA_DIR, "coordinator.sqlite"));
  db.exec("PRAGMA busy_timeout=5000");
  let server;
  async function stop() {
    if (server && server.exitCode === null && server.signalCode === null) {
      const ended = once(server, "exit");
      server.kill();
      await ended;
    }
  }
  async function start() {
    server = spawn(process.execPath, [script], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const started = server;
    await new Promise((accept, reject) => {
      let output = "";
      started.once("exit", () => reject(new Error("Coordinator exited early")));
      started.stdout.on("data", (data) => {
        output += data;
        if (/listening on port/.test(output)) accept();
      });
    });
  }
  t.after(async () => {
    db.close();
    await stop();
    await rm(root, { recursive: true, force: true });
  });
  await start();
  const call = (method, path, headers = {}, body, signal) =>
    fetch(origin + path, {
      method,
      headers: {
        // The synchronous CLI calls below can outlast the server's keep-alive
        // timeout; a reused connection would then already be closed.
        connection: "close",
        ...(body ? { "content-type": "application/json" } : {}),
        ...headers,
      },
      body: body ? JSON.stringify(body) : undefined,
      signal,
    });
  const signedIn = await call(
    "POST",
    "/api/auth/sign-in/email",
    { origin },
    { email, password },
  );
  assert.equal(signedIn.status, 200);
  const owner = {
    cookie: signedIn.headers
      .getSetCookie()
      .map((value) => value.split(";")[0])
      .join("; "),
    origin,
  };
  const ownerId = db.prepare("SELECT id FROM user WHERE email=?").get(email).id;
  async function enroll(name) {
    const { enrollment_token } = await (
      await call("POST", "/v1/runners/attach-enrollments", owner, {})
    ).json();
    const enrolled = await (
      await call(
        "POST",
        "/v1/runners/enroll",
        {},
        { enrollment_token, display_name: name, capabilities: [] },
      )
    ).json();
    const bearer = { authorization: "Bearer " + enrolled.runner_token };
    assert.equal(
      (await call("POST", `/v1/runners/${enrolled.runner.id}/heartbeat`, bearer, {}))
        .status,
      200,
    );
    return { id: enrolled.runner.id, bearer };
  }
  db.exec(`
    INSERT INTO computes(id,origin_kind,display_name) VALUES ('app','local_upload','App');
    INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id)
      VALUES ('schema','app','revision','materialization');`);
  const instance = (id) =>
    db
      .prepare(
        "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES (?,?,'app','schema',?)",
      )
      .run(id, ownerId, id);
  const cli = (...args) =>
    spawnSync(process.execPath, [script, ...args], { env, encoding: "utf8" });
  return { db, call, owner, enroll, instance, start, stop, cli };
}

const pair = (db, lease) => ({
  ...db
    .prepare(
      `SELECT l.status AS lease, json_extract(l.error_json,'$.code') AS lease_code,
        r.status AS run, json_extract(r.error_json,'$.code') AS run_code
      FROM runner_leases l JOIN runs r ON r.id=l.run_id WHERE l.id=?`,
    )
    .get(lease),
});

test(
  "a claimed lease the Runner never reported is released, and nothing else is",
  { timeout: 60000 },
  async (t) => {
    const { db, call, enroll, instance, start, stop, cli } = await coordinator(t);
    const runner = await enroll("Resident");
    const ago = (seconds) => new Date(Date.now() - seconds * 1000).toISOString();
    const seed = (name, status, claimedAt, lastStatusAt) => {
      instance(name);
      db.prepare("INSERT INTO runs(id,placement,status) VALUES (?,'user_runner','provisioning')").run("run_" + name);
      db.prepare(
        `INSERT INTO runner_leases(id,run_id,runner_id,status,command_json,claimed_at,last_status_at)
          VALUES (?,?,?,?,'{}',?,?)`,
      ).run("lease_" + name, "run_" + name, runner.id, status, claimedAt, lastStatusAt);
      db.prepare(
        `INSERT INTO compute_instance_runs(run_id,compute_instance_id,compute_schema_id,lease_id,launch_spec_digest)
          VALUES (?,?,'schema',?,?)`,
      ).run("run_" + name, name, "lease_" + name, name);
      db.prepare(
        "INSERT INTO instance_state_slots(id,compute_instance_id,state_key,writer_epoch,active_writer_run_id) VALUES (?,?,'data',1,?)",
      ).run("slot_" + name, name, "run_" + name);
      db.prepare(
        "INSERT INTO compute_instance_run_states(run_id,state_key,state_slot_id,writer_fence) VALUES (?,'data',?,1)",
      ).run("run_" + name, "slot_" + name);
    };
    const lostAt = ago(300);
    // The response to this claim was lost: no report ever followed it.
    seed("lost", "claimed", lostAt, lostAt);
    db.prepare(
      `INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,reconcile_status,last_run_id,updated_by)
        VALUES ('lost','always_on','running','starting','run_lost','owner')`,
    ).run();
    // Claimed moments ago: the Runner may still be about to report.
    const freshAt = ago(2);
    seed("fresh", "claimed", freshAt, freshAt);
    // Reported `preparing` long ago and still working.
    seed("slow", "preparing", ago(300), ago(299));
    // Not bound to an Instance: outside what this release settles.
    db.prepare("INSERT INTO runs(id,placement,status) VALUES ('run_other','user_runner','provisioning')").run();
    db.prepare(
      `INSERT INTO runner_leases(id,run_id,runner_id,status,command_json,claimed_at,last_status_at)
        VALUES ('lease_other','run_other',?,'claimed','{}',?,?)`,
    ).run(runner.id, lostAt, lostAt);

    // Before the release the Runner is told there is nothing to do.
    const idle = await call("GET", `/v1/runners/${runner.id}/leases/next`, runner.bearer);
    assert.equal((await idle.json()).lease, null);
    assert.equal(pair(db, "lease_lost").lease, "claimed");

    // The Coordinator's periodic sweep (it also runs at start).
    await stop();
    await start();
    for (let i = 0; i < 100 && pair(db, "lease_lost").lease === "claimed"; i++)
      await sleep(100);
    assert.deepEqual(pair(db, "lease_lost"), {
      lease: "failed",
      lease_code: "runner_claim_unreported",
      run: "failed",
      run_code: "runner_claim_unreported",
    });
    const writer = (name) =>
      db.prepare("SELECT active_writer_run_id AS run FROM instance_state_slots WHERE id=?").get("slot_" + name).run;
    assert.equal(writer("lost"), null);
    // The resident Instance left `starting`, so it is launched again.
    const policy = db
      .prepare("SELECT reconcile_status AS status, last_failure_code AS code FROM instance_runtime_policies WHERE compute_instance_id='lost'")
      .get();
    assert.notEqual(policy.status, "starting");
    assert.ok(policy.code);
    // The Run counts as stopped: it no longer blocks its Instance.
    const report = JSON.parse(cli("repair-recovered-runs", "lost").stdout);
    assert.equal(report.runs[0].counts_as_stopped, true);
    assert.deepEqual(report.runs[0].actions, []);
    assert.ok(!report.blockers.includes("run_stop_unconfirmed"));
    assert.ok(!report.blockers.includes("state_writer_active"));

    // Never released: a fresh claim, a lease that reported, an unbound lease.
    await sleep(500);
    assert.equal(pair(db, "lease_fresh").lease, "claimed");
    assert.equal(writer("fresh"), "run_fresh");
    assert.equal(pair(db, "lease_slow").lease, "preparing");
    assert.equal(writer("slow"), "run_slow");
    assert.equal(pair(db, "lease_other").lease, "claimed");

    // A late report of the released claim is refused, whatever it says.
    const report409 = async (lease, body) => {
      const response = await call("POST", `/v1/runner-leases/${lease}/status`, runner.bearer, body);
      return [response.status, (await response.json()).error];
    };
    assert.deepEqual(await report409("lease_lost", { status: "preparing" }), [409, "lease_terminal"]);
    assert.deepEqual(await report409("lease_lost", { status: "running" }), [409, "lease_terminal"]);
    assert.deepEqual(
      await report409("lease_lost", { status: "failed", error: { code: "realization_failed", message: "late" } }),
      [409, "lease_terminal"],
    );
    assert.deepEqual(pair(db, "lease_lost"), {
      lease: "failed",
      lease_code: "runner_claim_unreported",
      run: "failed",
      run_code: "runner_claim_unreported",
    });
    assert.equal(writer("lost"), null);
    // The same report is still accepted for the claim that was not released.
    assert.deepEqual(
      (await call("POST", "/v1/runner-leases/lease_fresh/status", runner.bearer, { status: "preparing" })).status,
      200,
    );
  },
);

test(
  "a lease poll whose client went away claims nothing",
  { timeout: 60000 },
  async (t) => {
    const { db, call, enroll } = await coordinator(t);
    const runner = await enroll("Poller");
    const poll = (signal) =>
      call("GET", `/v1/runners/${runner.id}/leases/next?wait_ms=20000`, runner.bearer, undefined, signal);
    // The Runner process exits while its long-poll is waiting.
    const gone = new AbortController();
    const abandoned = poll(gone.signal).catch((error) => error.name);
    await sleep(600);
    gone.abort();
    assert.equal(await abandoned, "AbortError");
    await sleep(300);
    db.exec(`
      INSERT INTO runs(id,placement,status) VALUES ('run_next','user_runner','queued');
      INSERT INTO runner_leases(id,run_id,runner_id,status,command_json)
        VALUES ('lease_next','run_next','${runner.id}','pending','{}');`);
    // Several retry slices of the abandoned poll would have passed by now.
    await sleep(1500);
    assert.equal(pair(db, "lease_next").lease, "pending");
    // The lease was claimable all along: a live poll receives it.
    const delivered = await (await poll()).json();
    assert.equal(delivered.lease?.id, "lease_next");
    assert.equal(pair(db, "lease_next").lease, "claimed");
  },
);

test(
  "the host operator completes only Runs whose stop the Runner confirmed",
  { timeout: 60000 },
  async (t) => {
    const { db, call, owner, enroll, instance, cli } = await coordinator(t);
    const runner = await enroll("Resident");
    const legacy = (confirmed) =>
      JSON.stringify({
        code: "runner_recovery",
        message: confirmed
          ? "Runner restarted and confirmed the previous workload stopped."
          : "Runner restarted but could not confirm the previous workload stopped.",
      });
    // Rows as the recovery report left them before the lease recorded its error.
    const seed = (name, runError, leaseError, stoppedAt) => {
      db.prepare("INSERT INTO runs(id,placement,status,error_json) VALUES (?,'user_runner','failed',?)").run("run_" + name, runError);
      db.prepare(
        `INSERT INTO runner_leases(id,run_id,runner_id,status,command_json,claimed_at,last_status_at,error_json,stopped_at)
          VALUES (?,?,?,'failed','{}',datetime('now'),datetime('now'),?,?)`,
      ).run("lease_" + name, "run_" + name, runner.id, leaseError, stoppedAt);
    };
    const bind = (name, to) =>
      db.prepare(
        `INSERT INTO compute_instance_runs(run_id,compute_instance_id,compute_schema_id,lease_id,launch_spec_digest)
          VALUES (?,?,'schema',?,?)`,
      ).run("run_" + name, to, "lease_" + name, name);
    const failure = JSON.stringify({ code: "realization_failed", message: "x" });
    const at = new Date().toISOString();
    instance("mail");
    // A realization failure the Runner reported, then confirmed stopped.
    seed("first", failure, failure, at);
    bind("first", "mail");
    // An API-only lease that recovery confirmed stopped.
    seed("second", legacy(true), null, at);
    bind("second", "mail");
    db.prepare(
      `INSERT INTO cloud_usage_intervals(id,user_id,kind,lease_id,run_id,started_at,period_start)
        VALUES ('meter','owner','lease_compute','lease_second','run_second',?,'2026-11-01T00:00:00.000Z')`,
    ).run(new Date(Date.now() - 60000).toISOString());
    instance("unsure");
    // Recovery could not confirm this one: there is no stopped_at.
    seed("third", legacy(false), null, null);
    bind("third", "unsure");

    const remove = (id) => call("DELETE", "/v1/compute-instances/" + id, owner);
    const refused = await remove("mail");
    assert.equal(refused.status, 409);
    assert.ok((await refused.json()).blockers.includes("run_stop_unconfirmed"));

    const snapshot = () =>
      JSON.stringify(
        db.prepare("SELECT id,status,error_json,stopped_at,last_status_at FROM runner_leases ORDER BY id").all().concat(
          db.prepare("SELECT id,status,error_json FROM runs ORDER BY id").all(),
          db.prepare("SELECT id,ended_at FROM cloud_usage_intervals").all(),
        ),
      );
    const untouched = snapshot();
    assert.notEqual(cli("repair-recovered-runs").status, 0);
    assert.notEqual(cli("repair-recovered-runs", "mail", "--force").status, 0);
    assert.notEqual(cli("repair-recovered-runs", "missing").status, 0);

    // Without --apply the command only says what it would do.
    const planned = cli("repair-recovered-runs", "mail");
    assert.equal(planned.status, 0, planned.stderr);
    const plan = JSON.parse(planned.stdout);
    assert.equal(plan.applied, false);
    assert.ok(plan.blockers.includes("run_stop_unconfirmed"));
    assert.deepEqual(
      plan.runs.map((run) => [run.run_id, run.counts_as_stopped, run.actions]),
      [
        ["run_first", true, []],
        ["run_second", false, ["record_recovery_error_on_lease", "close_usage_interval"]],
      ],
    );
    assert.equal(plan.after, undefined);
    assert.equal(snapshot(), untouched);

    const applied = cli("repair-recovered-runs", "mail", "--apply");
    assert.equal(applied.status, 0, applied.stderr);
    const result = JSON.parse(applied.stdout);
    assert.deepEqual(result.runs, plan.runs);
    assert.deepEqual(
      result.after.runs.map((run) => [run.run_id, run.counts_as_stopped, run.actions]),
      [
        ["run_first", true, []],
        ["run_second", true, []],
      ],
    );
    assert.ok(!result.after.blockers.includes("run_stop_unconfirmed"));
    assert.deepEqual(pair(db, "lease_second"), {
      lease: "failed",
      lease_code: "runner_recovery",
      run: "failed",
      run_code: "runner_recovery",
    });
    assert.equal(db.prepare("SELECT ended_at FROM cloud_usage_intervals WHERE id='meter'").get().ended_at, at);
    // The untouched Run kept its own evidence.
    assert.equal(db.prepare("SELECT error_json FROM runner_leases WHERE id='lease_first'").get().error_json, failure);
    // Applying again changes nothing.
    const settled = snapshot();
    const again = JSON.parse(cli("repair-recovered-runs", "mail", "--apply").stdout);
    assert.deepEqual(again.runs, again.after.runs);
    assert.equal(snapshot(), settled);
    const removed = await remove("mail");
    assert.equal(removed.status, 200, await removed.clone().text());

    // An unconfirmed stop is never completed, even when asked to apply.
    const unsure = JSON.parse(cli("repair-recovered-runs", "unsure", "--apply").stdout);
    assert.deepEqual(unsure.runs[0].actions, []);
    assert.equal(unsure.after.runs[0].counts_as_stopped, false);
    assert.ok(unsure.after.blockers.includes("run_stop_unconfirmed"));
    assert.equal(db.prepare("SELECT error_json FROM runner_leases WHERE id='lease_third'").get().error_json, null);
    assert.equal((await remove("unsure")).status, 409);
  },
);
