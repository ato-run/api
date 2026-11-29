import assert from "node:assert/strict";
import test from "node:test";
import { once } from "node:events";
import { createServer } from "node:net";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

test(
  "an owner removes only an Instance at rest, and its sockets become reusable",
  { timeout: 45000 },
  async (t) => {
    const temporary = resolve(".tmp");
    await mkdir(temporary, { recursive: true });
    const root = await mkdtemp(join(temporary, "selfhost-delete-"));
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
    const script = resolve("dist/selfhost/server.mjs");
    const seeded = spawnSync(process.execPath, [script, "create-owner", email], {
      env,
      input: password + "\n",
      encoding: "utf8",
    });
    assert.equal(seeded.status, 0, seeded.stderr);
    const db = new DatabaseSync(join(env.ATO_DATA_DIR, "coordinator.sqlite"));
    db.exec("PRAGMA busy_timeout=5000");
    db.prepare(
      "INSERT INTO user (id,name,email,emailVerified) VALUES ('member','Member','member@example.invalid',1)",
    ).run();
    db.exec(
      "INSERT INTO account (id,userId,accountId,providerId,password) SELECT 'member-account','member','member',providerId,password FROM account WHERE providerId='credential'",
    );
    const server = spawn(process.execPath, [script], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    t.after(async () => {
      db.close();
      if (server.exitCode === null && server.signalCode === null) {
        const ended = once(server, "exit");
        server.kill();
        await ended;
      }
      await rm(root, { recursive: true, force: true });
    });
    await new Promise((accept, reject) => {
      let output = "";
      server.once("exit", () => reject(new Error("Coordinator exited early")));
      server.stdout.on("data", (data) => {
        output += data;
        if (/listening on port/.test(output)) accept();
      });
    });
    const call = (method, path, headers = {}, body) =>
      fetch(origin + path, {
        method,
        headers: {
          ...(body ? { "content-type": "application/json" } : {}),
          ...headers,
        },
        body: body ? JSON.stringify(body) : undefined,
      });
    async function signIn(address) {
      const response = await call(
        "POST",
        "/api/auth/sign-in/email",
        { origin },
        { email: address, password },
      );
      assert.equal(response.status, 200);
      const cookie = response.headers
        .getSetCookie()
        .map((value) => value.split(";")[0])
        .join("; ");
      return { cookie, origin };
    }
    const owner = await signIn(email);
    const member = await signIn("member@example.invalid");
    const ownerId = db.prepare("SELECT id FROM user WHERE email=?").get(email).id;

    // A real enrolled Runner, so its token can report the volume deletion.
    const { enrollment_token } = await (
      await call("POST", "/v1/runners/attach-enrollments", owner, {})
    ).json();
    const enrolled = await (
      await call(
        "POST",
        "/v1/runners/enroll",
        {},
        { enrollment_token, display_name: "Resident", capabilities: [] },
      )
    ).json();
    const runner = enrolled.runner.id;
    const bearer = { authorization: "Bearer " + enrolled.runner_token };
    assert.equal(
      (await call("POST", `/v1/runners/${runner}/heartbeat`, bearer, {})).status,
      200,
    );
    db.prepare(
      `UPDATE runner_devices SET public_base_url='https://runner.example.invalid', max_slots=1,
        supported_lease_kinds_json='["state_volume_maintenance"]', capabilities_json=? WHERE id=?`,
    ).run(
      JSON.stringify([
        "runtime_feature=explicit_runner_assignment_v1",
        "runtime_feature=explicit_state_volume_maintenance_v1",
        "runtime_feature=runner_persistent_volume_v1",
      ]),
      runner,
    );

    db.exec(`
      INSERT INTO computes(id,origin_kind,display_name) VALUES ('mail','local_upload','Mail');
      INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id)
        VALUES ('schema','mail','revision','materialization');`);
    const instance = db.prepare(
      "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES (?,?,'mail','schema',?)",
    );
    const socket = db.prepare(
      `INSERT INTO instance_tcp_allocations(id,compute_instance_id,port_id,runner_id,bind_ip,port,created_by)
        VALUES (?,?,?,?,'172.30.0.1',?,'selfhost-host-operator')`,
    );
    const status = (id) =>
      db.prepare("SELECT status FROM compute_instances WHERE id=?").get(id).status;
    const sockets = (id) =>
      db
        .prepare(
          "SELECT status,generation FROM instance_tcp_allocations WHERE compute_instance_id=? ORDER BY port",
        )
        .all(id)
        .map((row) => ({ ...row }));
    const remove = (id, headers = owner) =>
      call("DELETE", "/v1/compute-instances/" + id, headers);
    const deleteData = (id, headers = owner) =>
      call("POST", `/v1/compute-instances/${id}/reset-state`, headers);
    const refused = async (response, error, blocker) => {
      assert.equal(response.status, 409);
      const body = await response.json();
      assert.equal(body.error, error);
      assert.ok(body.blockers.includes(blocker), JSON.stringify(body));
    };

    // (a) Imported stopped, given fixed TCP by the host operator, never run.
    instance.run("never-run", ownerId, "never-run");
    socket.run("tcp_never_25", "never-run", "smtp", runner, 25);
    socket.run("tcp_never_993", "never-run", "imaps", runner, 993);
    db.prepare(
      `INSERT INTO instance_tcp_egress_grants(id,compute_instance_id,binding_id,service_id,destination_cidr,ports_json,status,created_by)
        VALUES ('egr_never','never-run','smtp_egress','smtp','203.0.113.10/32','[2525]','enabled','selfhost-host-operator')`,
    ).run();
    db.prepare(
      "INSERT INTO instance_state_slots(id,compute_instance_id,state_key) VALUES ('slot_never','never-run','mail_data')",
    ).run();

    assert.equal((await remove("never-run", member)).status, 404);
    assert.equal(
      (await remove("never-run", { ...owner, origin: "https://other.invalid" }))
        .status,
      403,
    );
    assert.equal((await remove("never-run", { cookie: owner.cookie })).status, 403);
    assert.equal((await remove("never-run", { origin })).status, 401);
    assert.equal((await deleteData("never-run", member)).status, 404);
    assert.equal(status("never-run"), "active");
    assert.deepEqual(sockets("never-run"), [
      { status: "allocated", generation: 1 },
      { status: "allocated", generation: 1 },
    ]);
    // The address is taken until the removal commits.
    assert.throws(() => socket.run("tcp_reuse_25", "never-run", "smtp2", runner, 25));
    // There is no Runner-local volume to delete for this Instance.
    const noVolume = await deleteData("never-run");
    assert.equal(noVolume.status, 409);
    assert.equal((await noVolume.json()).error, "state_volume_not_found");

    const removed = await remove("never-run");
    assert.equal(removed.status, 200, await removed.clone().text());
    assert.deepEqual(await removed.json(), { status: "deleted" });
    assert.equal(status("never-run"), "deleted");
    assert.deepEqual(sockets("never-run"), [
      { status: "revoked", generation: 2 },
      { status: "revoked", generation: 2 },
    ]);
    assert.deepEqual(
      { ...db.prepare("SELECT status,generation FROM instance_tcp_egress_grants WHERE id='egr_never'").get() },
      { status: "revoked", generation: 2 },
    );
    assert.equal((await remove("never-run")).status, 200);
    assert.deepEqual(
      (await (await call("GET", "/v1/compute-instances", owner)).json()).instances,
      [],
    );

    // (b) Ran, stop confirmed, data in a ready volume, sockets still allocated.
    instance.run("ran", ownerId, "ran");
    socket.run("tcp_ran_25", "ran", "smtp", runner, 25);
    db.exec(`
      INSERT INTO runs(id,placement,status) VALUES ('run_ran','user_runner','stopped');
      INSERT INTO runner_leases(id,run_id,runner_id,status,command_json,claimed_at,stopped_at)
        VALUES ('lease_ran','run_ran','${runner}','stopped','{}',datetime('now'),datetime('now'));
      INSERT INTO compute_instance_runs(run_id,compute_instance_id,compute_schema_id,lease_id,launch_spec_digest)
        VALUES ('run_ran','ran','schema','lease_ran','ran');
      INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by)
        VALUES ('ran','always_on','stopped','${ownerId}');
      INSERT INTO runtime_tcp_bindings(allocation_id,run_id,lease_id,generation,status)
        VALUES ('tcp_ran_25','run_ran','lease_ran',1,'detached');
      INSERT INTO instance_state_slots(id,compute_instance_id,state_key,writer_epoch,storage_mode)
        VALUES ('slot_ran','ran','mail_data',3,'runner_volume');
      INSERT INTO instance_state_volumes(volume_ref,state_slot_id,runner_id,status,capacity_bytes)
        VALUES ('svol_01K0000000000000000000000A','slot_ran','${runner}','ready',1048576);`);
    // Volume maintenance is dispatched only for a durable import placed on
    // the Runner that holds the volume.
    const hash = "sha256:" + "a".repeat(64);
    db.prepare(
      `INSERT INTO capsule_bundles(id,owner_user_id,transport_digest,size_bytes,storage_key,validation_status,format_version,profile,root_contract_ref,application_ref,derivation_refs_json,validator_report_json,validated_at,object_count,decoded_size,upload_expires_at)
        VALUES ('bnd_01K00000000000000000000000',?,?,1,'bundle','ready',4,'ato.portable-application/2',?,?,?,'{}',datetime('now'),1,1,datetime('now','+1 hour'))`,
    ).run(ownerId, hash, hash, hash, JSON.stringify([hash]));
    db.prepare(
      `INSERT INTO portable_application_imports(id,owner_user_id,bundle_id,instance_id,materialization_id,bundle_sha256,root_contract_ref,application_ref,selected_derivation_ref,placement_json,run_id,lease_id)
        VALUES ('pai_01K00000000000000000000000',?,'bnd_01K00000000000000000000000','ran','mat',?,?,?,?,?,'run_ran','lease_ran')`,
    ).run(ownerId, hash, hash, hash, hash, JSON.stringify({ kind: "user_runner", runner_id: runner }));
    const blocked = async (change, undo, blocker) => {
      db.exec(change);
      await refused(await remove("ran"), "instance_not_stopped", blocker);
      await refused(await deleteData("ran"), "instance_not_stopped", blocker);
      db.exec(undo);
      assert.equal(status("ran"), "active");
    };
    await blocked(
      "UPDATE instance_runtime_policies SET desired_state='running' WHERE compute_instance_id='ran'",
      "UPDATE instance_runtime_policies SET desired_state='stopped' WHERE compute_instance_id='ran'",
      "runtime_policy_running",
    );
    await blocked(
      "UPDATE runs SET status='running' WHERE id='run_ran'; UPDATE runner_leases SET status='running',stopped_at=NULL WHERE id='lease_ran'",
      "UPDATE runs SET status='stopped' WHERE id='run_ran'; UPDATE runner_leases SET status='stopped',stopped_at=datetime('now') WHERE id='lease_ran'",
      "run_stop_unconfirmed",
    );
    // Terminal words without the Runner's acknowledgement are not a stop.
    await blocked(
      "UPDATE runner_leases SET stopped_at=NULL WHERE id='lease_ran'",
      "UPDATE runner_leases SET stopped_at=datetime('now') WHERE id='lease_ran'",
      "run_stop_unconfirmed",
    );
    await blocked(
      "UPDATE runtime_tcp_bindings SET status='active' WHERE allocation_id='tcp_ran_25'",
      "UPDATE runtime_tcp_bindings SET status='detached' WHERE allocation_id='tcp_ran_25'",
      "tcp_binding_live",
    );
    await blocked(
      "UPDATE instance_state_slots SET active_writer_run_id='run_ran' WHERE id='slot_ran'",
      "UPDATE instance_state_slots SET active_writer_run_id=NULL WHERE id='slot_ran'",
      "state_writer_active",
    );
    await blocked(
      "UPDATE instance_state_slots SET quarantined_run_id='run_ran',quarantined_fence=3,quarantined_at=datetime('now') WHERE id='slot_ran'",
      "UPDATE instance_state_slots SET quarantined_run_id=NULL,quarantined_fence=NULL,quarantined_at=NULL WHERE id='slot_ran'",
      "state_writer_quarantined",
    );

    // At rest, but the bytes are still on the Runner: removal waits for them.
    await refused(await remove("ran"), "state_volume_retained", "state_volume_retained");
    assert.deepEqual(sockets("ran"), [{ status: "allocated", generation: 1 }]);

    const started = await deleteData("ran");
    assert.equal(started.status, 202, await started.clone().text());
    const { operation } = await started.json();
    assert.equal(operation.kind, "delete");
    assert.equal(operation.status, "running", operation.error);
    await refused(
      await remove("ran"),
      "instance_not_stopped",
      "state_volume_operation_in_progress",
    );
    const again = await deleteData("ran");
    assert.equal(again.status, 409);
    // The volume row stays until the Runner reports the bytes gone.
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM instance_state_volumes WHERE state_slot_id='slot_ran'").get().n,
      1,
    );
    const lease = db
      .prepare("SELECT lease_id FROM instance_state_volume_operations WHERE id=?")
      .get(operation.id).lease_id;
    const reported = await call(
      "POST",
      `/v1/runner-leases/${lease}/state/volume-operations/complete`,
      bearer,
      { operation_id: operation.id, outcome: "succeeded" },
    );
    assert.equal(reported.status, 200, await reported.clone().text());
    assert.equal(
      (
        await (
          await call(
            "GET",
            `/v1/compute-instances/ran/state/operations/${operation.id}`,
            owner,
          )
        ).json()
      ).operation.status,
      "succeeded",
    );
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM instance_state_volumes WHERE state_slot_id='slot_ran'").get().n,
      0,
    );

    assert.equal((await remove("ran", member)).status, 404);
    const gone = await remove("ran");
    assert.equal(gone.status, 200, await gone.clone().text());
    assert.equal(status("ran"), "deleted");
    assert.deepEqual(sockets("ran"), [{ status: "revoked", generation: 2 }]);
    // The freed address can be reserved for another Instance.
    instance.run("next", ownerId, "next");
    socket.run("tcp_next_25", "next", "smtp", runner, 25);
  },
);
