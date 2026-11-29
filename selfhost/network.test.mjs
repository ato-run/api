import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { spawnSync } from "node:child_process";
import { mkdtemp, mkdir, rm, writeFile, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";

function sampleReport() {
  const hash = "sha256:" + "a".repeat(64);
  const service = (name, port, exposure, bindings) => ({
    name,
    ports: [{ id: port, guest_port: 8000, exposure }],
    argv: ["app"],
    cwd: ".",
    env: {},
    runtimes: {},
    state: [],
    bindings,
  });
  return {
    format_version: 4,
    profile: "ato.portable-application/2",
    bundle_sha256: hash,
    root_contract_ref: hash,
    application_ref: hash,
    derivation_refs: [hash],
    required_bindings: [
      {
        id: "smtp_egress",
        protocol: "ato.tcp-egress@1",
        required: true,
        environment: "ATO_BINDING_SMTP_EGRESS",
      },
    ],
    title: "Service group",
    surface: { id: "app", port: "app.http", path: "/" },
    routes: [
      {
        derivation_ref: hash,
        realization: "oci_service_group",
        port: "app.http",
        guest_port: null,
        argv: [],
        cwd: "",
        env: {},
        runtimes: { "oci.platform": "linux/amd64" },
        services: [
          service("smtp", "stalwart.smtp", "internal", ["smtp_egress"]),
          service("web", "app.http", "surface", []),
        ],
      },
    ],
    object_count: 4,
    decoded_size: 1024,
    validation: { status: "valid" },
  };
}

test("initial network provisioning is atomic, owner/derivation bound and replayable", async (t) => {
  const tmp = resolve(".tmp");
  await mkdir(tmp, { recursive: true });
  const root = await mkdtemp(join(tmp, "net-policy-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const env = {
    PATH: process.env.PATH,
    ATO_PUBLIC_ORIGIN: "https://control.example.invalid",
    ATO_DATA_DIR: root,
    // The validator of this fixture reaches the Runner on loopback.
    ATO_FIXED_TCP_BIND_ADDRESSES: "127.0.0.1",
  };
  const cli = (...args) => cliWith(env, ...args);
  const cliWith = (env, ...args) =>
    spawnSync(process.execPath, ["dist/selfhost/server.mjs", ...args], {
      env,
      encoding: "utf8",
      input: "fixture-only-password",
    });
  const seeded = cli("create-owner", "operator@example.invalid");
  assert.equal(seeded.status, 0, seeded.stderr);
  const db = new DatabaseSync(join(root, "coordinator.sqlite"));
  t.after(() => db.close());
  const report = process.env.ATO_TEST_NETWORK_REPORT
    ? JSON.parse(await readFile(process.env.ATO_TEST_NETWORK_REPORT, "utf8"))
    : sampleReport();
  const owner = db.prepare("SELECT id FROM user").get().id;
  const suffix = "01K00000000000000000000000";
  const id = "cinst_" + suffix,
    bundle = "bnd_" + suffix,
    runner = "rnr_" + suffix;
  db.prepare(
    "INSERT INTO computes(id,origin_kind,display_name) VALUES ('net','local_upload','Network service')",
  ).run();
  db.prepare(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES ('schema','net','revision','materialization')",
  ).run();
  db.prepare(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES (?,?,'net','schema','group')",
  ).run(id, owner);
  db.prepare(
    `INSERT INTO capsule_bundles(id,owner_user_id,transport_digest,size_bytes,storage_key,validation_status,format_version,profile,root_contract_ref,application_ref,derivation_refs_json,validator_report_json,validated_at,object_count,decoded_size,upload_expires_at)
 VALUES (?,?,?,1,'bundle','ready',4,?,?,?,?,?,datetime('now'),1,1,datetime('now','+1 hour'))`,
  ).run(
    bundle,
    owner,
    report.bundle_sha256,
    report.profile,
    report.root_contract_ref,
    report.application_ref,
    JSON.stringify(report.derivation_refs),
    JSON.stringify(report),
  );
  db.prepare(
    `INSERT INTO portable_application_imports(id,owner_user_id,bundle_id,instance_id,materialization_id,bundle_sha256,root_contract_ref,application_ref,selected_derivation_ref,placement_json)
 VALUES (?,?,?,?,'mat',?,?,?,?,?)`,
  ).run(
    "pai_" + suffix,
    owner,
    bundle,
    id,
    report.bundle_sha256,
    report.root_contract_ref,
    report.application_ref,
    report.derivation_refs[0],
    JSON.stringify({ kind: "user_runner", runner_id: runner }),
  );
  const caps = JSON.stringify([
    "runtime_feature=explicit_runner_assignment_v1",
    "network=ato.fixed-tcp@1",
    "network=ato.tcp-egress@1",
  ]);
  db.prepare(
    "INSERT INTO runner_devices(id,user_id,display_name,token_hash,management_kind,token_audience,capabilities_json) VALUES (?,?, 'worker','test-hash','user_managed','ato-user-runner',?)",
  ).run(runner, owner, caps);
  const declarationPorts = report.routes[0].services
    .flatMap((s) => s.ports)
    .filter((p) => p.id.startsWith("stalwart.") && p.id !== "stalwart.jmap");
  const policy = {
    fixed_tcp: declarationPorts.map((p) => ({
      port_id: p.id,
      bind_ip: "127.0.0.1",
      port: p.guest_port,
    })),
    egress: [
      {
        binding_id: "smtp_egress",
        destination_ipv4: "203.0.113.10",
        ports: [2525],
      },
    ],
  };
  const path = join(root, "network.json");
  const configure = async (input, runnerId = runner) => {
    await writeFile(path, JSON.stringify(input));
    return cli("configure-network", id, runnerId, path);
  };
  assert.notEqual((await configure(policy, "other")).status, 0);
  assert.notEqual(
    (
      await configure({
        ...policy,
        fixed_tcp: [{ port_id: "app.http", bind_ip: "127.0.0.1", port: 80 }],
      })
    ).status,
    0,
  );
  assert.equal(
    db.prepare("SELECT COUNT(*) AS n FROM instance_tcp_egress_grants").get().n,
    0,
  );
  // A listener the validator cannot reach is refused before anything is
  // reserved: loopback is never derived, and a list is exact.
  for (const setting of [undefined, "192.0.2.1"]) {
    const { ATO_FIXED_TCP_BIND_ADDRESSES: _, ...rest } = env;
    const refused = cliWith(
      setting ? { ...rest, ATO_FIXED_TCP_BIND_ADDRESSES: setting } : rest,
      "configure-network",
      id,
      runner,
      path,
    );
    assert.notEqual(refused.status, 0);
    assert.match(refused.stderr, /bind_ip 127\.0\.0\.1 cannot be reached by the validator/);
  }
  assert.equal(
    db.prepare("SELECT COUNT(*) AS n FROM instance_tcp_allocations").get().n +
      db.prepare("SELECT COUNT(*) AS n FROM instance_tcp_egress_grants").get().n,
    0,
  );
  // Egress alone needs no reachable listener.
  await writeFile(path, JSON.stringify({ ...policy, fixed_tcp: [] }));
  const egressOnly = cliWith(
    (({ ATO_FIXED_TCP_BIND_ADDRESSES: _, ...rest }) => rest)(env),
    "configure-network",
    id,
    "other",
    path,
  );
  assert.notEqual(egressOnly.status, 0);
  assert.match(egressOnly.stderr, /Expected an active owned Runner/);
  const first = await configure(policy);
  assert.equal(first.status, 0, first.stderr);
  assert.equal((await configure(policy)).status, 0);
  const changed = {
    ...policy,
    egress: [{ ...policy.egress[0], ports: [2526] }],
  };
  assert.notEqual((await configure(changed)).status, 0);
  assert.equal(
    db.prepare("SELECT COUNT(*) AS n FROM instance_tcp_allocations").get().n,
    policy.fixed_tcp.length,
  );
  assert.equal(
    db.prepare("SELECT ports_json FROM instance_tcp_egress_grants").get()
      .ports_json,
    "[2525]",
  );

  const dest = "cinst_01K00000000000000000000001";
  db.prepare(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES (?,?,'net','schema','dest')",
  ).run(dest, owner);
  db.prepare(
    `INSERT INTO portable_application_imports(id,owner_user_id,bundle_id,instance_id,materialization_id,bundle_sha256,root_contract_ref,application_ref,selected_derivation_ref,placement_json)
    SELECT 'pai_01K00000000000000000000001',owner_user_id,bundle_id,?,'mat_dest',bundle_sha256,root_contract_ref,application_ref,selected_derivation_ref,placement_json FROM portable_application_imports WHERE instance_id=?`,
  ).run(dest, id);
  db.prepare(
    "UPDATE portable_application_imports SET run_id='run_source',lease_id='lease_source' WHERE instance_id=?",
  ).run(id);
  db.prepare(
    "INSERT INTO runs(id,placement,status) VALUES ('run_source','user_runner','stopped')",
  ).run();
  db.prepare(
    "INSERT INTO runner_leases(id,run_id,runner_id,status,command_json,claimed_at,stopped_at) VALUES ('lease_source','run_source',?,'stopped','{}',datetime('now'),datetime('now'))",
  ).run(runner);
  db.prepare(
    "INSERT INTO compute_instance_runs(run_id,compute_instance_id,compute_schema_id,lease_id,launch_spec_digest) VALUES ('run_source',?,'schema','lease_source','source')",
  ).run(id);
  db.prepare(
    "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','stopped',?)",
  ).run(id, owner);
  db.prepare(
    "INSERT INTO instance_endpoints(id,compute_instance_id,export_name) VALUES ('endpoint',?,'http')",
  ).run(id);
  db.prepare(
    "INSERT INTO runtime_routes(id,instance_endpoint_id,run_id,runner_id,lease_id,local_endpoint,generation,status) VALUES ('route','endpoint','run_source',?,'lease_source','http',1,'detached')",
  ).run(runner);
  db.prepare(
    "INSERT INTO runtime_tcp_bindings(allocation_id,run_id,lease_id,generation,status) SELECT id,'run_source','lease_source',generation,'detached' FROM instance_tcp_allocations WHERE compute_instance_id=?",
  ).run(id);
  const plan = () => cli("plan-network-transfer", id, dest, runner);
  const transfer = () => cli("transfer-network", id, dest, runner, path);
  const firstPlan = plan();
  assert.equal(firstPlan.status, 0, firstPlan.stderr);
  await writeFile(path, firstPlan.stdout);
  db.prepare(
    "UPDATE compute_instances SET owner_user_id='different' WHERE id=?",
  ).run(dest);
  assert.notEqual(transfer().status, 0);
  db.prepare("UPDATE compute_instances SET owner_user_id=? WHERE id=?").run(
    owner,
    dest,
  );
  db.prepare(
    "UPDATE runner_leases SET stopped_at=NULL WHERE id='lease_source'",
  ).run();
  assert.notEqual(transfer().status, 0);
  db.prepare(
    "UPDATE runner_leases SET stopped_at=datetime('now') WHERE id='lease_source'",
  ).run();
  db.prepare(
    "INSERT INTO instance_state_slots(id,compute_instance_id,state_key,writer_epoch,active_writer_run_id) VALUES ('slot_source',?,'mail_data',3,'writer')",
  ).run(id);
  assert.notEqual(transfer().status, 0);
  db.prepare(
    "UPDATE instance_state_slots SET active_writer_run_id=NULL WHERE id='slot_source'",
  ).run();
  assert.notEqual(transfer().status, 0); // The reviewed writer fence predates this slot.
  await writeFile(path, plan().stdout);
  assert.notEqual(
    cli("transfer-network", id, dest, "other-runner", path).status,
    0,
  );
  db.prepare("UPDATE runtime_tcp_bindings SET status='draining'").run();
  assert.notEqual(transfer().status, 0);
  db.prepare("UPDATE runtime_tcp_bindings SET status='detached'").run();
  db.prepare(
    "UPDATE instance_runtime_policies SET desired_state='running' WHERE compute_instance_id=?",
  ).run(id);
  assert.notEqual(transfer().status, 0);
  db.prepare(
    "UPDATE instance_runtime_policies SET desired_state='stopped',generation=generation+1 WHERE compute_instance_id=?",
  ).run(id);
  assert.notEqual(transfer().status, 0);
  await writeFile(path, plan().stdout);
  // A failed target grant must roll the source reservations back as well.
  db.exec(
    "CREATE TRIGGER injected_egress_failure BEFORE INSERT ON instance_tcp_egress_grants BEGIN SELECT RAISE(ABORT, 'injected allocation failure'); END",
  );
  assert.notEqual(transfer().status, 0);
  const ownedSockets = (instance, status) =>
    db
      .prepare(
        "SELECT port_id,bind_ip,port FROM instance_tcp_allocations WHERE compute_instance_id=? AND status=? ORDER BY port_id",
      )
      .all(instance, status);
  const original = ownedSockets(id, "allocated");
  assert.equal(original.length, policy.fixed_tcp.length);
  assert.equal(ownedSockets(dest, "allocated").length, 0);
  db.exec("DROP TRIGGER injected_egress_failure");
  const moved = transfer();
  assert.equal(moved.status, 0, moved.stderr);
  assert.deepEqual(ownedSockets(dest, "allocated"), original);
  assert.deepEqual(ownedSockets(id, "revoked"), original);
  assert.notEqual(transfer().status, 0);
  const egressScope = (instance) =>
    db
      .prepare(
        "SELECT service_id,destination_cidr,ports_json FROM instance_tcp_egress_grants WHERE compute_instance_id=? AND status='enabled'",
      )
      .all(instance);
  assert.deepEqual(egressScope(dest), egressScope(id));
});
