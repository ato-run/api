import assert from "node:assert/strict";
import test from "node:test";
import { once } from "node:events";
import { createServer } from "node:net";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { spawn, spawnSync } from "node:child_process";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as sleep } from "node:timers/promises";
import { buildSelfhost } from "./build.mjs";

const root = resolve(".");
const script = resolve("dist/selfhost/server.mjs");
const hash = (letter) => "sha256:" + letter.repeat(64);
const ID = (prefix, suffix) => prefix + "01K" + "0".repeat(22) + suffix;
const OLD_BUNDLE = ID("bnd_", "A");
const NEW_BUNDLE = ID("bnd_", "B");
const OLD_IMPORT = ID("pai_", "A");
const NEW_IMPORT = ID("pai_", "B");
const VOLUME_REF = "svol_" + "01K" + "0".repeat(22) + "A";
const image = "example.invalid/mail@" + hash("d");

function secretBinding(id, environment) {
  return { id, protocol: "ato.secret@1", required: true, environment };
}

/** One portable OCI route with a filesystem state slot. */
function reportFor({
  derivation,
  contract,
  bundle,
  application = hash("e"),
  stateKey = "app_data",
  mountTarget = "/data",
  bindings = [],
  title = "Mail",
}) {
  return {
    format_version: 4,
    profile: "ato.portable-application/2",
    bundle_sha256: bundle,
    root_contract_ref: contract,
    application_ref: application,
    derivation_refs: [derivation],
    requirement_ids: ["app"],
    required_bindings: bindings,
    title,
    surface: { id: "app", port: "app.http", path: "/" },
    routes: [
      {
        derivation_ref: derivation,
        realization: "oci",
        runtimes: {
          "oci.platform": "linux/amd64",
          "oci.image": image,
          "oci.memory_bytes": "268435456",
          "oci.cpu_limit_millis": "500",
          "oci.pids_limit": "64",
        },
        argv: ["/app/server"],
        cwd: "",
        env: {},
        port: "app.http",
        guest_port: 8000,
        state: {
          state_key: stateKey,
          protocol: "ato.state.filesystem@1",
          mount_target: mountTarget,
          access: "read_write",
        },
      },
    ],
    workspace: {
      tree_ref: hash("f"),
      artifact_digest: hash("b"),
      file_count: 1,
      total_size: 10,
    },
    object_count: 2,
    decoded_size: 20,
    validation: { status: "valid" },
  };
}

const b64 = (bytes) => Buffer.from(bytes).toString("base64");

function bindingKey(rootSecret) {
  return Buffer.from(
    hkdfSync(
      "sha256",
      Buffer.from(rootSecret, "utf8"),
      Buffer.from("ato.capsule-binding-relay/aes-gcm/v1", "utf8"),
      Buffer.from("one-time-runtime-binding-grant", "utf8"),
      32,
    ),
  );
}

/** Seal the way the Coordinator seals a portable Binding config. */
function sealBindings(rootSecret, values, { instanceId, parentRoot }) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", bindingKey(rootSecret), iv);
  cipher.setAAD(
    Buffer.from(
      JSON.stringify([
        "portable-instance-binding-config",
        instanceId,
        parentRoot,
      ]),
    ),
  );
  const body = Buffer.concat([
    cipher.update(JSON.stringify(values), "utf8"),
    cipher.final(),
  ]);
  return JSON.stringify({
    version: 1,
    iv: b64(iv),
    ciphertext: b64(Buffer.concat([body, cipher.getAuthTag()])),
  });
}

function openBindings(rootSecret, envelope, { instanceId, parentRoot }) {
  const parsed = JSON.parse(envelope);
  const packed = Buffer.from(parsed.ciphertext, "base64");
  const decipher = createDecipheriv(
    "aes-256-gcm",
    bindingKey(rootSecret),
    Buffer.from(parsed.iv, "base64"),
  );
  decipher.setAAD(
    Buffer.from(
      JSON.stringify([
        "portable-instance-binding-config",
        instanceId,
        parentRoot,
      ]),
    ),
  );
  decipher.setAuthTag(packed.subarray(packed.length - 16));
  return JSON.parse(
    Buffer.concat([
      decipher.update(packed.subarray(0, packed.length - 16)),
      decipher.final(),
    ]).toString("utf8"),
  );
}

async function reservePort() {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = server.address().port;
  await new Promise((done) => server.close(done));
  return port;
}

async function installation(t) {
  const temporary = resolve(".tmp");
  await mkdir(temporary, { recursive: true });
  const root = await mkdtemp(join(temporary, "selfhost-update-"));
  const port = await reservePort();
  const validatorPort = await reservePort();
  const origin = "http://127.0.0.1:" + port;
  const password = randomBytes(24).toString("hex");
  const email = "owner@example.invalid";
  const agentToken = randomBytes(32).toString("hex");
  await writeFile(join(root, "validator.key"), agentToken, { mode: 0o600 });
  const env = {
    PATH: process.env.PATH,
    ATO_PUBLIC_ORIGIN: origin,
    ATO_DATA_DIR: join(root, "data"),
    PORT: String(port),
    VALIDATOR_PORT: String(validatorPort),
    CAPSULE_VALIDATOR_AGENT_TOKEN_FILE: join(root, "validator.key"),
    // The tests drive every step; a fast sweep keeps the waits short.
    ATO_SELFHOST_SWEEP_MS: "100",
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
  const start = async () => {
    server = spawn(process.execPath, [script], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const started = server;
    await new Promise((accept, reject) => {
      let output = "";
      started.once("exit", () =>
        reject(new Error("Coordinator exited early: " + output)),
      );
      started.stdout.on("data", (data) => {
        output += data;
        if (/listening on port/.test(output)) accept();
      });
    });
  };
  const stop = async () => {
    if (server && server.exitCode === null && server.signalCode === null) {
      const ended = once(server, "exit");
      server.kill();
      await ended;
    }
  };
  t.after(async () => {
    db.close();
    await stop();
    await rm(root, { recursive: true, force: true });
  });
  await start();
  const call = (method, path, headers = {}, body) =>
    fetch(origin + path, {
      method,
      headers: {
        connection: "close",
        ...(body ? { "content-type": "application/json" } : {}),
        ...headers,
      },
      body: body ? JSON.stringify(body) : undefined,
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
  const runnerId = enrolled.runner.id;
  const bearer = { authorization: "Bearer " + enrolled.runner_token };
  assert.equal(
    (await call("POST", "/v1/runners/" + runnerId + "/heartbeat", bearer, {}))
      .status,
    200,
  );
  db.prepare(
    "UPDATE runner_devices SET public_base_url='https://runner.example.invalid', max_slots=4, status='active', os='linux', arch='amd64', last_seen_at=?, supported_lease_kinds_json='[\"runtime_launch\",\"state_volume_maintenance\"]', capabilities_json=? WHERE id=?",
  ).run(
    new Date().toISOString(),
    JSON.stringify([
      "execution_abi=oci",
      "runtime_feature=explicit_runner_assignment_v1",
      "runtime_feature=explicit_state_volume_maintenance_v1",
      "runtime_feature=runner_persistent_volume_v1",
      "runtime_feature=runner_volume_single_oci_v1",
    ]),
    runnerId,
  );
  const secret = db
    .prepare("SELECT control_secret FROM selfhost_install WHERE id=1")
    .get().control_secret;
  const internal = "http://127.0.0.1:" + validatorPort;
  return {
    db,
    root,
    env,
    origin,
    call,
    owner,
    ownerId,
    runnerId,
    bearer,
    secret,
    internal,
    agentToken,
    start,
    stop,
    cli: (...args) =>
      spawnSync(process.execPath, [script, ...args], {
        env,
        encoding: "utf8",
        input: "",
      }),
    cliWithInput: (input, ...args) =>
      spawnSync(process.execPath, [script, ...args], {
        env,
        encoding: "utf8",
        input,
      }),
    validatorFlags: {
      authorization: "Bearer " + agentToken,
      "content-type": "application/json",
    },
  };
}

/** Seed an installed app: Compute, Instance, old/new bundles, old import. */
function seedApp(ctx, {
  oldStateKey = "app_data",
  oldMount = "/data",
  newStateKey = "app_data",
  newMount = "/data",
  oldBindings = [],
  newBindings = [],
  oldTitle = "Mail",
  newTitle = "Mail",
} = {}) {
  const { db, ownerId, runnerId } = ctx;
  const instanceId = "cinst_app";
  const computeId = "cmp_app";
  const schemaId = "csch_old";
  const oldDerivation = hash("1");
  const newDerivation = hash("2");
  const oldContract = hash("3");
  const newContract = hash("4");
  const oldBundle = OLD_BUNDLE;
  const newBundle = NEW_BUNDLE;
  const oldReport = reportFor({
    derivation: oldDerivation,
    contract: oldContract,
    bundle: hash("5"),
    application: hash("6"),
    stateKey: oldStateKey,
    mountTarget: oldMount,
    bindings: oldBindings,
    title: oldTitle,
  });
  const newReport = reportFor({
    derivation: newDerivation,
    contract: newContract,
    bundle: hash("7"),
    application: hash("8"),
    stateKey: newStateKey,
    mountTarget: newMount,
    bindings: newBindings,
    title: newTitle,
  });
  db.exec("BEGIN");
  db.prepare(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES (?,'" + ownerId + "','local_upload','Mail')",
  ).run(computeId);
  db.prepare(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES (?,?,?,?)",
  ).run(schemaId, computeId, "revision", "materialization");
  db.prepare(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES (?,?,?,?, 'mail')",
  ).run(instanceId, ownerId, computeId, schemaId);
  const insertBundle = db.prepare(
    "INSERT INTO capsule_bundles(id,owner_user_id,transport_digest,size_bytes,storage_key,validation_status,format_version,profile,root_contract_ref,application_ref,derivation_refs_json,validator_report_json,validated_at,object_count,decoded_size,upload_expires_at) VALUES (?,?,?,1,?1 || '/content','ready',4,'ato.portable-application/2',?,?,?,?,datetime('now'),1,1,datetime('now','+1 hour'))",
  );
  insertBundle.run(
    oldBundle,
    ownerId,
    oldReport.bundle_sha256,
    oldReport.root_contract_ref,
    oldReport.application_ref,
    JSON.stringify(oldReport.derivation_refs),
    JSON.stringify(oldReport),
  );
  insertBundle.run(
    newBundle,
    ownerId,
    newReport.bundle_sha256,
    newReport.root_contract_ref,
    newReport.application_ref,
    JSON.stringify(newReport.derivation_refs),
    JSON.stringify(newReport),
  );
  const oldValues = Object.fromEntries(
    oldBindings.map((binding) => [binding.id, "carried-" + binding.id]),
  );
  const encrypted =
    oldBindings.length > 0
      ? sealBindings(ctx.secret, oldValues, {
          instanceId,
          parentRoot: oldContract,
        })
      : null;
  db.prepare(
    "INSERT INTO portable_application_imports(id,owner_user_id,bundle_id,instance_id,materialization_id,bundle_sha256,root_contract_ref,application_ref,selected_derivation_ref,placement_json,session_kind,active,binding_config_encrypted,verification_status,verified_at,verification_receipt_json) VALUES (?,?,?,?,?,?,?,?,?,?,'durable',1,?, 'verified', datetime('now'), '{}')",
  ).run(
    OLD_IMPORT,
    ownerId,
    oldBundle,
    instanceId,
    "mat_old",
    oldReport.bundle_sha256,
    oldReport.root_contract_ref,
    oldReport.application_ref,
    oldDerivation,
    JSON.stringify({ kind: "user_runner", runner_id: runnerId }),
    encrypted,
  );
  db.prepare(
    "INSERT INTO instance_state_slots(id,compute_instance_id,state_key,writer_epoch,storage_mode) VALUES ('slot_app',?,'app_data',0,'runner_volume')",
  ).run(instanceId);
  db.prepare(
    "INSERT INTO instance_state_volumes(volume_ref,state_slot_id,runner_id,status,capacity_bytes) VALUES ('" +
      VOLUME_REF +
      "','slot_app',?,'ready',1048576)",
  ).run(runnerId);
  db.prepare(
    "INSERT INTO compute_instance_members(instance_id,user_id,role) VALUES (?,?,'owner')",
  ).run(instanceId, ownerId);
  db.exec("COMMIT");
  return {
    instanceId,
    computeId,
    schemaId,
    newBundle,
    newDerivation,
    newContract,
    oldContract,
    oldDerivation,
    volumeRef: VOLUME_REF,
    newReport,
  };
}

/** Another validated bundle the update may name. */
function addBundle(ctx, id, report) {
  ctx.db
    .prepare(
      "INSERT INTO capsule_bundles(id,owner_user_id,transport_digest,size_bytes,storage_key,validation_status,format_version,profile,root_contract_ref,application_ref,derivation_refs_json,validator_report_json,validated_at,object_count,decoded_size,upload_expires_at) VALUES (?,?,?,1,?1 || '/content','ready',4,'ato.portable-application/2',?,?,?,?,datetime('now'),1,1,datetime('now','+1 hour'))",
    )
    .run(
      id,
      ctx.ownerId,
      report.bundle_sha256,
      report.root_contract_ref,
      report.application_ref,
      JSON.stringify(report.derivation_refs),
      JSON.stringify(report),
    );
}

async function waitFor(description, predicate, timeout = 25000) {
  const until = Date.now() + timeout;
  while (Date.now() < until) {
    const value = predicate();
    if (value) return value;
    await sleep(100);
  }
  throw new Error("timed out waiting for " + description);
}

function updateRow(db, instanceId) {
  return db
    .prepare(
      "SELECT * FROM selfhost_app_updates WHERE instance_id=? ORDER BY created_at DESC LIMIT 1",
    )
    .get(instanceId);
}

/** Make the fake Runner report a volume-maintenance operation as succeeded. */
async function completeMaintenance(ctx, operationId) {
  const db = ctx.db;
  await waitFor(
    "operation running",
    () =>
      db
        .prepare(
          "SELECT status FROM instance_state_volume_operations WHERE id=?",
        )
        .get(operationId).status === "running",
  );
  const op = db
    .prepare("SELECT * FROM instance_state_volume_operations WHERE id=?")
    .get(operationId);
  assert.ok(op, "operation exists");
  if (op.kind === "checkpoint") {
    const revisionId = "rev_" + operationId;
    db.prepare(
      "INSERT INTO instance_state_revisions(id,state_slot_id,artifact_ref,content_digest,byte_size,compute_schema_id,committed_by_run_id,commit_request_id) VALUES (?,?,'artifact:',?,1,'csch_old',?,'req_checkpoint')",
    ).run(revisionId, op.state_slot_id, hash("9"), op.writer_run_id);
    db.prepare(
      "UPDATE instance_state_slots SET head_revision_id=?, writer_epoch=? WHERE id=?",
    ).run(revisionId, op.writer_fence, op.state_slot_id);
  }
  const reported = await ctx.call(
    "POST",
    "/v1/runner-leases/" + op.lease_id + "/state/volume-operations/complete",
    ctx.bearer,
    { operation_id: operationId, outcome: "succeeded" },
  );
  assert.equal(reported.status, 200, await reported.clone().text());
  await waitFor(
    "operation finished",
    () =>
      db
        .prepare("SELECT status FROM instance_state_volume_operations WHERE id=?")
        .get(operationId).status === "succeeded",
  );
}

/** Claim and answer the candidate's verification job. */
async function verifyCandidate(
  ctx,
  candidateImportId,
  { satisfied = true, realization = "oci" } = {},
) {
  const db = ctx.db;
  const candidate = await waitFor("candidate import", () =>
    db
      .prepare(
        "SELECT id, run_id, lease_id, bundle_sha256, root_contract_ref, selected_derivation_ref FROM portable_application_imports WHERE id=? AND run_id IS NOT NULL AND lease_id IS NOT NULL",
      )
      .get(candidateImportId),
  );
  // The import row carries the attempt before its lease is published; wait
  // for both rows to exist before the fake Runner reports a ready Run.
  await waitFor("candidate lease", () =>
    db.prepare("SELECT id FROM runner_leases WHERE id=?").get(candidate.lease_id),
  );
  db.prepare("UPDATE runs SET status='ready' WHERE id=?").run(candidate.run_id);
  db.prepare("UPDATE runner_leases SET status='ready' WHERE id=?").run(
    candidate.lease_id,
  );
  const job = await waitFor("verification job queued", () => {
    const row = db
      .prepare(
        "SELECT * FROM portable_application_verification_jobs WHERE import_id=? ORDER BY created_at DESC LIMIT 1",
      )
      .get(candidateImportId);
    return row && row.status === "queued" ? row : null;
  });
  const claimed = await fetch(
    ctx.internal + "/v1/capsule-bundles/runtime-verification-jobs/claim",
    {
      method: "POST",
      headers: ctx.validatorFlags,
      body: JSON.stringify({ agent_id: "test", format_version: 4 }),
    },
  );
  assert.equal(
    claimed.status,
    200,
    (await claimed.clone().text()) +
      " JOB=" +
      JSON.stringify(
        db
          .prepare(
            "SELECT j.status AS job, j.run_id AS job_run, j.lease_id AS job_lease, i.run_id AS import_run, i.lease_id AS import_lease, i.verification_status AS ver, l.status AS lease, r.status AS run FROM portable_application_verification_jobs j JOIN portable_application_imports i ON i.id=j.import_id LEFT JOIN runner_leases l ON l.id=j.lease_id LEFT JOIN runs r ON r.id=j.run_id WHERE j.import_id=? ORDER BY j.created_at DESC LIMIT 1",
          )
          .get(candidateImportId),
      ),
  );
  const payload = await claimed.json();
  assert.equal(payload.job.job_id, job.id);
  const receipt = {
    schema: "ato.contract-verification-receipt/1",
    bundle_sha256: candidate.bundle_sha256,
    contract_ref: candidate.root_contract_ref,
    derivation_ref: candidate.selected_derivation_ref,
    target: { kind: "ato-run-hosted" },
    fully_satisfied: satisfied,
    observations: [
      {
        id: "app",
        outcome: satisfied ? "satisfied" : "failed",
        evidence: { method: "GET", path: "/", status: satisfied ? 200 : 500 },
        ...(satisfied ? {} : { failure: "http_status_500" }),
      },
    ],
    execution: {
      realization,
      run_id: candidate.run_id,
      lease_id: candidate.lease_id,
      attempt_id: job.id,
    },
  };
  const acked = await fetch(
    ctx.internal +
      "/v1/capsule-bundles/runtime-verification-jobs/" +
      job.id +
      "/ack",
    {
      method: "POST",
      headers: {
        ...ctx.validatorFlags,
        "x-ato-validator-agent-id": "test",
        "x-ato-validation-claim-id": payload.job.claim_id,
      },
      body: JSON.stringify({ receipt }),
    },
  );
  assert.equal(acked.status, 200, await acked.clone().text());
  return candidate;
}

/** Start one full-path update through the public request route. */
async function requestUpdate(ctx, app) {
  const started = await ctx.call(
    "POST",
    "/v1/compute-instances/" + app.instanceId + "/update",
    ctx.owner,
    { bundle_id: app.newBundle, derivation_ref: app.newDerivation },
  );
  assert.equal(started.status, 202, await started.clone().text());
  return updateRow(ctx.db, app.instanceId);
}

/**
 * Drive a started full-path update to its terminal state: the checkpoint, the
 * candidate's verified receipt and the switch. A person's policy change can
 * happen between requestUpdate and this.
 */
async function finishUpdate(ctx, app) {
  const db = ctx.db;
  const checkpoint = await waitFor("checkpoint operation", () => {
    const row = updateRow(db, app.instanceId);
    return row?.checkpoint_operation_id ? row : null;
  });
  await completeMaintenance(ctx, checkpoint.checkpoint_operation_id);
  const row = await waitFor("candidate import id", () => {
    const current = updateRow(db, app.instanceId);
    return current?.to_import_id ? current : null;
  });
  assert.notEqual(row.to_import_id, OLD_IMPORT);
  await verifyCandidate(ctx, row.to_import_id);
  return waitFor("update finished", () => {
    const current = updateRow(db, app.instanceId);
    return current && ["completed", "failed"].includes(current.state)
      ? current
      : null;
  });
}

const policyOf = (db, instanceId) =>
  db
    .prepare(
      "SELECT * FROM instance_runtime_policies WHERE compute_instance_id=?",
    )
    .get(instanceId);

/** The update's candidate attempt: its import, Run and lease, once launched. */
function candidateAttempt(ctx, app) {
  const db = ctx.db;
  return waitFor("candidate attempt", () => {
    const row = db
      .prepare(
        "SELECT i.id AS import_id, i.run_id, i.lease_id FROM portable_application_imports i JOIN selfhost_app_updates u ON u.to_import_id = i.id WHERE u.instance_id = ? AND u.state NOT IN ('completed','failed') ORDER BY u.created_at DESC LIMIT 1",
      )
      .get(app.instanceId);
    return row?.run_id ? row : null;
  });
}

/** Claim the Runner's next lease exactly as the Runner polls for it. */
async function claimNextLease(ctx) {
  const response = await ctx.call(
    "GET",
    "/v1/runners/" + ctx.runnerId + "/leases/next",
    ctx.bearer,
  );
  assert.equal(response.status, 200, await response.clone().text());
  return (await response.json()).lease;
}

/** The Instance's Runs that are not terminal: the ones that can be serving. */
function liveRuns(ctx, instanceId) {
  return ctx.db
    .prepare(
      "SELECT r.id AS id, r.status AS status FROM runs r JOIN compute_instance_runs cr ON cr.run_id = r.id WHERE cr.compute_instance_id = ? AND r.status NOT IN ('stopped','cancelled','failed')",
    )
    .all(instanceId);
}

const digestOf = (bytes) =>
  "sha256:" + createHash("sha256").update(bytes).digest("hex");

/** A CLI refusal is one line: no stack trace and no multi-line detail. */
function assertOneLineRefusal(stderr) {
  const lines = stderr
    .split("\n")
    .filter(
      (line) =>
        line.trim() &&
        !line.startsWith("(node:") &&
        !line.startsWith("(Use `node"),
    );
  assert.equal(lines.length, 1, stderr);
  assert.doesNotMatch(stderr, /\n\s+at /);
}

/** One wire-v4 `.capsule`: the leading index the API is allowed to read. */
function capsuleBytes() {
  return Buffer.from(
    JSON.stringify({
      index: {
        version: 4,
        profile: "ato.portable-application/2",
        label: randomBytes(8).toString("hex"),
      },
      payloads: [],
    }),
  );
}

/** The report the Rust validator would acknowledge for one content address. */
function validatorReport(bundleDigest) {
  const workspaceBytes = Buffer.from("workspace:" + bundleDigest);
  return {
    format_version: 4,
    profile: "ato.portable-application/2",
    bundle_sha256: bundleDigest,
    root_contract_ref: hash("4"),
    application_ref: hash("8"),
    derivation_refs: [hash("2")],
    requirement_ids: [],
    title: "Mail",
    surface: { id: "app", port: "app.http", path: "/" },
    routes: [
      {
        derivation_ref: hash("2"),
        realization: "oci",
        runtimes: {
          "oci.platform": "linux/amd64",
          "oci.image": image,
          "oci.memory_bytes": "268435456",
          "oci.cpu_limit_millis": "500",
          "oci.pids_limit": "64",
        },
        argv: ["/app/server"],
        cwd: "",
        env: {},
        port: "app.http",
        guest_port: 8000,
      },
    ],
    workspace: {
      tree_ref: hash("f"),
      artifact_digest: digestOf(workspaceBytes),
      artifact_base64: b64(workspaceBytes),
      file_count: 1,
      total_size: workspaceBytes.length,
    },
    object_count: 1,
    decoded_size: workspaceBytes.length,
    validation: { status: "valid" },
  };
}

/**
 * Claim and answer every queued bundle-validation job with the validator stub.
 *
 * The claim also reads the quarantined bytes back through the validator's own
 * download route, so an upload is checked where the real verifier would find
 * it. Returns the bundle ids in the order they were acknowledged.
 */
async function validateQueuedBundles(ctx, expectedBytes) {
  const acknowledged = [];
  for (;;) {
    const claimed = await fetch(
      ctx.internal + "/v1/capsule-bundles/validation-jobs/claim",
      {
        method: "POST",
        headers: ctx.validatorFlags,
        body: JSON.stringify({ agent_id: "test", format_version: 4 }),
      },
    );
    if (claimed.status === 204) return acknowledged;
    assert.equal(claimed.status, 200, await claimed.clone().text());
    const { job } = await claimed.json();
    const claimHeaders = {
      ...ctx.validatorFlags,
      "x-ato-validator-agent-id": "test",
      "x-ato-validation-claim-id": job.claim_id,
    };
    const content = await fetch(
      ctx.internal +
        "/v1/capsule-bundles/validation-jobs/" +
        job.job_id +
        "/content",
      { headers: claimHeaders },
    );
    assert.equal(content.status, 200, await content.clone().text());
    const stored = Buffer.from(await content.arrayBuffer());
    const expected = expectedBytes.get(job.transport_digest);
    if (expected) assert.deepEqual(stored, expected);
    const acknowledgedResponse = await fetch(
      ctx.internal +
        "/v1/capsule-bundles/validation-jobs/" +
        job.job_id +
        "/ack",
      {
        method: "POST",
        headers: claimHeaders,
        body: JSON.stringify({
          status: "verified",
          report: validatorReport(job.transport_digest),
        }),
      },
    );
    assert.equal(
      acknowledgedResponse.status,
      200,
      await acknowledgedResponse.clone().text(),
    );
    const result = await acknowledgedResponse.json();
    assert.equal(result.validation_status, "ready");
    acknowledged.push(job.bundle_id);
  }
}

test(
  "an update refuses before touching an Instance it cannot keep",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx, {
      oldBindings: [secretBinding("app_secret", "ATO_BINDING_APP_SECRET")],
    });
    const db = ctx.db;
    const post = (body, headers = ctx.owner) =>
      ctx.call(
        "POST",
        "/v1/compute-instances/" + app.instanceId + "/update",
        headers,
        body,
      );
    const request = { bundle_id: app.newBundle, derivation_ref: app.newDerivation };
    assert.equal(
      (
        await ctx.call(
          "GET",
          "/v1/compute-instances/" + app.instanceId + "/update",
          ctx.owner,
        )
      ).status,
      200,
    );
    // A forged session is not the owner.
    const notOwner = await post(request, {
      ...ctx.owner,
      cookie: "ato-local.session_token=forged",
    });
    assert.equal(notOwner.status, 401);

    // Different state key.
    const stateKeyBundle = ID("bnd_", "C");
    addBundle(
      ctx,
      stateKeyBundle,
      reportFor({
        derivation: app.newDerivation,
        contract: app.newContract,
        bundle: hash("7"),
        application: hash("8"),
        stateKey: "other_data",
      }),
    );
    let refused = await post({ ...request, bundle_id: stateKeyBundle });
    assert.equal(refused.status, 409);
    assert.equal((await refused.json()).error, "state_shape_incompatible");

    // Different mount target.
    const mountBundle = ID("bnd_", "D");
    addBundle(
      ctx,
      mountBundle,
      reportFor({
        derivation: app.newDerivation,
        contract: app.newContract,
        bundle: hash("7"),
        application: hash("8"),
        mountTarget: "/srv/data",
      }),
    );
    refused = await post({ ...request, bundle_id: mountBundle });
    assert.equal((await refused.json()).error, "state_shape_incompatible");

    // A dropped egress grant binding id.
    db.prepare(
      "INSERT INTO instance_tcp_egress_grants(id,compute_instance_id,binding_id,service_id,destination_cidr,ports_json,status,created_by) VALUES ('egr_1',?,'smtp_egress','smtp','203.0.113.10/32','[2525]','enabled','selfhost-host-operator')",
    ).run(app.instanceId);
    refused = await post(request);
    assert.equal(
      (await refused.json()).error,
      "network_egress_binding_not_declared",
    );
    db.prepare("DELETE FROM instance_tcp_egress_grants").run();

    // A new version that requires a Binding nobody has yet.
    const bindingBundle = ID("bnd_", "E");
    addBundle(
      ctx,
      bindingBundle,
      reportFor({
        derivation: app.newDerivation,
        contract: app.newContract,
        bundle: hash("7"),
        application: hash("8"),
        bindings: [
          secretBinding("app_secret", "ATO_BINDING_APP_SECRET"),
          secretBinding("webmail_broker", "ATO_BINDING_WEBMAIL_BROKER"),
        ],
      }),
    );
    refused = await post({ ...request, bundle_id: bindingBundle });
    const missing = await refused.json();
    assert.equal(missing.error, "portable_binding_required");
    assert.equal(missing.detail.binding_id, "webmail_broker");
    const supplied = await post({
      ...request,
      bundle_id: bindingBundle,
      bindings: { unknown: "x" },
    });
    assert.equal((await supplied.json()).error, "portable_binding_not_declared");

    // The volume lives on another Runner than the placement names.
    db.prepare(
      "UPDATE instance_state_volumes SET runner_id='other-runner' WHERE volume_ref=?",
    ).run(app.volumeRef);
    refused = await post(request);
    assert.equal((await refused.json()).error, "state_volume_runner_mismatch");
    db.prepare(
      "UPDATE instance_state_volumes SET runner_id=? WHERE volume_ref=?",
    ).run(ctx.runnerId, app.volumeRef);

    // The host CLI runs the same preflight through the same service.
    const refusedCli = ctx.cli(
      "update-app",
      app.instanceId,
      "bnd_missing",
      "--derivation",
      app.newDerivation,
    );
    assert.notEqual(refusedCli.status, 0);
    assert.match(refusedCli.stderr, /target_bundle_not_found/);

    // Another update already running: the first request starts one, and the
    // second is refused while it is in flight.
    const first = await post(request);
    assert.equal(first.status, 202, await first.clone().text());
    refused = await post(request);
    assert.equal((await refused.json()).error, "app_update_in_progress");
    assert.ok(updateRow(db, app.instanceId));
  },
);

test(
  "an update keeps the Instance, its data volume and its Bindings",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx, {
      oldBindings: [secretBinding("app_secret", "ATO_BINDING_APP_SECRET")],
      newBindings: [
        secretBinding("app_secret", "ATO_BINDING_APP_SECRET"),
        secretBinding("webmail_broker", "ATO_BINDING_WEBMAIL_BROKER"),
      ],
      // The App renamed itself in its new version.
      newTitle: "Mail 2",
    });
    const db = ctx.db;
    // The previous residency intent is the reported production case: the app
    // was always_on/running when the owner asked for the in-place update.
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','running','owner')",
    ).run(app.instanceId);
    db.prepare(
      "INSERT INTO selfhost_app_identity(instance_id,mode,account_header,auto_account,updated_at) VALUES (?,'headers','X-Ato-User','none',0)",
    ).run(app.instanceId);
    const beforeInstance = db
      .prepare(
        "SELECT id,host_slug,compute_id,owner_user_id FROM compute_instances WHERE id=?",
      )
      .get(app.instanceId);
    const beforeMembers = db
      .prepare(
        "SELECT COUNT(*) AS n FROM compute_instance_members WHERE instance_id=?",
      )
      .get(app.instanceId).n;
    const created = await ctx.call(
      "POST",
      "/v1/compute-instances/" + app.instanceId + "/update",
      ctx.owner,
      {
        bundle_id: app.newBundle,
        derivation_ref: app.newDerivation,
        bindings: { webmail_broker: "supplied-broker" },
      },
    );
    assert.equal(created.status, 202, await created.clone().text());
    const createdJson = await created.json();
    assert.notEqual(
      createdJson.update.state,
      "failed",
      JSON.stringify(createdJson),
    );
    const checkpoint = await waitFor("checkpoint operation", () => {
      const row = updateRow(db, app.instanceId);
      return row?.checkpoint_operation_id ? row : null;
    });
    await completeMaintenance(ctx, checkpoint.checkpoint_operation_id);
    const candidateRow = await waitFor("candidate import id", () => {
      const row = updateRow(db, app.instanceId);
      return row?.to_import_id ? row : null;
    });
    assert.notEqual(candidateRow.to_import_id, OLD_IMPORT);
    await verifyCandidate(ctx, candidateRow.to_import_id);
    const finished = await waitFor("update completed", () => {
      const row = updateRow(db, app.instanceId);
      return row && ["completed", "failed"].includes(row.state) ? row : null;
    });
    assert.equal(finished.state, "completed", JSON.stringify(finished));
    assert.equal(finished.failure_code, null);

    const active = db
      .prepare(
        "SELECT * FROM portable_application_imports WHERE instance_id=? AND active=1",
      )
      .all(app.instanceId);
    assert.equal(active.length, 1);
    assert.equal(active[0].bundle_id, app.newBundle);
    assert.equal(active[0].id, finished.to_import_id);
    assert.equal(
      db
        .prepare(
          "SELECT active FROM portable_application_imports WHERE id='" +
            OLD_IMPORT +
            "'",
        )
        .get().active,
      0,
    );
    const instanceAfter = db
      .prepare(
        "SELECT id,host_slug,compute_id,owner_user_id,current_schema_id FROM compute_instances WHERE id=?",
      )
      .get(app.instanceId);
    assert.deepEqual(
      {
        id: instanceAfter.id,
        host_slug: instanceAfter.host_slug,
        compute_id: instanceAfter.compute_id,
        owner: instanceAfter.owner_user_id,
      },
      {
        id: beforeInstance.id,
        host_slug: beforeInstance.host_slug,
        compute_id: beforeInstance.compute_id,
        owner: beforeInstance.owner_user_id,
      },
    );
    assert.equal(instanceAfter.current_schema_id, finished.to_schema_id);
    // The completed update carries the new version's title, because nobody had
    // renamed this Instance.
    assert.equal(
      db
        .prepare("SELECT display_name FROM computes WHERE id=?")
        .get(app.computeId).display_name,
      "Mail 2",
    );
    assert.equal(
      db
        .prepare(
          "SELECT volume_ref FROM instance_state_volumes WHERE state_slot_id='slot_app'",
        )
        .get().volume_ref,
      app.volumeRef,
    );
    assert.equal(
      db
        .prepare(
          "SELECT COUNT(*) AS n FROM compute_instance_members WHERE instance_id=?",
        )
        .get(app.instanceId).n,
      beforeMembers,
    );
    assert.equal(
      db
        .prepare("SELECT mode FROM selfhost_app_identity WHERE instance_id=?")
        .get(app.instanceId).mode,
      "headers",
    );
    // The previous always_on/running intent is restored, and the Run the update
    // left serving must hold the execution authorization a launched Run gets:
    // without it the app would end at the Run lifetime cap (resident: false).
    const candidate = db
      .prepare(
        "SELECT run_id,lease_id FROM portable_application_imports WHERE id=?",
      )
      .get(finished.to_import_id);
    assert.ok(candidate.run_id, "the completed update's Run exists");
    const authorization = await waitFor(
      "the adopted Run's execution authorization",
      () =>
        db
          .prepare(
            "SELECT * FROM run_execution_authorizations WHERE run_id=? AND status='active'",
          )
          .get(candidate.run_id),
    );
    assert.equal(authorization.lease_id, candidate.lease_id);
    assert.equal(authorization.compute_instance_id, app.instanceId);
    const policy = db
      .prepare(
        "SELECT mode,desired_state,generation,last_run_id FROM instance_runtime_policies WHERE compute_instance_id=?",
      )
      .get(app.instanceId);
    assert.equal(policy.mode, "always_on");
    assert.equal(policy.desired_state, "running");
    assert.equal(policy.last_run_id, candidate.run_id);
    // Renewal keys off the policy generation: matching it is what keeps the
    // adopted Run alive exactly like a launch-time authorization.
    assert.equal(authorization.policy_generation, policy.generation);
    const renewed = await ctx.call(
      "POST",
      "/v1/runner-leases/" +
        encodeURIComponent(candidate.lease_id) +
        "/execution-authorization/renew",
      ctx.bearer,
      {},
    );
    assert.equal(renewed.status, 200, await renewed.clone().text());
    const renewal = await renewed.json();
    assert.equal(renewal.ok, true);
    assert.equal(renewal.policy_generation, policy.generation);
    assert.ok(
      renewal.authorization_generation >
        authorization.authorization_generation,
    );
    // Carried and supplied Bindings were re-sealed under the NEW contract.
    const opened = openBindings(
      ctx.secret,
      active[0].binding_config_encrypted,
      { instanceId: app.instanceId, parentRoot: app.newContract },
    );
    assert.deepEqual(opened, {
      app_secret: "carried-app_secret",
      webmail_broker: "supplied-broker",
    });
    assert.equal(
      db
        .prepare(
          "SELECT COUNT(*) AS n FROM instance_derivation_adoptions WHERE compute_instance_id=? AND status NOT IN ('adopted','aborted')",
        )
        .get(app.instanceId).n,
      0,
    );
    // The host CLI reports the same recorded state.
    const shown = ctx.cli("show-app-update", app.instanceId);
    assert.equal(shown.status, 0, shown.stderr);
    const shownJson = JSON.parse(shown.stdout);
    assert.equal(shownJson.update.state, "completed");
    assert.equal(shownJson.update.to_import_id, finished.to_import_id);
  },
);

test(
  "a candidate that fails verification rolls the checkpoint back",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    const db = ctx.db;
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','stopped','owner')",
    ).run(app.instanceId);
    const created = await ctx.call(
      "POST",
      "/v1/compute-instances/" + app.instanceId + "/update",
      ctx.owner,
      { bundle_id: app.newBundle, derivation_ref: app.newDerivation },
    );
    assert.equal(created.status, 202, await created.clone().text());
    const checkpoint = await waitFor("checkpoint operation", () => {
      const row = updateRow(db, app.instanceId);
      return row?.checkpoint_operation_id ? row : null;
    });
    await completeMaintenance(ctx, checkpoint.checkpoint_operation_id);
    const row = await waitFor("candidate import id", () => {
      const current = updateRow(db, app.instanceId);
      return current?.to_import_id ? current : null;
    });
    const candidate = await verifyCandidate(ctx, row.to_import_id, {
      satisfied: false,
    });
    // The fake Runner confirms the candidate's stop, as a real one would
    // before the restore may take the volume.
    db.prepare("UPDATE runs SET status='stopped' WHERE id=?").run(
      candidate.run_id,
    );
    db.prepare(
      "UPDATE runner_leases SET status='stopped', stopped_at=datetime('now') WHERE id=?",
    ).run(candidate.lease_id);
    db.prepare(
      "UPDATE instance_state_slots SET active_writer_run_id=NULL WHERE id='slot_app'",
    ).run();
    const restore = await waitFor("restore operation", () =>
      db
        .prepare(
          "SELECT * FROM instance_state_volume_operations WHERE compute_instance_id=? AND kind='restore' ORDER BY created_at DESC LIMIT 1",
        )
        .get(app.instanceId),
    );
    await completeMaintenance(ctx, restore.id);
    await waitFor("restore hold released", () => {
      const current = db
        .prepare(
          "SELECT recovery_hold_status FROM instance_state_volume_operations WHERE id=?",
        )
        .get(restore.id);
      return current.recovery_hold_status === "released" ? current : null;
    });
    const failed = await waitFor("update failed", () => {
      const current = updateRow(db, app.instanceId);
      return current && current.state === "failed" ? current : null;
    });
    assert.equal(failed.failure_code, "verification_failed");
    assert.equal(
      db
        .prepare(
          "SELECT id FROM portable_application_imports WHERE instance_id=? AND active=1",
        )
        .get(app.instanceId).id,
      OLD_IMPORT,
    );
    assert.equal(
      restore.target_revision_id,
      "rev_" + checkpoint.checkpoint_operation_id,
    );
    assert.equal(
      db
        .prepare(
          "SELECT mode FROM instance_runtime_policies WHERE compute_instance_id=?",
        )
        .get(app.instanceId).mode,
      "always_on",
    );
  },
);

test(
  "a completed update puts an always_on/running app back",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    ctx.db
      .prepare(
        "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','running','owner')",
      )
      .run(app.instanceId);
    await requestUpdate(ctx, app);
    const finished = await finishUpdate(ctx, app);
    assert.equal(finished.state, "completed", JSON.stringify(finished));
    assert.equal(finished.failure_code, null);
    // The update row carries the policy it found before the first stop.
    assert.deepEqual(JSON.parse(finished.previous_policy_json), {
      mode: "always_on",
      desired_state: "running",
    });
    // The update stopped the Run under on_demand/stopped, and finishing it
    // restored the residency intent the App had before.
    const policy = policyOf(ctx.db, app.instanceId);
    assert.equal(policy.mode, "always_on");
    assert.equal(policy.desired_state, "running");
  },
);

test(
  "a rolled-back update puts an always_on/running app back",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    const db = ctx.db;
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','running','owner')",
    ).run(app.instanceId);
    await requestUpdate(ctx, app);
    // Reach the candidate, then make its verification fail: the update restores
    // the checkpoint and must also put the run mode back.
    const checkpoint = await waitFor("checkpoint operation", () => {
      const row = updateRow(db, app.instanceId);
      return row?.checkpoint_operation_id ? row : null;
    });
    await completeMaintenance(ctx, checkpoint.checkpoint_operation_id);
    const row = await waitFor("candidate import id", () => {
      const current = updateRow(db, app.instanceId);
      return current?.to_import_id ? current : null;
    });
    const candidate = await verifyCandidate(ctx, row.to_import_id, {
      satisfied: false,
    });
    db.prepare("UPDATE runs SET status='stopped' WHERE id=?").run(
      candidate.run_id,
    );
    db.prepare(
      "UPDATE runner_leases SET status='stopped', stopped_at=datetime('now') WHERE id=?",
    ).run(candidate.lease_id);
    db.prepare(
      "UPDATE instance_state_slots SET active_writer_run_id=NULL WHERE id='slot_app'",
    ).run();
    const restore = await waitFor("restore operation", () =>
      db
        .prepare(
          "SELECT * FROM instance_state_volume_operations WHERE compute_instance_id=? AND kind='restore' ORDER BY created_at DESC LIMIT 1",
        )
        .get(app.instanceId),
    );
    await completeMaintenance(ctx, restore.id);
    await waitFor("restore hold released", () => {
      const current = db
        .prepare(
          "SELECT recovery_hold_status FROM instance_state_volume_operations WHERE id=?",
        )
        .get(restore.id);
      return current.recovery_hold_status === "released" ? current : null;
    });
    const failed = await waitFor("update failed", () => {
      const current = updateRow(db, app.instanceId);
      return current && current.state === "failed" ? current : null;
    });
    assert.equal(failed.failure_code, "verification_failed");
    const policy = policyOf(db, app.instanceId);
    assert.equal(policy.mode, "always_on");
    assert.equal(policy.desired_state, "running");
  },
);

test(
  "an on_demand Instance stays on_demand after an update",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    ctx.db
      .prepare(
        "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'on_demand','stopped','owner')",
      )
      .run(app.instanceId);
    await requestUpdate(ctx, app);
    const finished = await finishUpdate(ctx, app);
    assert.equal(finished.state, "completed", JSON.stringify(finished));
    const policy = policyOf(ctx.db, app.instanceId);
    assert.equal(policy.mode, "on_demand");
    assert.equal(policy.desired_state, "stopped");
  },
);

test(
  "a policy a person changes during an update is kept",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    ctx.db
      .prepare(
        "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','running','owner')",
      )
      .run(app.instanceId);
    await requestUpdate(ctx, app);
    // Wait until the update has written its own on_demand/stopped, then let a
    // person choose something else while the update is still running.
    await waitFor("the update stopped the Run", () => {
      const policy = policyOf(ctx.db, app.instanceId);
      return policy?.updated_by === "selfhost-app-update" ? policy : null;
    });
    const changed = await ctx.call(
      "PATCH",
      "/v1/compute-instances/" + app.instanceId + "/runtime-policy",
      ctx.owner,
      { mode: "always_on", desired_state: "stopped" },
    );
    assert.equal(changed.status, 200, await changed.clone().text());
    const finished = await finishUpdate(ctx, app);
    assert.equal(finished.state, "completed", JSON.stringify(finished));
    // Restore only undoes the update's own write: the newer person's policy
    // stays even though it differs from the intent recorded at the start.
    const policy = policyOf(ctx.db, app.instanceId);
    assert.equal(policy.mode, "always_on");
    assert.equal(policy.desired_state, "stopped");
    assert.equal(policy.updated_by, ctx.ownerId);
  },
);

test(
  "an Instance without a policy row ends without one",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    assert.equal(policyOf(ctx.db, app.instanceId), undefined);
    await requestUpdate(ctx, app);
    const finished = await finishUpdate(ctx, app);
    assert.equal(finished.state, "completed", JSON.stringify(finished));
    // The absence itself was recorded with the update row.
    assert.equal(finished.previous_policy_json, null);
    // The update wrote on_demand/stopped to stop the Run; the Instance had no
    // policy row before, so finishing takes that write away again.
    assert.equal(policyOf(ctx.db, app.instanceId), undefined);
  },
);

// ─── The candidate's execution authorization ───────────────────────────────
//
// An in-place update of an always_on app stops the Run by writing
// on_demand/stopped. The Runner learns an execution authorization only from
// the lease claim, and the claim carries what the launch reserved from the
// policy. So the recorded policy has to be back BEFORE the candidate launch;
// otherwise the candidate is authorized by nobody, never renewed, and the app
// stops being resident at the lifetime cap.

test(
  "an updated always_on app's candidate is claimed with its execution authorization",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    const db = ctx.db;
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','running','owner')",
    ).run(app.instanceId);
    await requestUpdate(ctx, app);
    const checkpoint = await waitFor("checkpoint operation", () => {
      const row = updateRow(db, app.instanceId);
      return row?.checkpoint_operation_id ? row : null;
    });
    await completeMaintenance(ctx, checkpoint.checkpoint_operation_id);
    const candidate = await candidateAttempt(ctx, app);
    // The recorded always_on/running intent is back before the candidate Run
    // exists: generation 1 is the seeded row, +1 for the update's stop write,
    // +1 for the restore. The launch therefore reserved under this generation.
    const policy = policyOf(db, app.instanceId);
    assert.equal(policy.mode, "always_on");
    assert.equal(policy.desired_state, "running");
    assert.equal(policy.generation, 3);
    // Polling claims the candidate exactly as the Runner does. The same poll
    // runs the always-on reconciler; the update's live adoption row keeps it
    // from starting the old program beside the candidate.
    const claim = await claimNextLease(ctx);
    assert.equal(claim.id, candidate.lease_id);
    const authorization = claim.command.execution_authorization;
    assert.ok(authorization, "the claim carries an execution authorization");
    assert.equal(authorization.policy_generation, policy.generation);
    assert.equal(authorization.authorization_generation, 1);
    assert.deepEqual(
      liveRuns(ctx, app.instanceId).map((run) => run.id),
      [candidate.run_id],
    );
    // A second poll runs the reconciler again while the update still holds the
    // Instance (its adoption row is live): it must not start the old program
    // beside the candidate.
    assert.equal(await claimNextLease(ctx), null);
    assert.deepEqual(
      liveRuns(ctx, app.instanceId).map((run) => run.id),
      [candidate.run_id],
    );
    // Finish the update as the verified attempt does, then renew from the
    // Runner: the terminal fallback must not advance the authorized generation.
    db.prepare("UPDATE runs SET status='ready' WHERE id=?").run(
      candidate.run_id,
    );
    db.prepare("UPDATE runner_leases SET status='ready' WHERE id=?").run(
      candidate.lease_id,
    );
    await verifyCandidate(ctx, candidate.import_id);
    const finished = await waitFor("update completed", () => {
      const row = updateRow(db, app.instanceId);
      return row && row.state === "completed" ? row : null;
    });
    assert.equal(finished.state, "completed", JSON.stringify(finished));
    const after = policyOf(db, app.instanceId);
    assert.equal(after.mode, "always_on");
    assert.equal(after.desired_state, "running");
    assert.equal(after.generation, policy.generation);
    const renewed = await ctx.call(
      "POST",
      "/v1/runner-leases/" +
        encodeURIComponent(candidate.lease_id) +
        "/execution-authorization/renew",
      ctx.bearer,
      {},
    );
    assert.equal(renewed.status, 200, await renewed.clone().text());
    const renewal = await renewed.json();
    assert.equal(renewal.ok, true);
    assert.equal(renewal.policy_generation, after.generation);
    assert.ok(
      renewal.authorization_generation >
        authorization.authorization_generation,
    );
  },
);

test(
  "a rolled-back always_on update relaunches the old app with its execution authorization",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    const db = ctx.db;
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','running','owner')",
    ).run(app.instanceId);
    await requestUpdate(ctx, app);
    const checkpoint = await waitFor("checkpoint operation", () => {
      const row = updateRow(db, app.instanceId);
      return row?.checkpoint_operation_id ? row : null;
    });
    await completeMaintenance(ctx, checkpoint.checkpoint_operation_id);
    const candidate = await candidateAttempt(ctx, app);
    const policyAtLaunch = policyOf(db, app.instanceId);
    assert.equal(policyAtLaunch.mode, "always_on");
    assert.equal(policyAtLaunch.desired_state, "running");
    // The candidate fails verification, so the switch is refused and the
    // checkpoint is restored.
    await verifyCandidate(ctx, candidate.import_id, { satisfied: false });
    // The Runner reports the candidate stopped, as it does after the stop the
    // rollback asks for. That releases the writer, detaches the attempt's
    // route and re-queues the policy for the previous import.
    const stopped = await ctx.call(
      "POST",
      "/v1/runner-leases/" +
        encodeURIComponent(candidate.lease_id) +
        "/stopped",
      ctx.bearer,
      { reason: "update_rollback" },
    );
    assert.equal(stopped.status, 200, await stopped.clone().text());
    const restore = await waitFor("restore operation", () =>
      db
        .prepare(
          "SELECT * FROM instance_state_volume_operations WHERE compute_instance_id=? AND kind='restore' ORDER BY created_at DESC LIMIT 1",
        )
        .get(app.instanceId),
    );
    await completeMaintenance(ctx, restore.id);
    const failed = await waitFor("update failed", () => {
      const row = updateRow(db, app.instanceId);
      return row && row.state === "failed" ? row : null;
    });
    assert.equal(failed.failure_code, "verification_failed");
    // The switch never happened: the old import is still the App's program.
    assert.equal(
      db
        .prepare(
          "SELECT id FROM portable_application_imports WHERE instance_id=? AND active=1",
        )
        .get(app.instanceId).id,
      OLD_IMPORT,
    );
    // The previous import is relaunched through the ordinary always-on path,
    // under the policy the update restored before it launched the candidate.
    const relaunched = await waitFor("the previous import relaunched", () => {
      const row = db
        .prepare(
          "SELECT run_id, lease_id FROM portable_application_imports WHERE id=? AND run_id IS NOT NULL AND lease_id IS NOT NULL",
        )
        .get(OLD_IMPORT);
      return row ?? null;
    });
    const policy = policyOf(db, app.instanceId);
    assert.equal(policy.mode, "always_on");
    assert.equal(policy.desired_state, "running");
    assert.equal(policy.generation, policyAtLaunch.generation);
    const claim = await claimNextLease(ctx);
    assert.equal(claim.id, relaunched.lease_id);
    const authorization = claim.command.execution_authorization;
    assert.ok(
      authorization,
      "the relaunched Run's claim carries an execution authorization",
    );
    assert.equal(authorization.policy_generation, policy.generation);
    const renewed = await ctx.call(
      "POST",
      "/v1/runner-leases/" +
        encodeURIComponent(relaunched.lease_id) +
        "/execution-authorization/renew",
      ctx.bearer,
      {},
    );
    assert.equal(renewed.status, 200, await renewed.clone().text());
    const renewal = await renewed.json();
    assert.equal(renewal.ok, true);
    assert.equal(renewal.policy_generation, policy.generation);
  },
);

test(
  "an on_demand Instance's updated candidate carries no execution authorization",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    const db = ctx.db;
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'on_demand','stopped','owner')",
    ).run(app.instanceId);
    await requestUpdate(ctx, app);
    const checkpoint = await waitFor("checkpoint operation", () => {
      const row = updateRow(db, app.instanceId);
      return row?.checkpoint_operation_id ? row : null;
    });
    await completeMaintenance(ctx, checkpoint.checkpoint_operation_id);
    const candidate = await candidateAttempt(ctx, app);
    // Nothing is delegated by an on_demand/stopped policy, so the launch
    // reserved nothing and the claim must not invent authority.
    const policy = policyOf(db, app.instanceId);
    assert.equal(policy.mode, "on_demand");
    assert.equal(policy.desired_state, "stopped");
    const claim = await claimNextLease(ctx);
    assert.equal(claim.id, candidate.lease_id);
    assert.equal(claim.command.execution_authorization, undefined);
    assert.equal(
      db
        .prepare("SELECT COUNT(*) AS n FROM run_execution_authorizations")
        .get().n,
      0,
    );
    db.prepare("UPDATE runs SET status='ready' WHERE id=?").run(
      candidate.run_id,
    );
    db.prepare("UPDATE runner_leases SET status='ready' WHERE id=?").run(
      candidate.lease_id,
    );
    await verifyCandidate(ctx, candidate.import_id);
    const finished = await waitFor("update completed", () => {
      const row = updateRow(db, app.instanceId);
      return row && row.state === "completed" ? row : null;
    });
    assert.equal(finished.state, "completed", JSON.stringify(finished));
    const after = policyOf(db, app.instanceId);
    assert.equal(after.mode, "on_demand");
    assert.equal(after.desired_state, "stopped");
    assert.equal(
      db
        .prepare("SELECT COUNT(*) AS n FROM run_execution_authorizations")
        .get().n,
      0,
    );
  },
);

test(
  "replaying a replaced import-app request launches nothing",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    const db = ctx.db;
    db.exec(
      "INSERT INTO runs(id,placement,status) VALUES ('run_old','external-runner','stopped');" +
        "INSERT INTO runner_leases(id,run_id,runner_id,status,command_json,claimed_at,stopped_at) VALUES ('lease_old','run_old','" +
        ctx.runnerId +
        "','stopped','{}',datetime('now'),datetime('now'));" +
        "INSERT INTO compute_instance_runs(run_id,compute_instance_id,compute_schema_id,lease_id,launch_spec_digest) VALUES ('run_old','cinst_app', 'csch_old','lease_old','digest');" +
        "UPDATE portable_application_imports SET run_id='run_old', lease_id='lease_old' WHERE id='" +
        OLD_IMPORT +
        "'",
    );
    db.exec(
      "INSERT INTO portable_application_import_requests(id,owner_user_id,idempotency_key,bundle_id,selected_derivation_ref,status,import_id,completed_at,placement_json) VALUES ('" +
        ID("pir_", "A") +
        "','" +
        ctx.ownerId +
        "','replayed-install','" +
        OLD_BUNDLE +
        "','" +
        hash("1") +
        "','ready','" +
        OLD_IMPORT +
        "',datetime('now'),'{\"kind\":\"user_runner\",\"runner_id\":\"" +
        ctx.runnerId +
        "\"}')",
    );
    db.exec(
      "UPDATE portable_application_imports SET active=0 WHERE id='" +
        OLD_IMPORT +
        "';" +
        "INSERT INTO portable_application_imports(id,owner_user_id,bundle_id,instance_id,materialization_id,bundle_sha256,root_contract_ref,application_ref,selected_derivation_ref,placement_json,session_kind,active,verification_status,verified_at,verification_receipt_json) VALUES ('" +
        NEW_IMPORT +
        "',(SELECT owner_user_id FROM portable_application_imports WHERE id='" +
        OLD_IMPORT +
        "'),'" +
        NEW_BUNDLE +
        "',(SELECT instance_id FROM portable_application_imports WHERE id='" +
        OLD_IMPORT +
        "'),'mat_new',(SELECT transport_digest FROM capsule_bundles WHERE id='" +
        NEW_BUNDLE +
        "'),(SELECT root_contract_ref FROM capsule_bundles WHERE id='" +
        NEW_BUNDLE +
        "'),(SELECT application_ref FROM capsule_bundles WHERE id='" +
        NEW_BUNDLE +
        "'),(SELECT selected_derivation_ref FROM portable_application_imports WHERE id='" +
        OLD_IMPORT +
        "'),(SELECT placement_json FROM portable_application_imports WHERE id='" +
        OLD_IMPORT +
        "'),'durable',1,'verified',datetime('now'),'{}')",
    );
    void app;
    const leasesBefore = db
      .prepare("SELECT COUNT(*) AS n FROM runner_leases")
      .get().n;
    const replayed = await ctx.call(
      "POST",
      "/v1/capsule-bundles/" + OLD_BUNDLE + "/import-app",
      { ...ctx.owner, "idempotency-key": "replayed-install" },
      {
        derivation_ref: hash("1"),
        start: true,
        placement: { kind: "user_runner", runner_id: ctx.runnerId },
      },
    );
    assert.equal(replayed.status, 409, await replayed.clone().text());
    assert.equal((await replayed.json()).error, "portable_import_replaced");
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM runner_leases").get().n,
      leasesBefore,
    );
    assert.equal(
      db
        .prepare(
          "SELECT id FROM portable_application_imports WHERE instance_id=? AND active=1",
        )
        .get("cinst_app").id,
      NEW_IMPORT,
    );
  },
);

let updateService;

/**
 * The in-place update service, bundled on its own with the self-host SQLite
 * helpers so a test can call two advancers in this process at once. These are
 * exactly the production callers: the owner's request, the background sweep,
 * and the host CLI - and the CLI is a separate process in real use.
 */
async function updateServiceBundle() {
  if (updateService) return updateService;
  await mkdir(join(root, ".tmp"), { recursive: true });
  const directory = await mkdtemp(join(root, ".tmp/app-update-"));
  const entry = join(directory, "app-update-entry.mjs");
  await writeFile(
    entry,
    [
      "export { advanceAppUpdate, claimAppUpdate, readAppUpdate } from " +
        JSON.stringify(join(root, "selfhost/app-update.ts")) +
        ";",
      "export { openStorage, localDatabase } from " +
        JSON.stringify(join(root, "selfhost/sqlite.mjs")) +
        ";",
      "export { createDb } from " +
        JSON.stringify(join(root, "src/db/index.ts")) +
        ";",
    ].join("\n"),
  );
  const output = join(directory, "bundle");
  await buildSelfhost({
    entryPoint: entry,
    outputDir: output,
    metafilePath: undefined,
  });
  updateService = await import(
    pathToFileURL(join(output, "app-update-entry.mjs")).href
  );
  return updateService;
}

/** Open the same installation from inside this process, as another process would. */
async function inProcessUpdate(t, ctx) {
  const service = await updateServiceBundle();
  const storage = service.openStorage(ctx.env.ATO_DATA_DIR);
  t.after(() => {
    try {
      storage.db.close();
    } catch {
      // Already closed after an explicit close below.
    }
  });
  const db = service.createDb(service.localDatabase(storage.db));
  return { service, db, close: () => storage.db.close() };
}

/**
 * Drive a real update through preflight, stop and checkpoint until its
 * candidate is launched and the row waits in "verifying". The caller then
 * stops the Coordinator, so the outcome of verification is decided by the
 * test rather than by the sweep.
 */
async function reachVerifying(ctx, app, { previousPolicy = true } = {}) {
  const db = ctx.db;
  if (previousPolicy)
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','stopped','owner')",
    ).run(app.instanceId);
  const created = await ctx.call(
    "POST",
    "/v1/compute-instances/" + app.instanceId + "/update",
    ctx.owner,
    { bundle_id: app.newBundle, derivation_ref: app.newDerivation },
  );
  assert.equal(created.status, 202, await created.clone().text());
  const checkpoint = await waitFor("checkpoint operation", () => {
    const row = updateRow(db, app.instanceId);
    return row?.checkpoint_operation_id ? row : null;
  });
  await completeMaintenance(ctx, checkpoint.checkpoint_operation_id);
  const verifying = await waitFor("candidate verifying", () => {
    const row = updateRow(db, app.instanceId);
    return row && row.state === "verifying" && row.to_schema_id ? row : null;
  });
  return { checkpoint, row: verifying };
}

/** Record the launched candidate as verified without a Runner receipt. */
function markCandidateVerified(db, importId) {
  db.prepare(
    "UPDATE portable_application_imports SET verification_status='verified', verified_at=datetime('now'), verification_receipt_json='{}' WHERE id=? AND verification_status='pending'",
  ).run(importId);
  assert.equal(
    db
      .prepare(
        "SELECT verification_status FROM portable_application_imports WHERE id=?",
      )
      .get(importId).verification_status,
    "verified",
  );
}

/** Commit, with SQL, the switch another process may have made before dying. */
function commitSwitchWithSql(db, app, row) {
  db.prepare(
    "UPDATE portable_application_imports SET active=0, updated_at=datetime('now') WHERE id=?",
  ).run(OLD_IMPORT);
  db.prepare(
    "UPDATE portable_application_imports SET active=1, adopted_at=datetime('now'), updated_at=datetime('now') WHERE id=?",
  ).run(row.to_import_id);
  db.prepare(
    "UPDATE compute_instances SET current_schema_id=? WHERE id=?",
  ).run(row.to_schema_id, app.instanceId);
  db.prepare(
    "UPDATE instance_derivation_adoptions SET status='adopted', finished_at=datetime('now') WHERE id=?",
  ).run(row.adoption_id);
}

function activeImportIds(db, instanceId) {
  return db
    .prepare(
      "SELECT id FROM portable_application_imports WHERE instance_id=? AND active=1 ORDER BY id",
    )
    .all(instanceId)
    .map((value) => value.id);
}

/** Forget a lease a stopped process left behind (what expiry would do). */
function clearAdvanceClaim(db, instanceId) {
  db.prepare(
    "UPDATE selfhost_app_updates SET advancer=NULL, advancing_until=NULL WHERE instance_id=? AND state NOT IN ('completed','failed')",
  ).run(instanceId);
}

function restoreOperations(db, instanceId) {
  return db
    .prepare(
      "SELECT COUNT(*) AS n FROM instance_state_volume_operations WHERE compute_instance_id=? AND kind='restore'",
    )
    .get(instanceId).n;
}

test(
  "exactly one advancer performs each step of one update",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    const reached = await reachVerifying(ctx, app);
    await ctx.stop();
    const db = ctx.db;
    clearAdvanceClaim(db, app.instanceId);
    markCandidateVerified(db, reached.row.to_import_id);
    const { service, db: updateDb, close } = await inProcessUpdate(t, ctx);
    const updateId = reached.row.id;

    // Another advancer holds the row, so a stale snapshot cannot take a step.
    const staleView = await service.readAppUpdate(updateDb, app.instanceId);
    assert.equal(staleView.state, "verifying");
    db.prepare(
      "UPDATE selfhost_app_updates SET advancer='stale-advancer', advancing_until=? WHERE id=?",
    ).run(new Date(Date.now() + 60_000).toISOString(), updateId);

    // Count every claim of the row that actually took it: the claim UPDATE
    // fires the trigger only when its WHERE matched (the injected stale holder
    // above is named so its lease write does not count).
    db.exec(
      "CREATE TABLE IF NOT EXISTS test_update_claims (n INTEGER NOT NULL);" +
        "INSERT INTO test_update_claims VALUES (0);" +
        "CREATE TRIGGER IF NOT EXISTS test_update_claim_tally AFTER UPDATE OF advancer ON selfhost_app_updates WHEN NEW.advancer LIKE 'apadv_%' BEGIN UPDATE test_update_claims SET n = n + 1; END;",
    );
    await Promise.all([
      service.advanceAppUpdate(updateDb, {}, updateId),
      service.advanceAppUpdate(updateDb, {}, updateId),
    ]);
    let row = updateRow(db, app.instanceId);
    assert.equal(row.state, "verifying");
    assert.equal(row.failure_code, null);
    assert.equal(db.prepare("SELECT n FROM test_update_claims").get().n, 0);
    assert.equal(restoreOperations(db, app.instanceId), 0);
    assert.deepEqual(activeImportIds(db, app.instanceId), [OLD_IMPORT]);

    // The claim lapses. Both advancers race for the one switch step; only one
    // may take it, so the update advances exactly once and completes.
    db.prepare(
      "UPDATE selfhost_app_updates SET advancer=NULL, advancing_until=NULL WHERE id=?",
    ).run(updateId);
    await Promise.all([
      service.advanceAppUpdate(updateDb, {}, updateId),
      service.advanceAppUpdate(updateDb, {}, updateId),
    ]);
    row = updateRow(db, app.instanceId);
    assert.equal(row.state, "completed", JSON.stringify(row));
    assert.equal(row.failure_code, null);
    assert.equal(db.prepare("SELECT n FROM test_update_claims").get().n, 1);
    assert.deepEqual(activeImportIds(db, app.instanceId), [row.to_import_id]);
    assert.equal(
      db
        .prepare("SELECT active FROM portable_application_imports WHERE id=?")
        .get(OLD_IMPORT).active,
      0,
    );
    assert.equal(
      db
        .prepare("SELECT current_schema_id FROM compute_instances WHERE id=?")
        .get(app.instanceId).current_schema_id,
      row.to_schema_id,
    );
    assert.equal(
      db
        .prepare("SELECT status FROM instance_derivation_adoptions WHERE id=?")
        .get(row.adoption_id).status,
      "adopted",
    );
    assert.equal(restoreOperations(db, app.instanceId), 0);
    assert.equal(
      db
        .prepare(
          "SELECT mode FROM instance_runtime_policies WHERE compute_instance_id=?",
        )
        .get(app.instanceId).mode,
      "always_on",
    );

    // The stale advancer still cannot claim the state that is gone, and a
    // further call repeats no step.
    assert.equal(
      await service.claimAppUpdate(updateDb, updateId, staleView.state),
      null,
    );
    const again = await service.advanceAppUpdate(updateDb, {}, updateId);
    assert.equal(again.state, "completed");
    assert.equal(db.prepare("SELECT n FROM test_update_claims").get().n, 1);
    close();
  },
);

test(
  "a switch that is already in effect finishes instead of rolling back",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    // The new version renamed itself, but somebody renamed the App here.
    const app = seedApp(ctx, { newTitle: "Mail 2" });
    const reached = await reachVerifying(ctx, app);
    await ctx.stop();
    const db = ctx.db;
    db.prepare("UPDATE computes SET display_name='My Mail' WHERE id=?").run(
      app.computeId,
    );
    clearAdvanceClaim(db, app.instanceId);
    markCandidateVerified(db, reached.row.to_import_id);
    // Another process committed the switch, then died before the completion
    // write. The candidate is the active import: that is success, not a
    // reason to restore the checkpoint.
    commitSwitchWithSql(db, app, reached.row);
    const { service, db: updateDb, close } = await inProcessUpdate(t, ctx);
    await service.advanceAppUpdate(updateDb, {}, reached.row.id);
    const row = updateRow(db, app.instanceId);
    assert.equal(row.state, "completed", JSON.stringify(row));
    assert.equal(row.failure_code, null);
    assert.deepEqual(activeImportIds(db, app.instanceId), [row.to_import_id]);
    assert.equal(
      db
        .prepare("SELECT active FROM portable_application_imports WHERE id=?")
        .get(OLD_IMPORT).active,
      0,
    );
    assert.equal(restoreOperations(db, app.instanceId), 0);
    assert.equal(
      db
        .prepare("SELECT status FROM instance_derivation_adoptions WHERE id=?")
        .get(row.adoption_id).status,
      "adopted",
    );
    assert.equal(
      db
        .prepare(
          "SELECT mode FROM instance_runtime_policies WHERE compute_instance_id=?",
        )
        .get(app.instanceId).mode,
      "always_on",
    );
    // The name somebody gave the App wins over the new version's title.
    assert.equal(
      db
        .prepare("SELECT display_name FROM computes WHERE id=?")
        .get(app.computeId).display_name,
      "My Mail",
    );
    close();
  },
);

test(
  "a switch the Instance guard blocks leaves nothing half-switched and rolls back",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    const reached = await reachVerifying(ctx, app);
    const db = ctx.db;
    // Something else moved the Instance's schema behind the update, so the
    // last compare-and-set of the switch must miss.
    db.prepare(
      "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES ('csch_foreign','cmp_app','revision-foreign','materialization-foreign')",
    ).run();
    db.prepare(
      "UPDATE compute_instances SET current_schema_id='csch_foreign' WHERE id=?",
    ).run(app.instanceId);
    const candidate = await verifyCandidate(ctx, reached.row.to_import_id);
    const rolling = await waitFor("rollback started", () => {
      const row = updateRow(db, app.instanceId);
      return row?.state === "rolling_back" && row.restore_operation_id
        ? row
        : null;
    });
    // All or nothing: the import flips and the Instance pointer are untouched.
    assert.deepEqual(activeImportIds(db, app.instanceId), [OLD_IMPORT]);
    assert.equal(
      db
        .prepare("SELECT active FROM portable_application_imports WHERE id=?")
        .get(reached.row.to_import_id).active,
      0,
    );
    assert.equal(
      db
        .prepare("SELECT current_schema_id FROM compute_instances WHERE id=?")
        .get(app.instanceId).current_schema_id,
      "csch_foreign",
    );
    // Nothing was switched, so the checkpoint is restored and the update ends
    // with the switch failure.
    db.prepare("UPDATE runs SET status='stopped' WHERE id=?").run(
      candidate.run_id,
    );
    db.prepare(
      "UPDATE runner_leases SET status='stopped', stopped_at=datetime('now') WHERE id=?",
    ).run(candidate.lease_id);
    db.prepare(
      "UPDATE instance_state_slots SET active_writer_run_id=NULL WHERE id='slot_app'",
    ).run();
    await completeMaintenance(ctx, rolling.restore_operation_id);
    await waitFor("restore hold released", () => {
      const current = db
        .prepare(
          "SELECT recovery_hold_status FROM instance_state_volume_operations WHERE id=?",
        )
        .get(rolling.restore_operation_id);
      return current.recovery_hold_status === "released" ? current : null;
    });
    const failed = await waitFor("update failed", () => {
      const current = updateRow(db, app.instanceId);
      return current && current.state === "failed" ? current : null;
    });
    assert.equal(failed.failure_code, "switch_failed");
    const restore = db
      .prepare("SELECT * FROM instance_state_volume_operations WHERE id=?")
      .get(rolling.restore_operation_id);
    assert.equal(
      restore.target_revision_id,
      "rev_" + reached.checkpoint.checkpoint_operation_id,
    );
    assert.deepEqual(activeImportIds(db, app.instanceId), [OLD_IMPORT]);
  },
);

test(
  "a rollback after the candidate became active restores nothing",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx);
    const reached = await reachVerifying(ctx, app);
    await ctx.stop();
    const db = ctx.db;
    clearAdvanceClaim(db, app.instanceId);
    // The switch is in effect but the candidate is recorded failed: the
    // contradiction that must not restore the checkpoint over new data.
    db.prepare(
      "UPDATE portable_application_imports SET verification_status='failed', verified_at=datetime('now'), verification_receipt_json='{}' WHERE id=?",
    ).run(reached.row.to_import_id);
    commitSwitchWithSql(db, app, reached.row);
    const { service, db: updateDb, close } = await inProcessUpdate(t, ctx);
    const volumeOperationsBefore = db
      .prepare(
        "SELECT COUNT(*) AS n FROM instance_state_volume_operations WHERE compute_instance_id=?",
      )
      .get(app.instanceId).n;
    await service.advanceAppUpdate(updateDb, {}, reached.row.id);
    const row = updateRow(db, app.instanceId);
    assert.equal(row.state, "failed", JSON.stringify(row));
    assert.equal(row.failure_code, "switched_inconsistent");
    assert.equal(restoreOperations(db, app.instanceId), 0);
    assert.equal(
      db
        .prepare(
          "SELECT COUNT(*) AS n FROM instance_state_volume_operations WHERE compute_instance_id=?",
        )
        .get(app.instanceId).n,
      volumeOperationsBefore,
    );
    // The data and the program stay as the switch left them.
    assert.deepEqual(activeImportIds(db, app.instanceId), [row.to_import_id]);
    assert.equal(
      db
        .prepare("SELECT current_schema_id FROM compute_instances WHERE id=?")
        .get(app.instanceId).current_schema_id,
      row.to_schema_id,
    );
    close();
  },
);

test(
  "an in-place update admits the Runner-realized OpenID Provider Binding without a value",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    // The new version declares the Binding; the owner supplies nothing for it.
    const app = seedApp(ctx, {
      newBindings: [
        {
          id: "oidc_issuer",
          protocol: "ato.oidc-issuer@1",
          required: true,
          environment: "ATO_BINDING_OIDC_ISSUER",
        },
      ],
    });
    const post = (body) =>
      ctx.call(
        "POST",
        "/v1/compute-instances/" + app.instanceId + "/update",
        ctx.owner,
        body,
      );
    // A value typed for a Binding the Runner realizes is refused before any
    // update row is written.
    const refused = await post({
      bundle_id: app.newBundle,
      derivation_ref: app.newDerivation,
      bindings: { oidc_issuer: "https://attacker.example.invalid" },
    });
    assert.equal(refused.status, 422, await refused.clone().text());
    assert.equal(
      (await refused.json()).error,
      "oidc_issuer_binding_is_runner_managed",
    );
    assert.equal(updateRow(ctx.db, app.instanceId), undefined);
    // Without a value the preflight accepts the update: the Binding needs no
    // importer input at all.
    const accepted = await post({
      bundle_id: app.newBundle,
      derivation_ref: app.newDerivation,
    });
    assert.equal(accepted.status, 202, await accepted.clone().text());
    assert.ok(updateRow(ctx.db, app.instanceId), "the update was recorded");
  },
);

test(
  "an existing installation gains the advance columns and the switch guard",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    await ctx.stop();
    const service = await updateServiceBundle();
    const db = ctx.db;
    // An installation that predates the single-flight claim knows neither
    // columns nor the guard table; starting the new version adds both.
    db.exec(
      "ALTER TABLE selfhost_app_updates DROP COLUMN advancer;" +
        "ALTER TABLE selfhost_app_updates DROP COLUMN advancing_until;" +
        "ALTER TABLE selfhost_app_updates DROP COLUMN path;" +
        "ALTER TABLE selfhost_app_updates DROP COLUMN replaced_services_json;" +
        "ALTER TABLE selfhost_app_updates DROP COLUMN stopped_services_json;" +
        "ALTER TABLE selfhost_app_updates DROP COLUMN service_replacement_id;" +
        "ALTER TABLE selfhost_app_updates DROP COLUMN reverse_replacement_id;" +
        "DROP TABLE IF EXISTS selfhost_service_replacements;" +
        "DROP TABLE IF EXISTS selfhost_app_update_cas_guard;",
    );
    const storage = service.openStorage(ctx.env.ATO_DATA_DIR);
    try {
      const columns = storage.db
        .prepare("PRAGMA table_info(selfhost_app_updates)")
        .all()
        .map((column) => column.name);
      assert.ok(columns.includes("advancer"), JSON.stringify(columns));
      assert.ok(columns.includes("advancing_until"), JSON.stringify(columns));
      assert.ok(columns.includes("path"), JSON.stringify(columns));
      assert.ok(columns.includes("replaced_services_json"), JSON.stringify(columns));
      assert.ok(columns.includes("stopped_services_json"), JSON.stringify(columns));
      assert.ok(columns.includes("service_replacement_id"), JSON.stringify(columns));
      assert.ok(columns.includes("reverse_replacement_id"), JSON.stringify(columns));
      assert.ok(
        storage.db
          .prepare(
            "SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='selfhost_app_update_cas_guard'",
          )
          .get(),
      );
      assert.ok(
        storage.db
          .prepare(
            "SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='selfhost_service_replacements'",
          )
          .get(),
      );
    } finally {
      storage.db.close();
    }
  },
);

test(
  "the host CLI uploads a bundle the validator can make ready",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const cliBytes = capsuleBytes();
    const cliDigest = digestOf(cliBytes);
    const uploaded = ctx.cliWithInput(
      cliBytes,
      "upload-bundle",
      "owner@example.invalid",
    );
    assert.equal(uploaded.status, 0, uploaded.stderr);
    assert.equal(uploaded.stdout.trim().split("\n").length, 1);
    const printed = JSON.parse(uploaded.stdout);
    assert.equal(printed.transport_digest, cliDigest);
    assert.equal(printed.validation_status, "validating");
    assert.match(printed.bundle_id, /^bnd_/);
    const row = ctx.db
      .prepare("SELECT * FROM capsule_bundles WHERE id=?")
      .get(printed.bundle_id);
    assert.equal(row.owner_user_id, ctx.ownerId);
    assert.equal(row.size_bytes, cliBytes.length);
    assert.equal(row.validation_status, "validating");
    assert.equal(row.format_version, 4);
    assert.equal(row.profile, "ato.portable-application/2");
    assert.equal(
      row.storage_key,
      "capsule-bundles/quarantine/" + printed.bundle_id + ".capsule",
    );
    assert.equal(
      ctx.db
        .prepare(
          "SELECT status FROM capsule_bundle_validation_jobs WHERE bundle_id=?",
        )
        .get(printed.bundle_id).status,
      "queued",
    );

    // The validator stub answers the queue the CLI filled, and reads the bytes
    // back from the same quarantine location the HTTP route writes.
    assert.deepEqual(
      await validateQueuedBundles(ctx, new Map([[cliDigest, cliBytes]])),
      [printed.bundle_id],
    );
    const shown = ctx.cli("show-bundle", printed.bundle_id);
    assert.equal(shown.status, 0, shown.stderr);
    assert.deepEqual(JSON.parse(shown.stdout), {
      bundle_id: printed.bundle_id,
      owner_email: "owner@example.invalid",
      validation_status: "ready",
      rejection_code: null,
      derivation_refs: [hash("2")],
    });

    // Identical bytes are the same bundle for the same person: no second row.
    const again = ctx.cliWithInput(
      cliBytes,
      "upload-bundle",
      "owner@example.invalid",
    );
    assert.equal(again.status, 0, again.stderr);
    const againJson = JSON.parse(again.stdout);
    assert.equal(againJson.bundle_id, printed.bundle_id);
    assert.equal(againJson.validation_status, "ready");
    assert.equal(
      ctx.db.prepare("SELECT COUNT(*) AS n FROM capsule_bundles").get().n,
      1,
    );

    // The HTTP prepare + content lane reaches the same state through the same
    // queue: the CLI is another entrance, not a second implementation.
    const httpBytes = capsuleBytes();
    const httpDigest = digestOf(httpBytes);
    const prepared = await ctx.call(
      "POST",
      "/v1/capsule-bundles/prepare",
      ctx.owner,
      {
        transport_digest: httpDigest,
        size_bytes: httpBytes.length,
        format_version: 4,
        profile: "ato.portable-application/2",
      },
    );
    assert.equal(prepared.status, 201, await prepared.clone().text());
    const preparation = await prepared.json();
    const content = await fetch(
      ctx.origin + "/v1/capsule-bundles/" + preparation.bundle_id + "/content",
      {
        method: "PUT",
        headers: {
          cookie: ctx.owner.cookie,
          origin: ctx.owner.origin,
          "content-type": "application/vnd.ato.capsule",
          connection: "close",
        },
        body: httpBytes,
      },
    );
    assert.equal(content.status, 200, await content.clone().text());
    await validateQueuedBundles(ctx, new Map([[httpDigest, httpBytes]]));
    const states = ctx.db
      .prepare(
        "SELECT id, validation_status, format_version, profile, rejection_code, derivation_refs_json FROM capsule_bundles WHERE id IN (?,?) ORDER BY id",
      )
      .all(printed.bundle_id, preparation.bundle_id);
    assert.equal(states.length, 2);
    for (const bundle of states) {
      assert.equal(bundle.validation_status, "ready");
      assert.equal(bundle.format_version, 4);
      assert.equal(bundle.profile, "ato.portable-application/2");
      assert.equal(bundle.rejection_code, null);
      assert.deepEqual(JSON.parse(bundle.derivation_refs_json), [hash("2")]);
    }

    // Refusals name the problem on one line and never quarantine anything.
    const unknownEmail = ctx.cliWithInput(
      capsuleBytes(),
      "upload-bundle",
      "nobody@example.invalid",
    );
    assert.notEqual(unknownEmail.status, 0);
    assertOneLineRefusal(unknownEmail.stderr);
    assert.match(unknownEmail.stderr, /No user has the email address/);
    const emptyInput = ctx.cliWithInput(
      "",
      "upload-bundle",
      "owner@example.invalid",
    );
    assert.notEqual(emptyInput.status, 0);
    assertOneLineRefusal(emptyInput.stderr);
    assert.match(emptyInput.stderr, /empty/i);
    const malformedHeader = ctx.cliWithInput(
      "this is not a capsule bundle",
      "upload-bundle",
      "owner@example.invalid",
    );
    assert.notEqual(malformedHeader.status, 0);
    assertOneLineRefusal(malformedHeader.stderr);
    assert.match(malformedHeader.stderr, /header/i);
    assert.equal(
      ctx.db.prepare("SELECT COUNT(*) AS n FROM capsule_bundles").get().n,
      2,
    );
  },
);

test(
  "the host CLI supplies a new secret Binding to an update",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedApp(ctx, {
      oldBindings: [secretBinding("app_secret", "ATO_BINDING_APP_SECRET")],
      newBindings: [
        secretBinding("app_secret", "ATO_BINDING_APP_SECRET"),
        secretBinding("webmail_broker", "ATO_BINDING_WEBMAIL_BROKER"),
      ],
    });
    const db = ctx.db;
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','stopped','owner')",
    ).run(app.instanceId);
    const secret = "cli-supplied-webmail-broker-value";
    const bindingInput = JSON.stringify({ webmail_broker: secret });
    const recorded = () =>
      db
        .prepare(
          "SELECT COUNT(*) AS n FROM selfhost_app_updates WHERE instance_id=?",
        )
        .get(app.instanceId).n;

    // Every malformed document is refused before the update is recorded.
    const malformedInputs = [
      "{",
      "[]",
      JSON.stringify({ webmail_broker: 7 }),
      JSON.stringify(
        Object.fromEntries(
          Array.from({ length: 65 }, (_, index) => [
            "binding_" + index,
            "value",
          ]),
        ),
      ),
      JSON.stringify({ webmail_broker: "x".repeat(64 * 1024 + 1) }),
    ];
    for (const malformed of malformedInputs) {
      const refused = ctx.cliWithInput(
        malformed,
        "update-app",
        app.instanceId,
        app.newBundle,
        "--bindings-stdin",
      );
      assert.notEqual(refused.status, 0, malformed.slice(0, 40));
    assertOneLineRefusal(refused.stderr);
      assert.equal(recorded(), 0, malformed.slice(0, 40));
    }

    // Without the flag the values on stdin are not part of the request: the
    // update is refused for the missing Binding exactly as it was before the
    // flag, even when a caller pipes a document in.
    const withoutFlag = ctx.cliWithInput(
      bindingInput,
      "update-app",
      app.instanceId,
      app.newBundle,
      "--derivation",
      app.newDerivation,
    );
    assert.notEqual(withoutFlag.status, 0);
    assert.match(withoutFlag.stderr, /portable_binding_required/);
    assert.equal(recorded(), 0);

    // With the flag it starts, and the value only lives in the sealed config.
    const started = ctx.cliWithInput(
      bindingInput,
      "update-app",
      app.instanceId,
      app.newBundle,
      "--derivation",
      app.newDerivation,
      "--bindings-stdin",
    );
    assert.equal(started.status, 0, started.stderr);
    assert.ok(!started.stdout.includes(secret), started.stdout);
    assert.ok(!started.stderr.includes(secret), started.stderr);
    const update = db
      .prepare(
        "SELECT * FROM selfhost_app_updates WHERE instance_id=? ORDER BY created_at DESC LIMIT 1",
      )
      .get(app.instanceId);
    assert.ok(update, "the update was recorded");
    assert.notEqual(update.state, "failed", update.state);
    assert.deepEqual(
      openBindings(ctx.secret, update.binding_config_encrypted, {
        instanceId: app.instanceId,
        parentRoot: app.newContract,
      }),
      { app_secret: "carried-app_secret", webmail_broker: secret },
    );
    // The preparing step copies that sealed config verbatim into the candidate
    // import, so this is the Binding configuration the new version launches
    // with - the same observable the HTTP update tests read.
    const checkpoint = await waitFor("checkpoint operation", () => {
      const current = updateRow(db, app.instanceId);
      return current?.checkpoint_operation_id ? current : null;
    });
    await completeMaintenance(ctx, checkpoint.checkpoint_operation_id);
    const prepared = await waitFor("candidate import id", () => {
      const current = updateRow(db, app.instanceId);
      return current?.to_import_id ? current : null;
    });
    const candidate = db
      .prepare(
        "SELECT binding_config_encrypted FROM portable_application_imports WHERE id=?",
      )
      .get(prepared.to_import_id);
    assert.deepEqual(
      openBindings(ctx.secret, candidate.binding_config_encrypted, {
        instanceId: app.instanceId,
        parentRoot: app.newContract,
      }),
      { app_secret: "carried-app_secret", webmail_broker: secret },
    );
  },
);

// ─── Service replacement (zero-downtime updates, sections 2 and 2a) ────────
//
// The Mail app is an OCI service group: 'mail' holds the state volume and
// 'webmail' is stateless. Replacing only 'webmail' must keep the live Run,
// its volume, its runtime policy and its execution authorization exactly as
// they were.

const GROUP_OLD_BUNDLE = ID("bnd_", "P");
const GROUP_NEW_BUNDLE = ID("bnd_", "Q");
const GROUP_OLD_IMPORT = ID("pai_", "P");
const GROUP_LIVE_RUN = "run_group_live";
const GROUP_LIVE_LEASE = "lease_group_live";
const GROUP_VOLUME_REF = "svol_" + "01K" + "0".repeat(22) + "C";
const GROUP_IMAGE_MAIL = "example.invalid/stalwart@" + hash("a");
const GROUP_IMAGE_MAIL_NEW = "example.invalid/stalwart@" + hash("e");
const GROUP_IMAGE_WEBMAIL_OLD = "example.invalid/missive@" + hash("b");
const GROUP_IMAGE_WEBMAIL_NEW = "example.invalid/missive@" + hash("c");

/** The capability the self-hosted Coordinator requires for the service path. */
const SERVICE_REPLACEMENT_CAPABILITY = "run=ato.service-replacement@1";
const GROUP_RUNNER_CAPABILITIES = [
  "execution_abi=oci",
  "runtime_feature=explicit_runner_assignment_v1",
  "runtime_feature=explicit_state_volume_maintenance_v1",
  "runtime_feature=runner_persistent_volume_v1",
  "runtime_feature=runner_volume_single_oci_v1",
  "runtime_feature=oci_service_group_v1",
];

/** The two services of the test Mail app. */
function groupServices({
  mailImage = GROUP_IMAGE_MAIL,
  webmailImage = GROUP_IMAGE_WEBMAIL_OLD,
  webmailBindings = [],
} = {}) {
  return [
    {
      name: "mail",
      image: mailImage,
      argv: ["/app/stalwart"],
      ports: [{ id: "app.http", guest_port: 8000, exposure: "surface" }],
      state: ["app_data"],
      bindings: [],
    },
    {
      name: "webmail",
      image: webmailImage,
      argv: ["/app/missive"],
      ports: [{ id: "webmail.http", guest_port: 8080, exposure: "internal" }],
      state: [],
      bindings: webmailBindings,
    },
  ];
}

/** One portable OCI service-group report. */
function groupReportFor({
  derivation,
  contract,
  bundle,
  application = hash("e"),
  services,
  bindings = [],
  workspaceDigest = hash("b"),
}) {
  return {
    format_version: 4,
    profile: "ato.portable-application/2",
    bundle_sha256: bundle,
    root_contract_ref: contract,
    application_ref: application,
    derivation_refs: [derivation],
    requirement_ids: ["app"],
    required_bindings: bindings,
    title: "Mail",
    surface: { id: "app", port: "app.http", path: "/" },
    routes: [
      {
        derivation_ref: derivation,
        realization: "oci_service_group",
        runtimes: { "oci.platform": "linux/amd64" },
        argv: [],
        cwd: "",
        env: {},
        port: "app.http",
        guest_port: null,
        // The one state attachment the group mounts; each service names it in
        // its own state list.
        state: {
          state_key: "app_data",
          protocol: "ato.state.filesystem@1",
          mount_target: "/data",
          access: "read_write",
        },
        services: services.map((service) => ({
          name: service.name,
          runtimes: {
            "oci.platform": "linux/amd64",
            "oci.image": service.image,
            "oci.memory_bytes": "268435456",
            "oci.cpu_limit_millis": "500",
            "oci.pids_limit": "64",
          },
          argv: service.argv,
          cwd: "",
          env: {},
          ports: service.ports,
          state: service.state,
          bindings: service.bindings,
        })),
      },
    ],
    workspace: {
      tree_ref: hash("f"),
      artifact_digest: workspaceDigest,
      file_count: 1,
      total_size: 10,
    },
    object_count: 2,
    decoded_size: 20,
    validation: { status: "valid" },
  };
}

/** The v3 launch spec the live Run is running: the state is a Runner volume. */
function liveGroupLaunchSpec({
  report,
  liveRunId,
  instanceId,
  computeId,
  schemaId,
}) {
  const route = report.routes[0];
  const services = route.services.map((service) => {
    const endpoints = service.ports.map((port) => ({
      name: port.id,
      protocol: port.exposure === "surface" ? "http" : "tcp",
      guest_port: port.guest_port,
      exposure: port.exposure,
    }));
    const surface = endpoints.find(
      (endpoint) => endpoint.exposure === "surface",
    );
    const serviceImage = service.runtimes["oci.image"];
    return {
      name: service.name,
      image_digest_ref: serviceImage.split("@").at(-1),
      image_reference: serviceImage,
      argv: service.argv,
      working_dir: "/app",
      workspace_mount_path: "/app",
      resource_limits: {
        memory_bytes: 268435456,
        cpu_limit_millis: 500,
        pids_limit: 64,
      },
      public_env: [],
      secret_grants: service.bindings.flatMap((bindingId) => {
        const binding = report.required_bindings.find(
          (candidate) => candidate.id === bindingId,
        );
        return binding
          ? [
              {
                name: binding.environment,
                grant_ref: "portable-binding:" + bindingId,
              },
            ]
          : [];
      }),
      state_keys: service.state,
      endpoints,
      readiness: surface
        ? {
            kind: "http",
            endpoint_name: surface.name,
            path: report.surface.path,
            timeout_ms: 60000,
          }
        : {
            kind: "tcp",
            endpoint_name: endpoints[0].name,
            timeout_ms: 60000,
          },
    };
  });
  const totals = services.reduce(
    (sum, service) => ({
      memory_bytes:
        sum.memory_bytes + service.resource_limits.memory_bytes,
      cpu_limit_millis:
        sum.cpu_limit_millis + service.resource_limits.cpu_limit_millis,
      pids_limit: sum.pids_limit + service.resource_limits.pids_limit,
    }),
    { memory_bytes: 0, cpu_limit_millis: 0, pids_limit: 0 },
  );
  return {
    protocol: "ato.runtime-launch-spec.v3",
    context: {
      run_id: liveRunId,
      compute_schema_id: schemaId,
      compute_id: computeId,
      compute_instance_id: instanceId,
    },
    workspace: {
      materialization_ref: report.workspace.artifact_digest,
      cwd_relative: "",
    },
    realization: {
      kind: "oci_service_group",
      platform: "linux/amd64",
      services,
      total_limits: totals,
    },
    state_attachments: [
      {
        state_key: "app_data",
        mount_target: "/data",
        access: "read_write",
        writer_fence: 0,
        backing: {
          kind: "runner_volume",
          volume_ref: GROUP_VOLUME_REF,
          capacity_bytes: 1048576,
          initialize_from_revision_ref: null,
        },
      },
    ],
    lifecycle: {
      graceful_shutdown_ms: 10000,
      force_kill_after_ms: 15000,
    },
  };
}

function setRunnerCapabilities(ctx, capabilities) {
  ctx.db
    .prepare("UPDATE runner_devices SET capabilities_json=? WHERE id=?")
    .run(JSON.stringify(capabilities), ctx.runnerId);
}

/** Seed the Mail service group, optionally with its live Run and lease. */
function seedServiceGroupApp(
  ctx,
  {
    oldServices = groupServices(),
    newServices = groupServices({ webmailImage: GROUP_IMAGE_WEBMAIL_NEW }),
    oldBindings = [],
    newBindings = [],
    oldWorkspaceDigest = hash("b"),
    newWorkspaceDigest = oldWorkspaceDigest,
    liveWorkspaceRef = oldWorkspaceDigest,
    liveRun = true,
    serviceReplacementCapability = true,
  } = {},
) {
  const { db, ownerId, runnerId } = ctx;
  const instanceId = "cinst_group";
  const computeId = "cmp_group";
  const schemaId = "csch_group_old";
  const oldDerivation = hash("5");
  const newDerivation = hash("6");
  const oldContract = hash("7");
  const newContract = hash("8");
  const oldReport = groupReportFor({
    derivation: oldDerivation,
    contract: oldContract,
    bundle: hash("9"),
    application: hash("a"),
    services: oldServices,
    bindings: oldBindings,
    workspaceDigest: oldWorkspaceDigest,
  });
  const newReport = groupReportFor({
    derivation: newDerivation,
    contract: newContract,
    bundle: hash("d"),
    application: hash("c"),
    services: newServices,
    bindings: newBindings,
    workspaceDigest: newWorkspaceDigest,
  });
  db.exec("BEGIN");
  db.prepare(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES (?,?,'local_upload','Mail')",
  ).run(computeId, ownerId);
  db.prepare(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES (?,?,?,?)",
  ).run(schemaId, computeId, "revision", "materialization");
  db.prepare(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES (?,?,?,?,'mail-group')",
  ).run(instanceId, ownerId, computeId, schemaId);
  const insertBundle = db.prepare(
    "INSERT INTO capsule_bundles(id,owner_user_id,transport_digest,size_bytes,storage_key,validation_status,format_version,profile,root_contract_ref,application_ref,derivation_refs_json,validator_report_json,validated_at,object_count,decoded_size,upload_expires_at) VALUES (?,?,?,1,?1 || '/content','ready',4,'ato.portable-application/2',?,?,?,?,datetime('now'),1,1,datetime('now','+1 hour'))",
  );
  insertBundle.run(
    GROUP_OLD_BUNDLE,
    ownerId,
    oldReport.bundle_sha256,
    oldReport.root_contract_ref,
    oldReport.application_ref,
    JSON.stringify(oldReport.derivation_refs),
    JSON.stringify(oldReport),
  );
  insertBundle.run(
    GROUP_NEW_BUNDLE,
    ownerId,
    newReport.bundle_sha256,
    newReport.root_contract_ref,
    newReport.application_ref,
    JSON.stringify(newReport.derivation_refs),
    JSON.stringify(newReport),
  );
  const oldValues = Object.fromEntries(
    oldBindings.map((binding) => [binding.id, "carried-" + binding.id]),
  );
  const encrypted =
    oldBindings.length > 0
      ? sealBindings(ctx.secret, oldValues, {
          instanceId,
          parentRoot: oldContract,
        })
      : null;
  db.prepare(
    "INSERT INTO portable_application_imports(id,owner_user_id,bundle_id,instance_id,materialization_id,bundle_sha256,root_contract_ref,application_ref,selected_derivation_ref,placement_json,session_kind,active,binding_config_encrypted,verification_status,verified_at,verification_receipt_json,run_id,lease_id,workspace_materialization_ref) VALUES (?,?,?,?,?,?,?,?,?,?,'durable',1,?, 'verified', datetime('now'), '{}', ?, ?, ?)",
  ).run(
    GROUP_OLD_IMPORT,
    ownerId,
    GROUP_OLD_BUNDLE,
    instanceId,
    "mat_group_old",
    oldReport.bundle_sha256,
    oldReport.root_contract_ref,
    oldReport.application_ref,
    oldDerivation,
    JSON.stringify({ kind: "user_runner", runner_id: runnerId }),
    encrypted,
    liveRun ? GROUP_LIVE_RUN : null,
    liveRun ? GROUP_LIVE_LEASE : null,
    liveWorkspaceRef,
  );
  db.prepare(
    "INSERT INTO instance_state_slots(id,compute_instance_id,state_key,writer_epoch,storage_mode) VALUES ('slot_group',?,'app_data',0,'runner_volume')",
  ).run(instanceId);
  db.prepare(
    "INSERT INTO instance_state_volumes(volume_ref,state_slot_id,runner_id,status,capacity_bytes) VALUES (?, 'slot_group',?,'ready',1048576)",
  ).run(GROUP_VOLUME_REF, runnerId);
  db.prepare(
    "INSERT INTO compute_instance_members(instance_id,user_id,role) VALUES (?,?,'owner')",
  ).run(instanceId, ownerId);
  if (liveRun) {
    const launchSpec = liveGroupLaunchSpec({
      report: oldReport,
      liveRunId: GROUP_LIVE_RUN,
      instanceId,
      computeId,
      schemaId,
    });
    const command = {
      kind: "runtime_launch",
      run_id: GROUP_LIVE_RUN,
      compute_instance_id: instanceId,
      launch_spec_digest: hash("d"),
      launch_spec: launchSpec,
    };
    db.prepare(
      "INSERT INTO runs(id,placement,status) VALUES (?, 'external-runner', 'ready')",
    ).run(GROUP_LIVE_RUN);
    db.prepare(
      "INSERT INTO compute_instance_runs(run_id,compute_instance_id,compute_schema_id,lease_id,launch_spec_digest,workspace_ref) VALUES (?,?,?,?,?,?)",
    ).run(
      GROUP_LIVE_RUN,
      instanceId,
      schemaId,
      GROUP_LIVE_LEASE,
      hash("d"),
      oldReport.workspace.artifact_digest,
    );
    db.prepare(
      "INSERT INTO runner_leases(id,run_id,runner_id,status,command_json,claimed_at) VALUES (?,?,?,'ready',?,datetime('now'))",
    ).run(
      GROUP_LIVE_LEASE,
      GROUP_LIVE_RUN,
      runnerId,
      JSON.stringify(command),
    );
    db.prepare(
      "INSERT INTO run_execution_authorizations(run_id,lease_id,compute_instance_id,policy_generation,authorization_generation,status,expires_at,renewed_at) VALUES (?,?,?,1,1,'active',datetime('now','+1 hour'),datetime('now'))",
    ).run(GROUP_LIVE_RUN, GROUP_LIVE_LEASE, instanceId);
  }
  db.exec("COMMIT");
  setRunnerCapabilities(ctx, [
    ...GROUP_RUNNER_CAPABILITIES,
    ...(serviceReplacementCapability ? [SERVICE_REPLACEMENT_CAPABILITY] : []),
  ]);
  return {
    instanceId,
    computeId,
    schemaId,
    oldBundle: GROUP_OLD_BUNDLE,
    newBundle: GROUP_NEW_BUNDLE,
    newDerivation,
    oldDerivation,
    newContract,
    oldContract,
    volumeRef: GROUP_VOLUME_REF,
    liveRunId: GROUP_LIVE_RUN,
    liveLeaseId: GROUP_LIVE_LEASE,
    newReport,
    oldReport,
    oldMailImage: oldServices[0].image,
    newWebmailImage: newServices[1].image,
  };
}

async function readRunnerControl(ctx, leaseId) {
  const response = await ctx.call(
    "GET",
    "/v1/runner-leases/" + encodeURIComponent(leaseId) + "/control",
    ctx.bearer,
  );
  assert.equal(response.status, 200, await response.clone().text());
  return response.json();
}

async function waitForAsync(description, predicate, timeout = 25000) {
  const until = Date.now() + timeout;
  while (Date.now() < until) {
    const value = await predicate();
    if (value) return value;
    await sleep(100);
  }
  throw new Error("timed out waiting for " + description);
}

async function waitForServiceReplacement(ctx, leaseId) {
  return waitForAsync("service replacement directive", async () => {
    const body = await readRunnerControl(ctx, leaseId);
    return body.service_replacement ?? null;
  });
}

async function reportServiceReplacement(ctx, leaseId, replacementId, report) {
  return ctx.call(
    "POST",
    "/v1/runner-leases/" +
      encodeURIComponent(leaseId) +
      "/service-replacements/" +
      encodeURIComponent(replacementId),
    ctx.bearer,
    report,
  );
}

function serviceReplacementRow(db, updateId, direction) {
  return db
    .prepare(
      "SELECT * FROM selfhost_service_replacements WHERE update_id=? AND direction=? ORDER BY created_at DESC LIMIT 1",
    )
    .get(updateId, direction);
}

function volumeOperationTotal(db, instanceId) {
  return db
    .prepare(
      "SELECT COUNT(*) AS n FROM instance_state_volume_operations WHERE compute_instance_id=?",
    )
    .get(instanceId).n;
}

async function startGroupUpdate(ctx, app, body = {}) {
  return ctx.call(
    "POST",
    "/v1/compute-instances/" + app.instanceId + "/update",
    ctx.owner,
    {
      bundle_id: app.newBundle,
      derivation_ref: app.newDerivation,
      ...body,
    },
  );
}

test(
  "a stateless service change replaces only it and keeps the live Run and its policy",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedServiceGroupApp(ctx);
    const db = ctx.db;
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','running','owner')",
    ).run(app.instanceId);
    const policyBefore = db
      .prepare("SELECT * FROM instance_runtime_policies WHERE compute_instance_id=?")
      .get(app.instanceId);
    const authorizationBefore = db
      .prepare(
        "SELECT * FROM run_execution_authorizations WHERE run_id=? AND status='active'",
      )
      .get(app.liveRunId);
    assert.ok(authorizationBefore, "the live Run has an execution authorization");
    const runsBefore = db.prepare("SELECT COUNT(*) AS n FROM runs").get().n;
    const leasesBefore = db
      .prepare("SELECT COUNT(*) AS n FROM runner_leases")
      .get().n;

    const started = await startGroupUpdate(ctx, app);
    assert.equal(started.status, 202, await started.clone().text());
    const startedJson = await started.json();
    assert.equal(startedJson.update.path, "services");
    assert.deepEqual(startedJson.update.stopped_services, ["webmail"]);
    assert.deepEqual(startedJson.update.replaced_services, ["webmail"]);
    // Nothing was stopped, checkpointed or launched.
    assert.equal(volumeOperationTotal(db, app.instanceId), 0);
    assert.equal(
      db.prepare("SELECT status FROM runs WHERE id=?").get(app.liveRunId).status,
      "ready",
    );
    // The Runner polls the same directive until it reports, and it is the full
    // new launch spec for the SAME Run.
    const directive = await waitForServiceReplacement(ctx, app.liveLeaseId);
    assert.deepEqual(directive.services, ["webmail"]);
    const spec = directive.launch_spec;
    assert.equal(spec.protocol, "ato.runtime-launch-spec.v3");
    assert.equal(spec.context.run_id, app.liveRunId);
    assert.equal(spec.context.compute_instance_id, app.instanceId);
    const specServices = spec.realization.services;
    assert.deepEqual(
      specServices.map((service) => service.name),
      ["mail", "webmail"],
    );
    assert.equal(
      specServices.find((service) => service.name === "mail").image_reference,
      app.oldMailImage,
    );
    assert.equal(
      specServices.find((service) => service.name === "webmail")
        .image_reference,
      app.newWebmailImage,
    );
    assert.deepEqual(
      spec.state_attachments.map((attachment) => attachment.state_key),
      ["app_data"],
    );
    assert.equal(
      spec.state_attachments[0].backing.volume_ref,
      app.volumeRef,
    );
    const again = await readRunnerControl(ctx, app.liveLeaseId);
    assert.equal(
      again.service_replacement.replacement_id,
      directive.replacement_id,
    );

    // A report for another lease, or for an unknown replacement, is refused.
    const wrongLease = await reportServiceReplacement(
      ctx,
      "lease_somewhere_else",
      directive.replacement_id,
      {
        status: "completed",
        services: [{ name: "webmail", container_id: "webmail_new" }],
        error: null,
      },
    );
    assert.equal(wrongLease.status, 404);
    const unknown = await reportServiceReplacement(
      ctx,
      app.liveLeaseId,
      "srep_unknown",
      {
        status: "completed",
        services: [{ name: "webmail", container_id: "webmail_new" }],
        error: null,
      },
    );
    assert.equal(unknown.status, 404);

    const completedReport = {
      status: "completed",
      services: [{ name: "webmail", container_id: "webmail_new" }],
      error: null,
    };
    const reported = await reportServiceReplacement(
      ctx,
      app.liveLeaseId,
      directive.replacement_id,
      completedReport,
    );
    assert.equal(reported.status, 200, await reported.clone().text());
    const repeated = await reportServiceReplacement(
      ctx,
      app.liveLeaseId,
      directive.replacement_id,
      completedReport,
    );
    assert.equal(repeated.status, 200);
    assert.equal((await repeated.json()).idempotent, true);
    const conflicting = await reportServiceReplacement(
      ctx,
      app.liveLeaseId,
      directive.replacement_id,
      {
        status: "failed",
        services: [{ name: "webmail", container_id: "webmail_new" }],
        error: { code: "replacement_failed", message: "boom" },
      },
    );
    assert.equal(conflicting.status, 409);

    // The candidate Contract is verified against the same live Run, then the
    // Instance is switched to the candidate import.
    const prepared = await waitFor("candidate import", () => {
      const row = updateRow(db, app.instanceId);
      return row?.to_import_id ? row : null;
    });
    await verifyCandidate(ctx, prepared.to_import_id, {
      realization: "oci_service_group",
    });
    const finished = await waitFor("update completed", () => {
      const row = updateRow(db, app.instanceId);
      return row && ["completed", "failed"].includes(row.state) ? row : null;
    });
    assert.equal(finished.state, "completed", JSON.stringify(finished));
    assert.equal(finished.path, "services");
    assert.equal(finished.failure_code, null);
    assert.deepEqual(
      JSON.parse(finished.replaced_services_json),
      ["webmail"],
    );
    const active = db
      .prepare(
        "SELECT * FROM portable_application_imports WHERE instance_id=? AND active=1",
      )
      .all(app.instanceId);
    assert.equal(active.length, 1);
    assert.equal(active[0].id, finished.to_import_id);
    assert.equal(active[0].bundle_id, app.newBundle);
    assert.equal(active[0].run_id, app.liveRunId);
    assert.equal(active[0].lease_id, app.liveLeaseId);
    assert.equal(
      db
        .prepare("SELECT current_schema_id FROM compute_instances WHERE id=?")
        .get(app.instanceId).current_schema_id,
      finished.to_schema_id,
    );
    // The live Run kept serving: nothing stopped it and no checkpoint ran.
    assert.equal(
      db.prepare("SELECT status FROM runs WHERE id=?").get(app.liveRunId).status,
      "ready",
    );
    const liveLease = db
      .prepare("SELECT status,stop_requested_at FROM runner_leases WHERE id=?")
      .get(app.liveLeaseId);
    assert.equal(liveLease.status, "ready");
    assert.equal(liveLease.stop_requested_at, null);
    assert.equal(volumeOperationTotal(db, app.instanceId), 0);
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM runs").get().n,
      runsBefore,
    );
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM runner_leases").get().n,
      leasesBefore,
    );
    // Runtime policy and execution authorization are untouched.
    assert.deepEqual(
      db
        .prepare("SELECT * FROM instance_runtime_policies WHERE compute_instance_id=?")
        .get(app.instanceId),
      policyBefore,
    );
    assert.deepEqual(
      db
        .prepare(
          "SELECT * FROM run_execution_authorizations WHERE run_id=? AND status='active'",
        )
        .get(app.liveRunId),
      authorizationBefore,
    );
    // No directive once the replacement is reported.
    const finalControl = await readRunnerControl(ctx, app.liveLeaseId);
    assert.equal(finalControl.service_replacement, undefined);
    // The host CLI reports the recorded path and the services it replaced.
    const shown = ctx.cli("show-app-update", app.instanceId);
    assert.equal(shown.status, 0, shown.stderr);
    const shownJson = JSON.parse(shown.stdout);
    assert.equal(shownJson.update.path, "services");
    assert.deepEqual(shownJson.update.stopped_services, ["webmail"]);
  },
);

test(
  "a failed service replacement the Runner rolled back fails without a reverse",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedServiceGroupApp(ctx);
    const db = ctx.db;
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','running','owner')",
    ).run(app.instanceId);
    const policyBefore = db
      .prepare("SELECT * FROM instance_runtime_policies WHERE compute_instance_id=?")
      .get(app.instanceId);
    const authorizationBefore = db
      .prepare(
        "SELECT * FROM run_execution_authorizations WHERE run_id=? AND status='active'",
      )
      .get(app.liveRunId);
    const started = await startGroupUpdate(ctx, app);
    assert.equal(started.status, 202, await started.clone().text());
    const directive = await waitForServiceReplacement(ctx, app.liveLeaseId);
    const reported = await reportServiceReplacement(
      ctx,
      app.liveLeaseId,
      directive.replacement_id,
      {
        status: "failed",
        services: [{ name: "webmail", container_id: "webmail_broken" }],
        error: {
          code: "replacement_failed",
          message: "the new definition did not become ready",
        },
      },
    );
    assert.equal(reported.status, 200, await reported.clone().text());
    const failed = await waitFor("update failed", () => {
      const row = updateRow(db, app.instanceId);
      return row && row.state === "failed" ? row : null;
    });
    assert.equal(failed.failure_code, "service_replacement_failed");
    assert.equal(failed.path, "services");
    assert.deepEqual(JSON.parse(failed.replaced_services_json), ["webmail"]);
    // Only the forward directive exists. The Runner already restarted the old
    // definitions, so no reverse replacement is recorded and it is never handed
    // the same old definitions a second time.
    assert.equal(serviceReplacementRow(db, failed.id, "reverse"), undefined);
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM selfhost_service_replacements").get()
        .n,
      1,
    );
    assert.equal(
      (await readRunnerControl(ctx, app.liveLeaseId)).service_replacement,
      undefined,
    );
    // The live Run was never stopped or checkpointed.
    assert.equal(volumeOperationTotal(db, app.instanceId), 0);
    // The Instance keeps its old import and its policy.
    assert.equal(
      db
        .prepare(
          "SELECT id FROM portable_application_imports WHERE instance_id=? AND active=1",
        )
        .get(app.instanceId).id,
      GROUP_OLD_IMPORT,
    );
    assert.deepEqual(
      db
        .prepare("SELECT * FROM instance_runtime_policies WHERE compute_instance_id=?")
        .get(app.instanceId),
      policyBefore,
    );
    assert.deepEqual(
      db
        .prepare(
          "SELECT * FROM run_execution_authorizations WHERE run_id=? AND status='active'",
        )
        .get(app.liveRunId),
      authorizationBefore,
    );
    assert.equal(
      db.prepare("SELECT status FROM runs WHERE id=?").get(app.liveRunId).status,
      "ready",
    );
  },
);

test(
  "a failed service replacement whose Runner rollback failed is reversed",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedServiceGroupApp(ctx);
    const db = ctx.db;
    const started = await startGroupUpdate(ctx, app);
    assert.equal(started.status, 202, await started.clone().text());
    const directive = await waitForServiceReplacement(ctx, app.liveLeaseId);
    const reported = await reportServiceReplacement(
      ctx,
      app.liveLeaseId,
      directive.replacement_id,
      {
        status: "failed",
        services: [{ name: "webmail", container_id: "webmail_broken" }],
        error: {
          code: "replacement_rollback_failed",
          message:
            "the new definition did not become ready and the old one could not be restarted",
        },
      },
    );
    assert.equal(reported.status, 200, await reported.clone().text());
    // The error code names the Runner's own failed rollback, so the old
    // definitions are not back: the Coordinator asks for them with a reverse.
    const reverting = await waitFor("reverse replacement", () => {
      const row = updateRow(db, app.instanceId);
      return row && row.state === "reverting" ? row : null;
    });
    const reverse = serviceReplacementRow(db, reverting.id, "reverse");
    assert.ok(reverse, "the reverse directive was recorded");
    assert.deepEqual(JSON.parse(reverse.services_json), ["webmail"]);
    const reverseSpec = JSON.parse(reverse.launch_spec_json);
    assert.equal(reverseSpec.context.run_id, app.liveRunId);
    assert.equal(
      reverseSpec.realization.services.find(
        (service) => service.name === "webmail",
      ).image_reference,
      GROUP_IMAGE_WEBMAIL_OLD,
    );
    // The Runner receives the reverse directive on its control poll.
    const reverseDirective = await waitForServiceReplacement(
      ctx,
      app.liveLeaseId,
    );
    assert.equal(reverseDirective.replacement_id, reverse.id);
    assert.deepEqual(reverseDirective.services, ["webmail"]);
    // The live Run was never stopped and nothing was checkpointed.
    assert.equal(volumeOperationTotal(db, app.instanceId), 0);
    assert.equal(
      db.prepare("SELECT status FROM runs WHERE id=?").get(app.liveRunId).status,
      "ready",
    );
    const restored = await reportServiceReplacement(
      ctx,
      app.liveLeaseId,
      reverse.id,
      {
        status: "completed",
        services: [{ name: "webmail", container_id: "webmail_old" }],
        error: null,
      },
    );
    assert.equal(restored.status, 200, await restored.clone().text());
    const failed = await waitFor("update failed", () => {
      const row = updateRow(db, app.instanceId);
      return row && row.state === "failed" ? row : null;
    });
    assert.equal(failed.failure_code, "service_replacement_failed");
    assert.equal(
      serviceReplacementRow(db, failed.id, "reverse").status,
      "completed",
    );
    assert.equal(
      db
        .prepare(
          "SELECT id FROM portable_application_imports WHERE instance_id=? AND active=1",
        )
        .get(app.instanceId).id,
      GROUP_OLD_IMPORT,
    );
  },
);

test(
  "a service replacement that never reports is reversed past its deadline",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedServiceGroupApp(ctx);
    const db = ctx.db;
    const started = await startGroupUpdate(ctx, app);
    assert.equal(started.status, 202, await started.clone().text());
    const directive = await waitForServiceReplacement(ctx, app.liveLeaseId);
    // The Runner never reports: once the directive's deadline passes without a
    // report, the Coordinator asks it to put the old definitions back.
    db.prepare(
      "UPDATE selfhost_service_replacements SET deadline_at=? WHERE id=?",
    ).run(new Date(Date.now() - 1000).toISOString(), directive.replacement_id);
    const reverting = await waitFor("reverse replacement", () => {
      const row = updateRow(db, app.instanceId);
      return row && row.state === "reverting" ? row : null;
    });
    const reverse = serviceReplacementRow(db, reverting.id, "reverse");
    assert.ok(reverse, "the reverse directive was recorded");
    assert.deepEqual(JSON.parse(reverse.services_json), ["webmail"]);
    const reverseSpec = JSON.parse(reverse.launch_spec_json);
    assert.equal(reverseSpec.context.run_id, app.liveRunId);
    assert.equal(
      reverseSpec.realization.services.find(
        (service) => service.name === "webmail",
      ).image_reference,
      GROUP_IMAGE_WEBMAIL_OLD,
    );
    // The Runner applies the reverse replacement and reports it.
    const restored = await reportServiceReplacement(
      ctx,
      app.liveLeaseId,
      reverse.id,
      {
        status: "completed",
        services: [{ name: "webmail", container_id: "webmail_old" }],
        error: null,
      },
    );
    assert.equal(restored.status, 200, await restored.clone().text());
    const failed = await waitFor("update failed", () => {
      const row = updateRow(db, app.instanceId);
      return row && row.state === "failed" ? row : null;
    });
    assert.equal(failed.failure_code, "service_replacement_timeout");
    assert.equal(
      serviceReplacementRow(db, failed.id, "reverse").status,
      "completed",
    );
    assert.equal(
      db
        .prepare(
          "SELECT id FROM portable_application_imports WHERE instance_id=? AND active=1",
        )
        .get(app.instanceId).id,
      GROUP_OLD_IMPORT,
    );
    assert.equal(volumeOperationTotal(db, app.instanceId), 0);
    assert.equal(
      db.prepare("SELECT status FROM runs WHERE id=?").get(app.liveRunId).status,
      "ready",
    );
  },
);

test(
  "a verification failure after a replacement puts the old services back",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedServiceGroupApp(ctx);
    const db = ctx.db;
    const started = await startGroupUpdate(ctx, app);
    assert.equal(started.status, 202, await started.clone().text());
    const directive = await waitForServiceReplacement(ctx, app.liveLeaseId);
    const completed = await reportServiceReplacement(
      ctx,
      app.liveLeaseId,
      directive.replacement_id,
      {
        status: "completed",
        services: [{ name: "webmail", container_id: "webmail_new" }],
        error: null,
      },
    );
    assert.equal(completed.status, 200, await completed.clone().text());
    const prepared = await waitFor("candidate import", () => {
      const row = updateRow(db, app.instanceId);
      return row?.to_import_id && row.state === "verifying" ? row : null;
    });
    await verifyCandidate(ctx, prepared.to_import_id, {
      satisfied: false,
      realization: "oci_service_group",
    });
    // The Coordinator asks the Runner for the old definitions before failing.
    const reverting = await waitFor("reverse replacement", () => {
      const row = updateRow(db, app.instanceId);
      return row && row.state === "reverting" ? row : null;
    });
    const reverse = serviceReplacementRow(db, reverting.id, "reverse");
    assert.ok(reverse, "the reverse directive was recorded");
    const reverseDirective = await waitForServiceReplacement(
      ctx,
      app.liveLeaseId,
    );
    assert.equal(reverseDirective.replacement_id, reverse.id);
    const restored = await reportServiceReplacement(
      ctx,
      app.liveLeaseId,
      reverse.id,
      {
        status: "completed",
        services: [{ name: "webmail", container_id: "webmail_old" }],
        error: null,
      },
    );
    assert.equal(restored.status, 200, await restored.clone().text());
    const failed = await waitFor("update failed", () => {
      const row = updateRow(db, app.instanceId);
      return row && row.state === "failed" ? row : null;
    });
    assert.equal(failed.failure_code, "verification_failed");
    assert.equal(failed.path, "services");
    assert.equal(
      serviceReplacementRow(db, failed.id, "reverse").status,
      "completed",
    );
    assert.equal(
      db
        .prepare(
          "SELECT id FROM portable_application_imports WHERE instance_id=? AND active=1",
        )
        .get(app.instanceId).id,
      GROUP_OLD_IMPORT,
    );
    assert.equal(volumeOperationTotal(db, app.instanceId), 0);
  },
);

test(
  "a stateful service change is refused without allow-stateful-stop and runs the full path with it",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedServiceGroupApp(ctx, {
      liveRun: false,
      newServices: groupServices({ mailImage: GROUP_IMAGE_MAIL_NEW }),
    });
    const db = ctx.db;
    db.prepare(
      "INSERT INTO instance_runtime_policies(compute_instance_id,mode,desired_state,updated_by) VALUES (?,'always_on','stopped','owner')",
    ).run(app.instanceId);
    const refused = await startGroupUpdate(ctx, app);
    assert.equal(refused.status, 409, await refused.clone().text());
    const refusedJson = await refused.json();
    assert.equal(refusedJson.error, "stateful_service_stop_not_allowed");
    assert.deepEqual(refusedJson.detail.services, ["mail"]);
    assert.equal(updateRow(db, app.instanceId), undefined);
    // The host CLI names the services on one line.
    const refusedCli = ctx.cli(
      "update-app",
      app.instanceId,
      app.newBundle,
      "--derivation",
      app.newDerivation,
    );
    assert.notEqual(refusedCli.status, 0);
    assertOneLineRefusal(refusedCli.stderr);
    assert.match(refusedCli.stderr, /stateful_service_stop_not_allowed/);
    assert.match(refusedCli.stderr, /mail/);
    assert.match(refusedCli.stderr, /--allow-stateful-stop/);
    assert.equal(updateRow(db, app.instanceId), undefined);

    const accepted = await startGroupUpdate(ctx, app, {
      allow_stateful_stop: true,
    });
    assert.equal(accepted.status, 202, await accepted.clone().text());
    const acceptedJson = await accepted.json();
    assert.equal(acceptedJson.update.path, "run");
    assert.deepEqual(acceptedJson.update.stopped_services, [
      "mail",
      "webmail",
    ]);
    assert.deepEqual(acceptedJson.update.replaced_services, []);
    // The full path runs exactly as before: stop, checkpoint, launch, verify.
    const checkpoint = await waitFor("checkpoint operation", () => {
      const row = updateRow(db, app.instanceId);
      return row?.checkpoint_operation_id ? row : null;
    });
    await completeMaintenance(ctx, checkpoint.checkpoint_operation_id);
    const candidate = await waitFor("candidate import", () => {
      const row = updateRow(db, app.instanceId);
      return row?.to_import_id ? row : null;
    });
    await verifyCandidate(ctx, candidate.to_import_id, {
      realization: "oci_service_group",
    });
    const finished = await waitFor("update completed", () => {
      const row = updateRow(db, app.instanceId);
      return row && ["completed", "failed"].includes(row.state) ? row : null;
    });
    assert.equal(finished.state, "completed", JSON.stringify(finished));
    assert.equal(finished.path, "run");
    assert.notEqual(finished.checkpoint_operation_id, null);
    assert.equal(
      db
        .prepare("SELECT COUNT(*) AS n FROM selfhost_service_replacements")
        .get().n,
      0,
    );
    assert.equal(
      db
        .prepare(
          "SELECT id FROM portable_application_imports WHERE instance_id=? AND active=1",
        )
        .get(app.instanceId).id,
      finished.to_import_id,
    );
    const policy = db
      .prepare(
        "SELECT mode,desired_state FROM instance_runtime_policies WHERE compute_instance_id=?",
      )
      .get(app.instanceId);
    assert.equal(policy.mode, "always_on");
    assert.equal(policy.desired_state, "stopped");
  },
);

test(
  "a changed service that gains a secret Binding uses the full path",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedServiceGroupApp(ctx, {
      newServices: groupServices({
        webmailImage: GROUP_IMAGE_WEBMAIL_NEW,
        webmailBindings: ["webmail_broker"],
      }),
      newBindings: [
        secretBinding("webmail_broker", "ATO_BINDING_WEBMAIL_BROKER"),
      ],
    });
    const db = ctx.db;
    const started = await startGroupUpdate(ctx, app, {
      bindings: { webmail_broker: "supplied-broker" },
      allow_stateful_stop: true,
    });
    assert.equal(started.status, 202, await started.clone().text());
    const startedJson = await started.json();
    assert.equal(startedJson.update.path, "run");
    assert.deepEqual(startedJson.update.stopped_services, [
      "mail",
      "webmail",
    ]);
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM selfhost_service_replacements").get()
        .n,
      0,
    );
    const row = updateRow(db, app.instanceId);
    assert.notEqual(row.state, "replacing");
    assert.notEqual(row.state, "completed");
  },
);

test(
  "a changed service with a different workspace digest uses the full path",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    // Only 'webmail' changes, but the candidate bundle carries a different
    // workspace. A replacement keeps the live Run's workspace mounted, so it
    // would serve stale files: the full path is the only correct one.
    const app = seedServiceGroupApp(ctx, {
      newServices: groupServices({ webmailImage: GROUP_IMAGE_WEBMAIL_NEW }),
      newWorkspaceDigest: hash("1"),
    });
    const db = ctx.db;
    const started = await startGroupUpdate(ctx, app, {
      allow_stateful_stop: true,
    });
    assert.equal(started.status, 202, await started.clone().text());
    const startedJson = await started.json();
    assert.equal(startedJson.update.path, "run");
    assert.deepEqual(startedJson.update.stopped_services, [
      "mail",
      "webmail",
    ]);
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM selfhost_service_replacements").get()
        .n,
      0,
    );
    const row = updateRow(db, app.instanceId);
    assert.equal(row.path, "run");
    assert.notEqual(row.state, "replacing");
    assert.notEqual(row.state, "completed");
  },
);

test(
  "a live import without a workspace ref uses the full path",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedServiceGroupApp(ctx, { liveWorkspaceRef: null });
    const db = ctx.db;
    assert.equal(
      db
        .prepare(
          "SELECT workspace_materialization_ref FROM portable_application_imports WHERE id=?",
        )
        .get(GROUP_OLD_IMPORT).workspace_materialization_ref,
      null,
    );
    const started = await startGroupUpdate(ctx, app, {
      allow_stateful_stop: true,
    });
    assert.equal(started.status, 202, await started.clone().text());
    const startedJson = await started.json();
    assert.equal(startedJson.update.path, "run");
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM selfhost_service_replacements").get()
        .n,
      0,
    );
  },
);

test(
  "a Runner without the replacement feature uses the full path",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedServiceGroupApp(ctx, {
      serviceReplacementCapability: false,
    });
    const started = await startGroupUpdate(ctx, app, {
      allow_stateful_stop: true,
    });
    assert.equal(started.status, 202, await started.clone().text());
    const startedJson = await started.json();
    assert.equal(startedJson.update.path, "run");
    assert.deepEqual(startedJson.update.stopped_services, [
      "mail",
      "webmail",
    ]);
    assert.equal(
      ctx.db
        .prepare("SELECT COUNT(*) AS n FROM selfhost_service_replacements")
        .get().n,
      0,
    );
    const directive = await readRunnerControl(ctx, app.liveLeaseId);
    assert.equal(directive.service_replacement, undefined);
  },
);

test(
  "the control route without a pending replacement keeps today's body",
  { timeout: 120000 },
  async (t) => {
    const ctx = await installation(t);
    const app = seedServiceGroupApp(ctx);
    const body = await readRunnerControl(ctx, app.liveLeaseId);
    assert.deepEqual(body, {
      lease_id: app.liveLeaseId,
      status: "ready",
      stop_requested: false,
      stop_requested_at: null,
      consent: null,
      session_horizon: null,
      capture: null,
    });
  },
);

