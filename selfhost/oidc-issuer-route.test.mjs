/**
 * An App's route to the Coordinator's OpenID Provider.
 *
 * A portable bundle declares a Binding of protocol `ato.oidc-issuer@1` and the
 * one service that reads it. The importer supplies no value: the Runner starts
 * a relay for the leased Run and gives that service the local address. These
 * tests drive the real Coordinator process and assert the three decisions it
 * owns: admission, placement, and the leased network authorization.
 *
 * The bundle report is seeded the way the upload/validation pipeline would
 * leave it (a ready `capsule_bundles` row carrying its validator report);
 * nothing here reimplements the Rust validator.
 */
import assert from "node:assert/strict";
import test from "node:test";

import { installation } from "./auth-harness.mjs";

const OIDC_ISSUER_PATH = "/v1/selfhost/oidc";
const IMAGE = "example.invalid/mail@sha256:" + "d".repeat(64);
const hash = (letter) => "sha256:" + letter.repeat(64);
const ID = (prefix, suffix) => prefix + "01K" + "0".repeat(22) + suffix;

const OIDC_ISSUER_BINDING = {
  id: "oidc_issuer",
  protocol: "ato.oidc-issuer@1",
  required: true,
  environment: "ATO_BINDING_OIDC_ISSUER",
};

/** One service of an OCI service group, as the validator reports it. */
function service(name, portId, exposure, bindings) {
  return {
    name,
    runtimes: {
      "oci.image": IMAGE,
      "oci.platform": "linux/amd64",
      "oci.memory_bytes": "134217728",
      "oci.cpu_limit_millis": "250",
      "oci.pids_limit": "32",
    },
    argv: ["/app/run"],
    cwd: "",
    env: {},
    ports: [{ id: portId, guest_port: 8000, exposure }],
    state: [],
    bindings,
  };
}

/** A validated portable/2 report for one OCI service group. */
function reportFor({
  derivation,
  contract,
  bundle,
  application,
  bindings = [],
}) {
  const declared = bindings.map((binding) => binding.id);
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
        port: "app.http",
        guest_port: null,
        argv: [],
        cwd: "",
        env: {},
        runtimes: { "oci.platform": "linux/amd64" },
        services: [
          // The service that lists the Binding is the one that receives the
          // environment variable; its sibling must not.
          service("web", "app.http", "surface", declared),
          service("worker", "worker.tcp", "internal", []),
        ],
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

function seedBundle(site, ownerId, id, report) {
  site.sql(
    `INSERT INTO capsule_bundles(
       id, owner_user_id, transport_digest, size_bytes, storage_key,
       validation_status, format_version, profile, root_contract_ref,
       application_ref, derivation_refs_json, validator_report_json,
       validated_at, object_count, decoded_size, upload_expires_at)
     VALUES (?, ?, ?, 1, ?1 || '/content', 'ready', 4,
             'ato.portable-application/2', ?, ?, ?, ?, datetime('now'), 1, 1,
             datetime('now', '+1 hour'))`,
    id,
    ownerId,
    report.bundle_sha256,
    report.root_contract_ref,
    report.application_ref,
    JSON.stringify(report.derivation_refs),
    JSON.stringify(report),
  );
}

/** Sign the installation owner in; the returned cookie is the session. */
async function signIn(site) {
  const response = await site.call("POST", "/api/auth/sign-in/email", {
    email: site.email,
    password: site.password,
  });
  assert.equal(response.status, 200, response.text);
  const cookie = site.sessionCookie(response);
  assert.ok(cookie, "expected a session cookie");
  return cookie;
}

/** Enrol one Connected Runner the way the real attach flow does. */
async function enrollRunner(site, cookie) {
  const attached = await site.call(
    "POST",
    "/v1/runners/attach-enrollments",
    {},
    { cookie },
  );
  assert.equal(attached.status, 201, attached.text);
  const enrolled = await site.call(
    "POST",
    "/v1/runners/enroll",
    {
      enrollment_token: attached.json.enrollment_token,
      display_name: "Route Runner",
      capabilities: [],
    },
    {},
  );
  assert.equal(enrolled.status, 201, enrolled.text);
  return enrolled.json.runner.id;
}

/** What a Runner connected to this installation advertises right now. */
function setRunnerCapabilities(site, runnerId, capabilities) {
  site.sql(
    `UPDATE runner_devices
        SET public_base_url = 'https://runner.example.invalid', max_slots = 4,
            status = 'active', os = 'linux', arch = 'amd64',
            last_seen_at = ?, supported_lease_kinds_json = '["runtime_launch"]',
            capabilities_json = ?
      WHERE id = ?`,
    new Date().toISOString(),
    JSON.stringify(capabilities),
    runnerId,
  );
}

function importApp(site, cookie, bundleId, body) {
  return site.call(
    "POST",
    "/v1/capsule-bundles/" + bundleId + "/import-app",
    body,
    { cookie },
  );
}

test(
  "an App that declares the OpenID Provider Binding is given the route in its lease",
  { timeout: 300000 },
  async (t) => {
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    await site.start();
    const cookie = await signIn(site);
    const ownerId = site.sql("SELECT id FROM user").at(0).id;
    const runnerId = await enrollRunner(site, cookie);
    // Everything a service group needs EXCEPT the relay capability: this is
    // the Runner described by "placement on a Runner without the feature".
    const baseCapabilities = [
      "execution_abi=oci",
      "runtime_feature=oci_service_group_v1",
      "runtime_feature=explicit_runner_assignment_v1",
    ];
    setRunnerCapabilities(site, runnerId, baseCapabilities);

    const withBinding = {
      derivation: hash("1"),
      contract: hash("2"),
      bundle: hash("3"),
      application: hash("4"),
      bindings: [OIDC_ISSUER_BINDING],
    };
    const withoutBinding = {
      derivation: hash("5"),
      contract: hash("6"),
      bundle: hash("7"),
      application: hash("8"),
      bindings: [],
    };
    const valueRefused = {
      derivation: hash("9"),
      contract: hash("a"),
      bundle: hash("a"),
      application: hash("c"),
      bindings: [OIDC_ISSUER_BINDING],
    };

    const unplaced = ID("bnd_", "A");
    const placed = ID("bnd_", "B");
    const plain = ID("bnd_", "C");
    const refused = ID("bnd_", "D");
    seedBundle(site, ownerId, unplaced, reportFor(withBinding));
    seedBundle(site, ownerId, placed, reportFor(withBinding));
    seedBundle(site, ownerId, plain, reportFor(withoutBinding));
    seedBundle(site, ownerId, refused, reportFor(valueRefused));

    // ── Admission: no value is required for the Binding ─────────────────────
    // (this import fails later on placement; the admission decision is what
    // the request is about, so the answer must not be a Binding refusal).
    const missingFeature = await importApp(site, cookie, unplaced, {
      derivation_ref: withBinding.derivation,
      start: true,
      placement: { kind: "user_runner", runner_id: runnerId },
    });
    assert.equal(missingFeature.status, 409, missingFeature.text);
    assert.equal(missingFeature.json.error, "runtime_not_supported");
    assert.equal(
      site.sql("SELECT COUNT(*) AS n FROM portable_application_imports").at(0)
        .n,
      0,
      "a refused placement leaves no import behind",
    );

    // ── Admission: a value supplied for it is refused with a clear code ─────
    const supplied = await importApp(site, cookie, refused, {
      derivation_ref: valueRefused.derivation,
      start: false,
      placement: { kind: "user_runner", runner_id: runnerId },
      bindings: { oidc_issuer: "https://attacker.example.invalid" },
    });
    assert.equal(supplied.status, 422, supplied.text);
    assert.equal(supplied.json.error, "oidc_issuer_binding_is_runner_managed");
    assert.equal(supplied.json.binding_id, "oidc_issuer");

    // The Runner that advertises the relay capability hosts the same route.
    setRunnerCapabilities(site, runnerId, [
      ...baseCapabilities,
      "network=ato.oidc-issuer@1",
    ]);
    const launched = await importApp(site, cookie, placed, {
      derivation_ref: withBinding.derivation,
      start: true,
      placement: { kind: "user_runner", runner_id: runnerId },
    });
    assert.equal(launched.status, 200, launched.text);
    const leaseId = launched.json.import.lease_id;
    assert.ok(leaseId, "the import launched a Run");

    // ── Lease: exactly one entry per (service, Binding), self-host issuer ───
    const lease = JSON.parse(
      site.sql("SELECT command_json FROM runner_leases WHERE id=?", leaseId).at(
        0,
      ).command_json,
    );
    const authorization = lease.network_authorization;
    assert.ok(authorization, "the lease carries a network authorization");
    assert.deepEqual(Object.keys(authorization).sort(), [
      "egress",
      "fixed_tcp",
      "oidc_issuers",
    ]);
    assert.deepEqual(authorization.egress, []);
    assert.deepEqual(authorization.fixed_tcp, []);
    assert.deepEqual(authorization.oidc_issuers, [
      {
        service_id: "web",
        binding_id: "oidc_issuer",
        environment: "ATO_BINDING_OIDC_ISSUER",
        issuer: site.origin + OIDC_ISSUER_PATH,
      },
    ]);
    // The Runner parses this object with deny_unknown_fields: send only the
    // four keys the wire contract names.
    assert.deepEqual(
      Object.keys(authorization.oidc_issuers[0]).sort(),
      ["binding_id", "environment", "issuer", "service_id"],
    );

    // ── An App without the Binding is unchanged ─────────────────────────────
    const plainLaunched = await importApp(site, cookie, plain, {
      derivation_ref: withoutBinding.derivation,
      start: true,
      placement: { kind: "user_runner", runner_id: runnerId },
    });
    assert.equal(plainLaunched.status, 200, plainLaunched.text);
    const plainLease = JSON.parse(
      site.sql(
        "SELECT command_json FROM runner_leases WHERE id=?",
        plainLaunched.json.import.lease_id,
      ).at(0).command_json,
    );
    assert.equal(
      Object.hasOwn(plainLease, "network_authorization"),
      false,
      "an App without the Binding gets no network authorization",
    );
  },
);
