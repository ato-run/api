import { lstatSync, readFileSync, unlinkSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { join, resolve } from "node:path";
import { networkTransferPlan, transferNetwork } from "./network-transfer.mjs";
import { configureNetwork } from "./network.mjs";
import { fileBucket } from "./files.mjs";
import { assertLocalOnly, authConfig, mailSettings } from "./auth-config.mjs";
import { MailError, sendMail } from "./mail.mjs";
import { identityVerifier } from "./trusted-proxy.mjs";
import {
  changeEmail,
  changePassword,
  parseEmail,
  createPairingCode,
  linkIdentity,
  listIdentities,
  readPassword,
  removePasskeys,
  unlinkIdentity,
} from "./users.mjs";
import {
  MAX_INSTRUCTIONS_BYTES,
  addAppMember,
  addOrganizationMember,
  createAccount,
  createOrganization,
  deleteAccount,
  describeApp,
  describeOrganization,
  ensureHostOwner,
  grantAdmin,
  issueRunnerEnrollment,
  issueSetupCode,
  linkAppAccount,
  listAccounts,
  listAdminEvents,
  listOrganizations,
  recordEvent,
  removeAppMember,
  removeOrganizationMember,
  requireUserByEmail,
  setAccountInstructions,
  resumeAccount,
  revokeAdmin,
  setOrganizationMemberRole,
  shareAppWithOrganization,
  suspendAccount,
  unlinkAppAccount,
  unshareAppWithOrganization,
  updateAccountProfile,
} from "./accounts.ts";
import { localDatabase, openStorage, transaction } from "./sqlite.mjs";
import { migrateSchema } from "./schema-migration.mjs";
import { DEFAULT_APP_IDENTITY } from "./app-identity";
import { APP_EMBED_MODES, DEFAULT_APP_EMBED } from "./app-embed";
import {
  configureOidcClient,
  describeOidcClient,
  disableOidcClient,
} from "./oidc";
import {
  validateAutoDomain,
  validateIdentityHeaderName,
  validateProvisionPath,
} from "../src/core/app_identity";
import {
  installAppAccountRuntime,
  listAppProvisionsForInstance,
  provisionAppAccountsForInstanceMembers,
  provisionAppAccountsForOrganizationShare,
  provisionAppAccountsForPersonApps,
  provisionAppAccountsForPersonTeams,
  provisionAppAccountsForTeamJoin,
  retryAppProvisionsForInstance,
} from "./app-accounts";
import {
  BRANDING_FIELDS,
  MAX_IMAGE_BYTES,
  clearBranding,
  describeBranding,
  readBranding,
  setBranding,
} from "./branding.mjs";
import {
  clearLibrarySources,
  readLibrarySources,
  setLibrarySources,
} from "./library-sources.mjs";
import {
  WORKSPACE_PRESETS,
  describeWorkspacePresets,
  readWorkspacePresets,
  setWorkspacePreset,
} from "./workspace-presets.mjs";
import { createCoordinatorListener } from "./listener.mjs";
import { runnerIngressOrigins } from "./runner-ingress-origins.ts";
import { selfhostSurfaces } from "./surfaces.ts";
import { installOrganizationInstanceAccess } from "../src/services/data_resources/instance_access.ts";
import { installSelfhostOrganizationOwnership } from "../src/services/data_resources/organization_ownership.ts";
import { installPortableServiceReplacement } from "../src/services/portable_service_replacement.ts";
import { revokeOrganizationMemberResourceGrants } from "../src/services/data_resources/organization_membership.ts";
import { selfhostApp, reconcileInstances, validatorApp } from "./app.ts";
import { repairRecoveredRuns } from "./recovered-runs.ts";
import { stopInstanceForUninstall } from "./library-uninstall.ts";
import { setAppRuntime } from "./library-runtime.ts";
import { dataResourceEnvironment } from "./operation-executor.ts";
import {
  advanceAppUpdate,
  readAppUpdate,
  requestAppUpdate,
} from "./app-update";
import {
  readCapsuleBundleForOperator,
  uploadCapsuleBundleForOwner,
} from "./bundle-upload";
import { importCapsuleBundleForOwner } from "./import-bundle";
import { MAX_WORKER_CAPSULE_UPLOAD_BYTES } from "../src/services/capsule_bundle";
import { createDb } from "../src/db";
import {
  listComputeInstances,
  listUninstalledComputeInstances,
  reinstallComputeInstance,
  uninstallComputeInstances,
} from "../src/services/compute_instances/instances";
import { installOrganizationSpaces } from "../src/services/compute_instances/organization_spaces";
import {
  clearPersonalAppIcon,
  storePersonalAppIcon,
} from "../src/services/compute_instances/icon_image";
import {
  grantInstanceAccess,
  instanceRoleFor,
  listInstanceMembers,
} from "../src/services/compute_instances/members";

// A self-hosted installation shares an App with an organization instead of
// giving each member an Instance membership row, so the data and operation
// paths behind the App gateway accept a current member of the organization the
// Instance is shared with. A hosted deployment never installs this policy.
installOrganizationInstanceAccess();
// A shared App's organization-owned Resource is recorded in this installation's
// own relation, while its data_resources row stays owned by the administrator
// who created it. Listings report the organization as the owner from that
// relation; a hosted deployment never installs this and reports exactly as
// before, and no access rule reads it.
installSelfhostOrganizationOwnership();
// An in-place update may replace only the changed stateless services of a live
// OCI service group instead of stopping the Run (zero-downtime updates, 2a).
// The pending replacement and the Runner's report live in this installation's
// SQLite; a hosted deployment never installs this and its Runner control body
// stays exactly what it was.
installPortableServiceReplacement();
// The Library shows the Apps an organization shares as that team's Space. A
// hosted deployment never installs this: its Library is still exactly the
// per-person membership table it always was.
installOrganizationSpaces();

process.umask(0o077);
const configuredOrigin = process.env.ATO_PUBLIC_ORIGIN ?? "";
const origin = new URL(configuredOrigin);
const defaultPort = origin.protocol === "https:" ? ":443" : ":80";
if (
  ![origin.origin, origin.origin + defaultPort].includes(configuredOrigin) ||
  !["http:", "https:"].includes(origin.protocol) ||
  (origin.protocol === "http:" &&
    !["localhost", "127.0.0.1", "[::1]"].includes(origin.hostname))
) {
  throw new Error(
    "ATO_PUBLIC_ORIGIN requires a bare HTTPS origin (HTTP only on loopback)",
  );
}
const dataDir = process.env.ATO_DATA_DIR;
if (!dataDir || resolve(dataDir) !== dataDir)
  throw new Error("ATO_DATA_DIR must be an absolute path");
const appsHost = process.env.ATO_APPS_HOST ?? `apps.${origin.hostname}`;
if (
  !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]+$/i.test(appsHost) ||
  appsHost === origin.hostname ||
  origin.hostname.endsWith("." + appsHost)
) {
  throw new Error(
    "ATO_APPS_HOST must be a separate base hostname for application URLs",
  );
}
// migrate-schema is the explicit upgrade a host runs between stopping the
// previous release and starting this one. It opens the database without the
// normal start-up hash check, verifies the installation already holds every
// object of this release's schema, backs it up, and only then re-stamps the
// release hash. Nothing below this branch migrates: the server refuses a
// database it does not recognize and says which command the host must run.
if (process.argv[2] === "migrate-schema") {
  const flags = process.argv.slice(3);
  if (flags.length > 1 || flags.some((flag) => flag !== "--dry-run")) {
    await new Promise((flush) =>
      process.stderr.write("Usage: migrate-schema [--dry-run]\n", flush),
    );
    process.exit(2);
  }
  try {
    const result = migrateSchema({
      dataDir,
      schemaSql: readFileSync(new URL("schema.sql", import.meta.url), "utf8"),
      dryRun: flags.includes("--dry-run"),
    });
    // Let a piped caller receive every line before the process exits.
    await new Promise((flush) =>
      process.stdout.write(result.lines.join("\n") + "\n", flush),
    );
    process.exit(result.exitCode);
  } catch (error) {
    const message = error instanceof Error ? error.message : "Command failed";
    await new Promise((flush) => process.stderr.write(message + "\n", flush));
    process.exit(1);
  }
}

const { db, authSecret, controlSecret } = openStorage(dataDir);
// The same D1-shaped handle the HTTP app receives, for the account service. A
// CLI command and a REST request then run exactly the same code.
const sharedDb = localDatabase(db);
// An existing installation has one administrator recorded so far; that person
// becomes the recorded host owner once. create-owner writes it on a new one.
await ensureHostOwner(sharedDb);

/**
 * The Bindings the in-place update service needs outside the HTTP listener.
 * The server builds the same values below; the CLI has no request context, so
 * it reads them from the installation itself.
 */
function updateBindings() {
  return {
    APP_ENV: "selfhost",
    DB: sharedDb,
    ARTIFACT_BUCKET: fileBucket(join(dataDir, "artifacts")),
    ASSETS_BUCKET: fileBucket(join(dataDir, "assets")),
    STATIC_ARTIFACTS: fileBucket(join(dataDir, "static")),
    PUBLIC_API_ORIGIN: origin.origin,
    PUBLIC_APP_ORIGIN: origin.origin,
    AUTH_COOKIE_PREFIX:
      origin.protocol === "https:" ? "__Host-ato" : "ato-local",
    ALLOWED_ORIGINS: origin.origin,
    TRUSTED_APP_ORIGINS: origin.origin,
    BETTER_AUTH_SECRET: authSecret,
    RUN_CONTROL_SESSION_ROOT_SECRET: controlSecret,
    APP_PROXY_BASE_HOST: appsHost,
    RUNNER_OWNER_CONTROLS_ENABLED: "true",
  };
}

/**
 * The Bindings an HTTP request is served with. A CLI command that runs a
 * route's service function outside a request uses these same values, so the
 * service sees exactly the installation the listener would have given it.
 */
function runtimeBindings() {
  return {
    ...updateBindings(),
    MANAGED_CLOUD_APP_ORIGIN: origin.origin,
    // A person's account picture is served by the hosted account route
    // unchanged (src/routes/account_profile.ts), so it needs the binding that
    // route reads. It is the same file-backed asset store the Coordinator
    // already keeps App icons and branding in; the keys are namespaced per
    // lane (profiles/…), so one store cannot collide with another lane.
    ACCOUNT_IMAGES_BUCKET: fileBucket(join(dataDir, "assets")),
    ...dataResourceEnvironment(process.env),
  };
}

// The Coordinator's own calls to an App's /__ato/ contract (account
// provisioning, app passwords) use the same bindings the HTTP listener gets,
// and dial only the Runner ingress origins this installation admits.
installAppAccountRuntime({
  env: updateBindings(),
  ingressOrigins: runnerIngressOrigins(
    process.env.ATO_RUNNER_INGRESS_ORIGIN,
    process.env.ATO_RUNNER_INGRESS_ORIGINS,
  ),
});

const UPDATE_APP_USAGE =
  "update-app INSTANCE_ID BUNDLE_ID [--derivation REF] [--bindings-stdin] [--allow-stateful-stop]";
const UPLOAD_BUNDLE_USAGE = "upload-bundle OWNER_EMAIL < BUNDLE.capsule";
const SHOW_BUNDLE_USAGE = "show-bundle BUNDLE_ID";
const IMPORT_BUNDLE_USAGE =
  "import-bundle OWNER_EMAIL BUNDLE_ID [--derivation REF] [--runner RUNNER_ID] [--bindings-stdin]";
// A portable application declares at most 64 Bindings, and one Binding value is
// the same 64 KiB portable imports accept.
const MAX_UPDATE_BINDINGS = 64;
const MAX_BINDING_VALUE_BYTES = 64 * 1024;
// Bound on the stdin document itself, so a malformed input cannot grow the
// command's memory without limit before it is refused.
const MAX_STDIN_INPUT_BYTES = 8 * 1024 * 1024;

/** Read all of stdin. A terminal is never read: a secret must not echo. */
async function readStdinBytes(limit) {
  if (process.stdin.isTTY)
    throw new Error("Pass the input through stdin, not a terminal");
  const chunks = [];
  let bytes = 0;
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
    bytes += chunk.length;
    if (bytes > limit) return Buffer.concat(chunks);
  }
  return Buffer.concat(chunks);
}

/**
 * One JSON object of new Binding values on stdin (`--bindings-stdin`).
 *
 * The just-in-time checks mirror the update service's input: one object whose
 * values are strings, at most 64 of them, each at most 64 KiB. Nothing here
 * ever prints a value, and a malformed document is refused before any change.
 */
async function readUpdateBindings() {
  const input = await readStdinBytes(MAX_STDIN_INPUT_BYTES);
  const raw = input.toString("utf8").trim();
  if (!raw) throw new Error("Bindings must be one JSON object on stdin");
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Bindings must be one JSON object of string values");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
    throw new Error("Bindings must be one JSON object of string values");
  const entries = Object.entries(parsed);
  if (entries.length > MAX_UPDATE_BINDINGS)
    throw new Error(
      "At most " + MAX_UPDATE_BINDINGS + " Binding values are accepted",
    );
  const values = {};
  for (const [id, value] of entries) {
    if (typeof value !== "string")
      throw new Error("Every Binding value must be a string");
    if (Buffer.byteLength(value, "utf8") > MAX_BINDING_VALUE_BYTES)
      throw new Error(
        "A Binding value exceeds " + MAX_BINDING_VALUE_BYTES / 1024 + " KiB",
      );
    values[id] = value;
  }
  return values;
}

const SET_BRANDING_USAGE =
  "set-branding [--name TEXT] [--title TEXT] [--accent #rrggbb] [--logo PATH|-] [--favicon PATH|-]";
const CLEAR_BRANDING_USAGE =
  "clear-branding [--name] [--title] [--accent] [--logo] [--favicon]";
const SET_LIBRARY_SOURCES_USAGE =
  "set-library-sources < SOURCES.json (one JSON array of add sources)";
const SHOW_LIBRARY_SOURCES_USAGE = "show-library-sources";
const CLEAR_LIBRARY_SOURCES_USAGE = "clear-library-sources";
const SET_WORKSPACE_PRESET_USAGE =
  "set-workspace-preset mail <INSTANCE_ID|none>";
const SHOW_WORKSPACE_PRESETS_USAGE = "show-workspace-presets";
// Eight link entries of at most a few hundred bytes each; the bound is there
// so a malformed document cannot grow the command's memory without limit.
const MAX_LIBRARY_SOURCES_INPUT_BYTES = 16 * 1024;
/** The value flags of the branding commands and the field each one sets. */
const BRANDING_OPTIONS = {
  "--name": "display_name",
  "--title": "page_title",
  "--accent": "accent_color",
  "--logo": "logo",
  "--favicon": "favicon",
};

/** The `--option value` pairs of one command; anything else is refused. */
function brandingOptions(args) {
  const options = new Map();
  for (let index = 0; index < args.length; index += 2) {
    const flag = args[index];
    if (!Object.hasOwn(BRANDING_OPTIONS, flag))
      throw new Error(`Unknown option ${flag}\nUsage: ${SET_BRANDING_USAGE}`);
    if (options.has(flag))
      throw new Error(`Repeated option ${flag}\nUsage: ${SET_BRANDING_USAGE}`);
    const value = args[index + 1];
    if (value === undefined)
      throw new Error(
        `Missing value after ${flag}\nUsage: ${SET_BRANDING_USAGE}`,
      );
    options.set(flag, value);
  }
  return options;
}

/** The fields clear-branding clears; no flag means every one of them. */
function brandingClearFields(args) {
  if (!args.length) return BRANDING_FIELDS;
  const fields = [];
  for (const flag of args) {
    const field = Object.hasOwn(BRANDING_OPTIONS, flag)
      ? BRANDING_OPTIONS[flag]
      : undefined;
    if (!field)
      throw new Error(`Unknown option ${flag}\nUsage: ${CLEAR_BRANDING_USAGE}`);
    if (fields.includes(field))
      throw new Error(`Repeated option ${flag}\nUsage: ${CLEAR_BRANDING_USAGE}`);
    fields.push(field);
  }
  return fields;
}

// ── The owner's Library, tidied by the host administrator ──────────────────
//
// These commands act for the OWNER (the Instance's `owner_user_id`, the
// Compute's `owner_user_id`), never as some second administrator identity: the
// Library is one person's, and the host is only saving them the sign-in. The
// work itself is the same service code the PWA reaches over HTTP — the CLI is
// another entrance, not another implementation.

const LIBRARY_COMMAND_USAGE = {
  "list-apps": "list-apps",
  "uninstall-app":
    "uninstall-app INSTANCE_ID\n  Uninstalling stops the App's Run; its data is kept.",
  "reinstall-app": "reinstall-app INSTANCE_ID",
  "set-app-runtime":
    "set-app-runtime INSTANCE_ID always_on|on_demand\n  always_on keeps the App running: its current Run is stopped and started again so it carries an execution authorization. on_demand starts it when it is opened.",
  "set-app-icon": "set-app-icon COMPUTE_ID (--icon PATH | --icon -)",
  "clear-app-icon": "clear-app-icon COMPUTE_ID",
};

function libraryUsage(command) {
  return "Usage: " + LIBRARY_COMMAND_USAGE[command];
}

/** The database handle the shared services expect, over the one local writer. */
function sharedDatabase(db) {
  return createDb(localDatabase(db));
}

/** The one Instance a Library command acts on. */
function libraryInstance(db, instanceId) {
  const instance = db
    .prepare(
      "SELECT id, owner_user_id, status, library_removed_at FROM compute_instances WHERE id=?",
    )
    .get(instanceId);
  if (!instance) throw new Error("No Instance " + instanceId);
  if (instance.status !== "active")
    throw new Error(
      "Instance " + instanceId + " is " + instance.status + ", not active",
    );
  return instance;
}

/** The person whose icon this App's picture belongs to. */
function computeOwner(db, computeId) {
  const compute = db
    .prepare("SELECT owner_user_id FROM computes WHERE id=?")
    .get(computeId);
  if (!compute) throw new Error("No App " + computeId);
  if (!compute.owner_user_id)
    throw new Error("App " + computeId + " has no owner to set an icon for");
  return compute.owner_user_id;
}

// The normalized-icon lane explains its own refusals; the legacy GIF lane only
// carries a code, so the CLI says what it means.
const ICON_REFUSALS = {
  icon_empty: "Icon is empty.",
  icon_too_large: "Icon must be 256 KiB or smaller.",
  icon_type_unsupported: "Icon must be a PNG, WebP or GIF image.",
};

/** Image bytes from a file, or from stdin for `-`. */
async function readImageSource(source, label) {
  if (source !== "-") {
    try {
      return readFileSync(source);
    } catch {
      throw new Error(`Cannot read the ${label} image at ${source}`);
    }
  }
  if (process.stdin.isTTY)
    throw new Error("Pass the image through stdin, not a terminal");
  // Read as a stream: `docker exec -i` hands over a non-blocking pipe, on
  // which a synchronous read of fd 0 fails with EAGAIN. One byte over the
  // limit is enough for the validation to refuse an oversized image.
  const chunks = [];
  let bytes = 0;
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
    bytes += chunk.length;
    if (bytes > MAX_IMAGE_BYTES) break;
  }
  return Buffer.concat(chunks);
}

// ── Identity delivery to apps that accept a verified account ──────────────
//
// The host administrator decides, per Instance, whether Ato's app gateway
// adds the viewer's app account to every request it forwards, and under which
// header names. An account is either linked here or derived from the person's
// verified address, as the administrator chooses.

const APP_IDENTITY_COMMAND_USAGE = {
  "show-app-identity": "show-app-identity INSTANCE_ID",
  "set-app-identity":
    "set-app-identity INSTANCE_ID --mode none|headers [--account-header NAME] [--email-header NAME | --no-email-header] [--auto-account none|email|email_local] [--auto-domain DOMAIN | --no-auto-domain] [--provision-path /__ato/PATH | --no-provision-path]",
  "link-app-account":
    "link-app-account INSTANCE_ID --user EMAIL --account NAME",
  "unlink-app-account": "unlink-app-account INSTANCE_ID --user EMAIL",
};

const APP_IDENTITY_OPTIONS = {
  "show-app-identity": { values: [], switches: [] },
  "set-app-identity": {
    values: [
      "--mode",
      "--account-header",
      "--email-header",
      "--auto-account",
      "--auto-domain",
      "--provision-path",
    ],
    switches: [
      "--no-email-header",
      "--no-auto-domain",
      "--no-provision-path",
    ],
  },
  "link-app-account": { values: ["--user", "--account"], switches: [] },
  "unlink-app-account": { values: ["--user"], switches: [] },
};

const APP_IDENTITY_MODES = ["none", "headers"];
const APP_AUTO_ACCOUNTS = ["none", "email", "email_local"];

/** One usage line, kept on one line so a refusal is one line of stderr. */
function appIdentityUsage(command) {
  return "Usage: " + APP_IDENTITY_COMMAND_USAGE[command];
}

/** The Instance the command acts on, whichever state it is in. */
function appIdentityInstance(db, instanceId) {
  const instance = db
    .prepare("SELECT id FROM compute_instances WHERE id=?")
    .get(instanceId);
  if (!instance) throw new Error("No Instance " + instanceId);
  return instance;
}

/** The `--option value` pairs of one command; `--no-email-header` is a switch. */
function appIdentityOptions({
  command,
  args,
  valueFlags,
  switchFlags,
  usage = appIdentityUsage(command),
}) {
  const options = new Map();
  for (let index = 0; index < args.length; index++) {
    const flag = args[index];
    if (switchFlags.includes(flag)) {
      if (options.has(flag))
        throw new Error("Repeated option " + flag + ". " + usage);
      options.set(flag, true);
      continue;
    }
    if (!valueFlags.includes(flag))
      throw new Error("Unknown option " + flag + ". " + usage);
    if (options.has(flag))
      throw new Error("Repeated option " + flag + ". " + usage);
    const value = args[index + 1];
    if (value === undefined)
      throw new Error("Missing value after " + flag + ". " + usage);
    options.set(flag, value);
    index += 1;
  }
  return options;
}

/** The stored settings, or null when the Instance has no row. */
function appIdentityRow(db, instanceId) {
  return (
    db
      .prepare(
        "SELECT mode, account_header, email_header, auto_account, provision_path, auto_domain FROM selfhost_app_identity WHERE instance_id=?",
      )
      .get(instanceId) ?? null
  );
}

/** What `show-app-identity` prints; the defaults stand in for a missing row. */
function describeAppIdentity(db, instanceId) {
  const row = appIdentityRow(db, instanceId);
  const accounts = db
    .prepare(
      `SELECT u.email AS email, a.account, a.source, a.created_at
        FROM selfhost_app_accounts a JOIN user u ON u.id=a.user_id
        WHERE a.instance_id=? ORDER BY a.created_at, u.email`,
    )
    .all(instanceId);
  return {
    instance_id: instanceId,
    mode: row ? row.mode : DEFAULT_APP_IDENTITY.mode,
    account_header: row
      ? row.account_header
      : DEFAULT_APP_IDENTITY.accountHeader,
    // A row stores NULL for "no email header"; a missing row keeps the default.
    email_header: row ? row.email_header : DEFAULT_APP_IDENTITY.emailHeader,
    auto_account: row ? row.auto_account : DEFAULT_APP_IDENTITY.autoAccount,
    provision_path: row ? row.provision_path : DEFAULT_APP_IDENTITY.provisionPath,
    auto_domain: row ? row.auto_domain : DEFAULT_APP_IDENTITY.autoDomain,
    accounts,
  };
}

// ── Embedding the App in the workspace, per Instance ──────────────────────
//
// The workspace opens an App in a tab's iframe. By default the App's own
// framing headers decide: an App that refuses to be framed is shown as a
// refusal in the tab. The administrator may instead allow this installation's
// own management origin to frame it, which is the only way an App that sends
// X-Frame-Options can appear in the tab.

const APP_EMBED_COMMAND_USAGE = {
  "show-app-embed": "show-app-embed INSTANCE_ID",
  "set-app-embed": "set-app-embed INSTANCE_ID app|allow",
};

/** One usage line, kept on one line so a refusal is one line of stderr. */
function appEmbedUsage(command) {
  return "Usage: " + APP_EMBED_COMMAND_USAGE[command];
}

/** The Instance's embedding decision; `app` (keep the App's headers) when unset. */
function appEmbedMode(db, instanceId) {
  const row = db
    .prepare("SELECT mode FROM selfhost_app_embed WHERE instance_id=?")
    .get(instanceId);
  return row ? row.mode : DEFAULT_APP_EMBED;
}

/** What `show-app-embed` prints. */
function describeAppEmbed(db, instanceId) {
  return { instance_id: instanceId, embed: appEmbedMode(db, instanceId) };
}

function setAppIdentity(db, instanceId, options) {
  appIdentityInstance(db, instanceId);
  if (!options.has("--mode"))
    throw new Error(
      "--mode is required. " + appIdentityUsage("set-app-identity"),
    );
  const mode = options.get("--mode");
  if (!APP_IDENTITY_MODES.includes(mode))
    throw new Error("--mode must be none or headers");
  if (
    mode === "headers" &&
    db
      .prepare("SELECT 1 FROM selfhost_oidc_clients WHERE instance_id=?")
      .get(instanceId)
  )
    throw new Error(
      "This Instance signs people in with OpenID Connect; disable that with disable-app-oidc before enabling identity headers",
    );
  const previous = appIdentityRow(db, instanceId);
  const accountHeader = options.has("--account-header")
    ? validateIdentityHeaderName(options.get("--account-header"))
    : (previous?.account_header ?? DEFAULT_APP_IDENTITY.accountHeader);
  let emailHeader;
  if (options.has("--email-header") && options.has("--no-email-header"))
    throw new Error("Use either --email-header or --no-email-header, not both");
  if (options.has("--email-header"))
    emailHeader = validateIdentityHeaderName(options.get("--email-header"));
  else if (options.has("--no-email-header")) emailHeader = null;
  else
    emailHeader = previous
      ? previous.email_header
      : DEFAULT_APP_IDENTITY.emailHeader;
  if (
    emailHeader !== null &&
    emailHeader.toLowerCase() === accountHeader.toLowerCase()
  )
    throw new Error("--account-header and --email-header must differ");
  const autoAccount =
    options.get("--auto-account") ??
    previous?.auto_account ??
    DEFAULT_APP_IDENTITY.autoAccount;
  if (!APP_AUTO_ACCOUNTS.includes(autoAccount))
    throw new Error("--auto-account must be none, email or email_local");
  // The optional domain narrows automatic mapping: only that domain's people
  // are mapped without an administrator's link.
  if (options.has("--auto-domain") && options.has("--no-auto-domain"))
    throw new Error("Use either --auto-domain or --no-auto-domain, not both");
  let autoDomain;
  if (options.has("--auto-domain"))
    autoDomain = validateAutoDomain(options.get("--auto-domain"));
  else if (options.has("--no-auto-domain")) autoDomain = null;
  else autoDomain = previous ? previous.auto_domain : null;
  // The path is where the Coordinator asks the App to create accounts. It is
  // refused unless it is under /__ato/, the namespace the gateway will not
  // forward to an App, so no client can reach the contract directly.
  if (
    options.has("--provision-path") &&
    options.has("--no-provision-path")
  )
    throw new Error(
      "Use either --provision-path or --no-provision-path, not both",
    );
  let provisionPath;
  if (options.has("--provision-path"))
    provisionPath = validateProvisionPath(options.get("--provision-path"));
  else if (options.has("--no-provision-path")) provisionPath = null;
  else provisionPath = previous ? previous.provision_path : null;
  db.prepare(
    `INSERT INTO selfhost_app_identity(instance_id,mode,account_header,email_header,auto_account,provision_path,auto_domain,updated_at)
      VALUES(?,?,?,?,?,?,?,?)
      ON CONFLICT(instance_id) DO UPDATE SET
        mode=excluded.mode, account_header=excluded.account_header,
        email_header=excluded.email_header, auto_account=excluded.auto_account,
        provision_path=excluded.provision_path, auto_domain=excluded.auto_domain,
        updated_at=excluded.updated_at`,
  ).run(
    instanceId,
    mode,
    accountHeader,
    emailHeader,
    autoAccount,
    provisionPath,
    autoDomain,
    Date.now(),
  );
  return describeAppIdentity(db, instanceId);
}

// ── OpenID Connect, per Instance ──────────────────────────────────────────
//
// The host administrator makes the Coordinator an OpenID Provider for one
// Instance by creating its client, reading the secret from stdin. The client
// id is stable for the Instance's lifetime and the only accepted redirect
// target is the Instance's own app origin. Enabling OIDC never touches
// identity delivery: an Instance either delivers verified headers or signs
// people in with OIDC, and both commands refuse the other's state.

const APP_OIDC_COMMAND_USAGE = {
  "show-app-oidc": "show-app-oidc INSTANCE_ID",
  "set-app-oidc":
    "set-app-oidc INSTANCE_ID [--client-id ID] [--auto none|email|email_local] [--email] < CLIENT_SECRET",
  "disable-app-oidc": "disable-app-oidc INSTANCE_ID",
};

const APP_OIDC_OPTIONS = {
  "show-app-oidc": { values: [], switches: [] },
  "set-app-oidc": { values: ["--auto", "--client-id"], switches: ["--email"] },
  "disable-app-oidc": { values: [], switches: [] },
};

function appOidcUsage(command) {
  return "Usage: " + APP_OIDC_COMMAND_USAGE[command];
}

/**
 * One client secret line from stdin. A terminal would echo and record it, so
 * that is refused; a secret short enough to guess is refused too.
 */
async function readClientSecret(stdin) {
  if (stdin.isTTY)
    throw new Error(
      "Pass the client secret through stdin from a secret file or a hidden prompt",
    );
  const chunks = [];
  let bytes = 0;
  for await (const chunk of stdin) {
    bytes += chunk.length;
    if (bytes > 4096) throw new Error("Client secret exceeds the input limit");
    chunks.push(chunk);
  }
  const secret = Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
  if (/[\r\n\0]/.test(secret))
    throw new Error("Client secret must be one line");
  if (secret.length < 32)
    throw new Error("The client secret must be at least 32 characters");
  return secret;
}

/** The Instance's row for an OIDC command, or a refusal. */
function oidcInstance(db, instanceId) {
  const instance = db
    .prepare("SELECT id, host_slug FROM compute_instances WHERE id=?")
    .get(instanceId);
  if (!instance) throw new Error("No Instance " + instanceId);
  return instance;
}

// ── Who else may open one App ─────────────────────────────────────────────
//
// The host administrator shares an App with a person by adding them as a
// member of the Instance and nothing more: the Instance still belongs to its
// owner, and the gateway decides every request from the members service's
// roles (owner and editor may use an App; only the owner decides what happens
// to it). The CLI is another entrance to that service, not a second rule.

const APP_MEMBER_COMMAND_USAGE = {
  "add-app-member": "add-app-member INSTANCE_ID --user EMAIL",
  "remove-app-member": "remove-app-member INSTANCE_ID --user EMAIL",
  "list-app-members": "list-app-members INSTANCE_ID",
};

const APP_MEMBER_OPTIONS = {
  "add-app-member": { values: ["--user"], switches: [] },
  "remove-app-member": { values: ["--user"], switches: [] },
  "list-app-members": { values: [], switches: [] },
};

function appMemberUsage(command) {
  return "Usage: " + APP_MEMBER_COMMAND_USAGE[command];
}

// ── Organizations and Apps shared with one ────────────────────────────────
//
// The host administrator creates an organization, names its members and shares
// an App with it. A CURRENT member then opens the App and uses the organization
// Ports' Resource without being a member of the App itself: the gateway and the
// data paths re-read the organization membership on every request, so a removal
// or an unshare ends access on the next one. CLI commands are another entrance
// to that stored state, not another rule.

// Every ORG argument below accepts the organization's id, its slug, or its
// exact name (case-insensitive); requireOrganization in the account service is
// the one resolver, so a name is never looked up by a second rule here.
const ORGANIZATION_COMMAND_USAGE = {
  "create-org": "create-org NAME [--owner EMAIL]",
  "list-orgs": "list-orgs",
  "add-org-member": "add-org-member ORG --user EMAIL [--role member|admin|owner]",
  "set-org-member-role": "set-org-member-role ORG --user EMAIL --role member|admin|owner",
  "list-org-members": "list-org-members ORG",
  "remove-org-member": "remove-org-member ORG --user EMAIL",
  "share-app-with-org": "share-app-with-org INSTANCE_ID ORG",
  "unshare-app-with-org": "unshare-app-with-org INSTANCE_ID ORG",
};

/** The two roles a member row may carry for this feature. */

function organizationUsage(command) {
  return "Usage: " + ORGANIZATION_COMMAND_USAGE[command];
}

if (process.argv[2] === "create-owner") {
  try {
    const email = parseEmail(process.argv[3]);
    const hash = await readPassword(process.stdin);
    let id;
    transaction(db, () => {
      if (db.prepare("SELECT 1 FROM user LIMIT 1").get())
        throw new Error("Coordinator already has an owner");
      id = randomUUID();
      db.prepare(
        "INSERT INTO user (id,name,email,emailVerified) VALUES (?,?,?,1)",
      ).run(id, email, email);
      db.prepare(
        "INSERT INTO account (id,userId,accountId,providerId,password) VALUES (?,?,?,'credential',?)",
      ).run(randomUUID(), id, id, hash);
      db.prepare("INSERT INTO admin_users (id,user_id) VALUES (?,?)").run(
        randomUUID(),
        id,
      );
      db.prepare("INSERT INTO selfhost_host_owner (user_id) VALUES (?)").run(id);
    });
    await recordEvent(sharedDb, {
      actorUserId: null,
      action: "user.create",
      targetKind: "user",
      targetId: id,
      detail: { email, host_owner: true },
    });
    console.log("Created the initial owner");
  } finally {
    db.close();
  }} else if (process.argv[2] === "create-user") {
  try {
    const args = process.argv.slice(3);
    const email = parseEmail(args[0]);
    const options = new Map();
    const organizations = [];
    const apps = [];
    const usage =
      "Usage: create-user EMAIL [--name NAME] [--title TITLE] [--no-password] [--org ORG[:ROLE]]... [--app INSTANCE_ID]... (ORG: id, slug or exact name)";
    for (let index = 1; index < args.length; index++) {
      const flag = args[index];
      if (flag === "--no-password") {
        if (options.has(flag)) throw new Error(usage);
        options.set(flag, true);
        continue;
      }
      if (flag === "--name" || flag === "--title") {
        const value = args[index + 1];
        if (options.has(flag) || value === undefined) throw new Error(usage);
        options.set(flag, value);
        index += 1;
        continue;
      }
      if (flag === "--org") {
        const value = args[index + 1];
        const [reference, role] = (value ?? "").split(":");
        if (!reference) throw new Error(usage);
        organizations.push({ reference, role: role ?? "member" });
        index += 1;
        continue;
      }
      if (flag === "--app") {
        const value = args[index + 1];
        if (!value) throw new Error(usage);
        apps.push(value);
        index += 1;
        continue;
      }
      throw new Error(usage);
    }
    // Without --no-password the password still comes from stdin, exactly as it
    // always has; the account simply gets a verified address and no credential.
    const hash = options.has("--no-password")
      ? null
      : await readPassword(process.stdin);
    const user = await createAccount(sharedDb, {
      email,
      name: options.get("--name"),
      title: options.get("--title"),
      passwordHash: hash,
      organizations,
      apps,
      actorUserId: null,
    });
    await provisionAppAccountsForPersonApps(sharedDb, user.id, apps);
    await provisionAppAccountsForPersonTeams(sharedDb, user.id);
    console.log("Created the user " + user.email);
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "set-user-profile") {
  try {
    const args = process.argv.slice(3);
    const email = parseEmail(args[0]);
    const usage =
      "Usage: set-user-profile EMAIL [--name NAME] [--title TITLE | --clear-title]";
    const options = appIdentityOptions({
      command: "set-user-profile",
      args: args.slice(1),
      valueFlags: ["--name", "--title"],
      switchFlags: ["--clear-title"],
      usage,
    });
    if (!options.size) throw new Error(usage);
    if (options.has("--title") && options.has("--clear-title")) throw new Error(usage);
    const user = await requireUserByEmail(sharedDb, email);
    console.log(
      JSON.stringify(
        await updateAccountProfile(sharedDb, user.id, {
          name: options.get("--name"),
          title: options.get("--title"),
          clearTitle: options.has("--clear-title"),
          actorUserId: null,
        }),
        null,
        2,
      ),
    );
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "set-user-instructions") {
  try {
    const args = process.argv.slice(3);
    const email = parseEmail(args[0]);
    const usage = "set-user-instructions EMAIL [--clear]";
    const clear = args.length === 2 && args[1] === "--clear";
    if (args.length !== 1 && !clear) throw new Error("Usage: " + usage);
    const user = await requireUserByEmail(sharedDb, email);
    let instructions = null;
    if (!clear) {
      // One UTF-8 document on stdin, at most 32 KiB, never echoed to a log.
      const input = await readStdinBytes(MAX_INSTRUCTIONS_BYTES + 1);
      const text = input.toString("utf8").replace(/\r?\n$/, "");
      if (Buffer.byteLength(text, "utf8") > MAX_INSTRUCTIONS_BYTES)
        throw new Error("Instructions are at most 32 KiB");
      instructions = text;
    }
    const result = await setAccountInstructions(
      sharedDb,
      user.id,
      instructions,
    );
    console.log(
      JSON.stringify({
        email,
        has_instructions: result.instructions !== null,
        length: result.instructions?.length ?? 0,
      }),
    );
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (
  ["suspend-user", "resume-user", "grant-admin", "revoke-admin"].includes(
    process.argv[2],
  )
) {
  const command = process.argv[2];
  try {
    if (process.argv.length !== 4) throw new Error("Usage: " + command + " EMAIL");
    const user = await requireUserByEmail(sharedDb, parseEmail(process.argv[3]));
    const result =
      command === "suspend-user"
        ? await suspendAccount(sharedDb, user.id)
        : command === "resume-user"
          ? await resumeAccount(sharedDb, user.id)
          : command === "grant-admin"
            ? await grantAdmin(sharedDb, user.id)
            : await revokeAdmin(sharedDb, user.id);
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "list-admin-events") {
  try {
    const args = process.argv.slice(3);
    let limit = 50;
    if (args.length) {
      if (args.length !== 2 || args[0] !== "--limit")
        throw new Error("Usage: list-admin-events [--limit N]");
      limit = Number(args[1]);
      if (!Number.isInteger(limit) || limit < 1)
        throw new Error("--limit must be a positive integer");
    }
    console.log(JSON.stringify(await listAdminEvents(sharedDb, limit), null, 2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }} else if (process.argv[2] === "set-branding") {
  try {
    const options = brandingOptions(process.argv.slice(3));
    const changes = {};
    for (const flag of ["--name", "--title", "--accent"])
      if (options.has(flag)) changes[BRANDING_OPTIONS[flag]] = options.get(flag);
    // One stdin can hold one image.
    if (
      ["--logo", "--favicon"].filter((flag) => options.get(flag) === "-")
        .length > 1
    )
      throw new Error(
        "At most one of --logo and --favicon may read the image from stdin",
      );
    for (const flag of ["--logo", "--favicon"])
      if (options.has(flag))
        changes[BRANDING_OPTIONS[flag]] = await readImageSource(
          options.get(flag),
          flag.slice(2),
        );
    console.log(
      JSON.stringify(
        describeBranding(await setBranding(localDatabase(db), changes)),
        null,
        2,
      ),
    );
  } finally {
    db.close();
  }
} else if (process.argv[2] === "clear-branding") {
  try {
    const cleared = await clearBranding(
      localDatabase(db),
      brandingClearFields(process.argv.slice(3)),
    );
    console.log(JSON.stringify(describeBranding(cleared), null, 2));
  } finally {
    db.close();
  }
} else if (process.argv[2] === "show-branding") {
  try {
    if (process.argv.length !== 3) throw new Error("Usage: show-branding");
    console.log(
      JSON.stringify(
        describeBranding(await readBranding(localDatabase(db))),
        null,
        2,
      ),
    );
  } finally {
    db.close();
  }
} else if (process.argv[2] === "set-library-sources") {
  try {
    if (process.argv.length !== 3)
      throw new Error("Usage: " + SET_LIBRARY_SOURCES_USAGE);
    const input = await readStdinBytes(MAX_LIBRARY_SOURCES_INPUT_BYTES);
    if (input.length > MAX_LIBRARY_SOURCES_INPUT_BYTES)
      throw new Error("Library add sources exceed the input limit");
    const raw = input.toString("utf8").trim();
    if (!raw) throw new Error("Usage: " + SET_LIBRARY_SOURCES_USAGE);
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new Error("Library add sources must be one JSON array on stdin");
    }
    const sources = await setLibrarySources(localDatabase(db), parsed);
    await recordEvent(sharedDb, {
      actorUserId: null,
      action: "library.set_sources",
      targetKind: "library",
      targetId: "add_sources",
      // The list itself is public settings, never a secret.
      detail: { sources },
    });
    // The stored list itself, in its order: the same array the info route
    // publishes under library.add_sources.
    console.log(JSON.stringify(sources, null, 2));
  } catch (error) {
    // One line and no stack trace: an operator reads a refusal, not a throw.
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "show-library-sources") {
  try {
    if (process.argv.length !== 3)
      throw new Error("Usage: " + SHOW_LIBRARY_SOURCES_USAGE);
    const sources = await readLibrarySources(localDatabase(db));
    console.log(JSON.stringify(sources, null, 2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "clear-library-sources") {
  try {
    if (process.argv.length !== 3)
      throw new Error("Usage: " + CLEAR_LIBRARY_SOURCES_USAGE);
    const sources = await clearLibrarySources(localDatabase(db));
    await recordEvent(sharedDb, {
      actorUserId: null,
      action: "library.clear_sources",
      targetKind: "library",
      targetId: "add_sources",
      detail: { sources },
    });
    console.log(JSON.stringify(sources, null, 2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "set-workspace-preset") {
  try {
    const name = process.argv[3];
    if (process.argv.length !== 5 || !WORKSPACE_PRESETS.includes(name))
      throw new Error("Usage: " + SET_WORKSPACE_PRESET_USAGE);
    const value = process.argv[4];
    let instanceId = null;
    if (value !== "none") {
      // The preset names an Instance this installation already has. Choosing
      // it is a setting, never an automatic install or a Run start.
      if (!db.prepare("SELECT 1 FROM compute_instances WHERE id=?").get(value))
        throw new Error("No Instance " + value);
      instanceId = value;
    }
    const presets = await setWorkspacePreset(sharedDb, name, instanceId);
    await recordEvent(sharedDb, {
      actorUserId: null,
      action: "workspace.set_preset",
      targetKind: "workspace",
      targetId: name,
      detail: { instance_id: instanceId },
    });
    console.log(JSON.stringify(describeWorkspacePresets(presets), null, 2));
  } catch (error) {
    // One line and no stack trace: an operator reads a refusal, not a throw.
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "show-workspace-presets") {
  try {
    if (process.argv.length !== 3)
      throw new Error("Usage: " + SHOW_WORKSPACE_PRESETS_USAGE);
    console.log(
      JSON.stringify(
        describeWorkspacePresets(await readWorkspacePresets(sharedDb)),
        null,
        2,
      ),
    );
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "list-users") {
  try {
    if (process.argv.length !== 3) throw new Error("Usage: list-users");
    const users = await listAccounts(sharedDb);
    console.log(
      JSON.stringify(
        users.map((user) => ({
          id: user.id,
          email: user.email,
          verified: user.email_verified,
          name: user.name,
          title: user.title,
          is_admin: user.is_admin,
          is_owner: user.is_owner,
          suspended_at: user.suspended_at,
        })),
        null,
        2,
      ),
    );
  } finally {
    db.close();
  }} else if (["uninstall-app", "reinstall-app"].includes(process.argv[2])) {
  try {
    const command = process.argv[2];
    if (process.argv.length !== 4) throw new Error(libraryUsage(command));
    const instanceId = process.argv[3];
    const instance = libraryInstance(db, instanceId);
    const shared = sharedDatabase(db);
    // An App leaving the Library must not keep its Run. The hosted route
    // stops it before the uninstall and has an idle sweeper as a backstop;
    // this installation has neither, so the CLI does both writes itself and
    // reports what happened to the Run. A stop that cannot be requested
    // leaves the removal intact - the data is kept either way.
    let runtime;
    if (command === "uninstall-app") {
      if (instance.library_removed_at)
        throw new Error("Instance " + instanceId + " is already out of the Library");
      runtime = await stopInstanceForUninstall(shared, runtimeBindings(), instanceId);
      const removed = await uninstallComputeInstances(shared, {
        ownerUserId: instance.owner_user_id,
        instanceId,
      });
      if (!removed)
        throw new Error("Instance " + instanceId + " is no longer an active Instance of its owner");
    } else {
      if (!instance.library_removed_at)
        throw new Error("Instance " + instanceId + " is already in the Library");
      const reinstated = await reinstallComputeInstance(shared, {
        instanceId,
        ownerUserId: instance.owner_user_id,
      });
      if (!reinstated)
        throw new Error("Instance " + instanceId + " is no longer an active Instance of its owner");
    }
    // The stored row is the answer; a timestamp this command made up would
    // disagree with what the Library reads.
    const updated = libraryInstance(db, instanceId);
    console.log(
      JSON.stringify(
        {
          instance_id: instanceId,
          library_removed_at: updated.library_removed_at,
          ...(runtime
            ? {
                runtime: runtime.runtime,
                ...(runtime.reason ? { runtime_reason: runtime.reason } : {}),
              }
            : {}),
        },
        null,
        2,
      ),
    );
  } finally {
    db.close();
  }
} else if (process.argv[2] === "set-app-runtime") {
  try {
    const [instanceId, mode] = process.argv.slice(3);
    if (process.argv.length !== 5 || !["always_on", "on_demand"].includes(mode))
      throw new Error(libraryUsage("set-app-runtime"));
    const instance = libraryInstance(db, instanceId);
    if (instance.library_removed_at)
      throw new Error("Instance " + instanceId + " is out of the Library; reinstall it first");
    const result = await setAppRuntime(sharedDatabase(db), runtimeBindings(), instanceId, mode);
    console.log(JSON.stringify({ instance_id: instanceId, ...result }, null, 2));
  } finally {
    db.close();
  }
} else if (process.argv[2] === "list-apps") {
  try {
    if (process.argv.length !== 3) throw new Error(libraryUsage("list-apps"));
    const shared = sharedDatabase(db);
    // One owner per installation in practice; the loop keeps a second account
    // from being silently attributed to the first. `deleted` rows are gone.
    const owners = db
      .prepare(
        "SELECT DISTINCT owner_user_id AS id FROM compute_instances WHERE owner_user_id IS NOT NULL AND status <> 'deleted'",
      )
      .all()
      .map((row) => row.id);
    const owned = [];
    for (const ownerUserId of owners) {
      const [inLibrary, removed] = await Promise.all([
        listComputeInstances(shared, { ownerUserId, baseHost: appsHost }),
        listUninstalledComputeInstances(shared, {
          ownerUserId,
          baseHost: appsHost,
        }),
      ]);
      // The Library also lists Apps other people shared with the owner; those
      // are not the owner's to tidy.
      for (const view of [...inLibrary, ...removed])
        if (view.role === "owner") owned.push(view);
    }
    owned.sort((left, right) =>
      right.created_at.localeCompare(left.created_at),
    );
    if (owned.length)
      console.log(
        owned
          .map((view) =>
            JSON.stringify({
              instance_id: view.instance_id,
              compute_id: view.compute_id,
              display_name: view.display_name,
              status: view.status,
              library_removed_at: view.uninstalled_at,
            }),
          )
          .join("\n"),
      );
  } finally {
    db.close();
  }
} else if (process.argv[2] === "set-app-icon") {
  try {
    const args = process.argv.slice(3);
    if (args.length !== 3 || args[1] !== "--icon")
      throw new Error(libraryUsage("set-app-icon"));
    const [computeId, , source] = args;
    const ownerUserId = computeOwner(db, computeId);
    const bytes = await readImageSource(source, "icon");
    const stored = await storePersonalAppIcon({
      db: sharedDatabase(db),
      // The same bucket implementation the Coordinator serves icons from.
      bucket: fileBucket(join(dataDir, "assets")),
      userId: ownerUserId,
      computeId,
      bytes,
      // The CLI has no request header to believe or to cross-check.
      contentType: "",
    });
    if (!stored.ok)
      throw new Error(
        stored.message ?? ICON_REFUSALS[stored.code] ?? stored.code,
      );
    console.log(
      JSON.stringify(
        { compute_id: computeId, icon_image_path: stored.iconImagePath },
        null,
        2,
      ),
    );
  } finally {
    db.close();
  }
} else if (process.argv[2] === "clear-app-icon") {
  try {
    if (process.argv.length !== 4)
      throw new Error(libraryUsage("clear-app-icon"));
    const computeId = process.argv[3];
    const ownerUserId = computeOwner(db, computeId);
    await clearPersonalAppIcon({
      db: sharedDatabase(db),
      bucket: fileBucket(join(dataDir, "assets")),
      userId: ownerUserId,
      computeId,
    });
    console.log(
      JSON.stringify({ compute_id: computeId, icon_image_path: null }, null, 2),
    );
  } finally {
    db.close();
  }
} else if (Object.hasOwn(APP_IDENTITY_COMMAND_USAGE, process.argv[2])) {
  const command = process.argv[2];
  try {
    const [instanceId, ...args] = process.argv.slice(3);
    if (!instanceId || instanceId.startsWith("--"))
      throw new Error(appIdentityUsage(command));
    const { values, switches } = APP_IDENTITY_OPTIONS[command];
    const options = appIdentityOptions({
      command,
      args,
      valueFlags: values,
      switchFlags: switches,
    });
    let result;
    if (command === "show-app-identity") {
      appIdentityInstance(db, instanceId);
      result = describeAppIdentity(db, instanceId);
    } else if (command === "set-app-identity") {
      result = setAppIdentity(db, instanceId, options);
    } else if (command === "link-app-account") {
      const email = options.get("--user");
      const account = options.get("--account");
      if (!email || !account)
        throw new Error(
          "--user and --account are required. " +
            appIdentityUsage("link-app-account"),
        );
      const user = await requireUserByEmail(sharedDb, parseEmail(email));
      result = await linkAppAccount(
        sharedDb,
        instanceId,
        { userId: user.id },
        account,
      );
      // The person now resolves to an account on an App that provisions them;
      // a recording of the attempt (and its retry) is all this can be.
      await provisionAppAccountsForInstanceMembers(sharedDb, instanceId, [
        user.id,
      ]);
    } else {
      const email = options.get("--user");
      if (!email)
        throw new Error(
          "--user is required. " + appIdentityUsage("unlink-app-account"),
        );
      const user = await requireUserByEmail(sharedDb, parseEmail(email));
      result = await unlinkAppAccount(sharedDb, instanceId, {
        userId: user.id,
      });
    }
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    // One line and no stack trace: an operator reads a refusal, not a throw.
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (Object.hasOwn(APP_EMBED_COMMAND_USAGE, process.argv[2])) {
  const command = process.argv[2];
  try {
    const args = process.argv.slice(3);
    const expected = command === "set-app-embed" ? 2 : 1;
    if (args.length !== expected || !args[0] || args[0].startsWith("--"))
      throw new Error(appEmbedUsage(command));
    const [instanceId, requested] = args;
    appIdentityInstance(db, instanceId);
    if (command === "show-app-embed") {
      console.log(JSON.stringify(describeAppEmbed(db, instanceId), null, 2));
    } else {
      if (!APP_EMBED_MODES.includes(requested))
        throw new Error(
          "Embedding must be app or allow. " + appEmbedUsage(command),
        );
      db.prepare(
        `INSERT INTO selfhost_app_embed(instance_id,mode,updated_at) VALUES(?,?,?)
         ON CONFLICT(instance_id) DO UPDATE SET mode=excluded.mode, updated_at=excluded.updated_at`,
      ).run(instanceId, requested, Date.now());
      // An installation setting like any other host CLI change: recorded, and
      // the value carries no App content and no secret.
      await recordEvent(sharedDb, {
        actorUserId: null,
        action: "app.set_embed",
        targetKind: "instance",
        targetId: instanceId,
        detail: { embed: requested },
      });
      console.log(JSON.stringify(describeAppEmbed(db, instanceId), null, 2));
    }
  } catch (error) {
    // One line and no stack trace: an operator reads a refusal, not a throw.
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (Object.hasOwn(APP_OIDC_COMMAND_USAGE, process.argv[2])) {
  const command = process.argv[2];
  try {
    const [instanceId, ...args] = process.argv.slice(3);
    if (!instanceId || instanceId.startsWith("--"))
      throw new Error(appOidcUsage(command));
    const { values, switches } = APP_OIDC_OPTIONS[command];
    const options = appIdentityOptions({
      command,
      args,
      valueFlags: values,
      switchFlags: switches,
      usage: appOidcUsage(command),
    });
    const instance = oidcInstance(db, instanceId);
    let result;
    if (command === "show-app-oidc") {
      result = await describeOidcClient(localDatabase(db), {
        instanceId,
        hostSlug: instance.host_slug,
        appsHost,
        publicOrigin: origin.origin,
      });
    } else if (command === "disable-app-oidc") {
      result = await disableOidcClient(localDatabase(db), instanceId);
    } else {
      // One Instance is either header-delivered or an OIDC app, never both.
      const identity = appIdentityRow(db, instanceId);
      if (identity?.mode === "headers")
        throw new Error(
          "This Instance delivers identity headers; turn that off with set-app-identity --mode none before enabling OpenID Connect",
        );
      const autoAccount = options.get("--auto");
      if (autoAccount !== undefined && !APP_AUTO_ACCOUNTS.includes(autoAccount))
        throw new Error("--auto must be none, email or email_local");
      // Read before opening the write transaction: a refusal changes nothing.
      const secret = await readClientSecret(process.stdin);
      const description = await configureOidcClient(localDatabase(db), {
        instanceId,
        hostSlug: instance.host_slug,
        appsHost,
        publicOrigin: origin.origin,
        secret,
        autoAccount,
        deliverEmail: options.has("--email") ? true : undefined,
        clientId: options.get("--client-id"),
      });
      // What the operator has to configure in the app; the secret is never
      // printed (only its hash is stored, and even that is not shown).
      result = {
        instance_id: description.instance_id,
        client_id: description.client_id,
        issuer: description.issuer,
        discovery_url: description.discovery_url,
        redirect_origin: description.redirect_origin,
      };
    }
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    // One line and no stack trace: an operator reads a refusal, not a throw.
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (Object.hasOwn(APP_MEMBER_COMMAND_USAGE, process.argv[2])) {
  const command = process.argv[2];
  try {
    const [instanceId, ...args] = process.argv.slice(3);
    if (!instanceId || instanceId.startsWith("--"))
      throw new Error(appMemberUsage(command));
    const { values, switches } = APP_MEMBER_OPTIONS[command];
    const options = appIdentityOptions({
      command,
      args,
      valueFlags: values,
      switchFlags: switches,
      usage: appMemberUsage(command),
    });
    let result;
    if (command === "list-app-members") {
      result = await describeApp(sharedDb, instanceId);
    } else {
      const email = options.get("--user");
      if (!email)
        throw new Error("--user is required. " + appMemberUsage(command));
      const user = await requireUserByEmail(sharedDb, parseEmail(email));
      result =
        command === "add-app-member"
          ? await addAppMember(sharedDb, instanceId, { userId: user.id })
          : await removeAppMember(sharedDb, instanceId, { userId: user.id });
      if (command === "add-app-member")
        await provisionAppAccountsForInstanceMembers(sharedDb, instanceId, [
          user.id,
        ]);
    }
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }} else if (Object.hasOwn(ORGANIZATION_COMMAND_USAGE, process.argv[2])) {
  const command = process.argv[2];
  try {
    const args = process.argv.slice(3);
    let result;
    if (command === "create-org") {
      let name;
      let ownerEmail;
      for (let index = 0; index < args.length; index++) {
        const flag = args[index];
        if (flag === "--owner") {
          const value = args[index + 1];
          if (value === undefined || ownerEmail !== undefined)
            throw new Error(organizationUsage(command));
          ownerEmail = value;
          index += 1;
          continue;
        }
        if (flag.startsWith("--") || name !== undefined)
          throw new Error(organizationUsage(command));
        name = flag;
      }
      if (!name) throw new Error(organizationUsage(command));
      result = await createOrganization(sharedDb, name, {
        ownerEmail,
        actorUserId: null,
      });
    } else if (command === "list-orgs") {
      if (args.length) throw new Error(organizationUsage(command));
      result = await listOrganizations(sharedDb);
    } else if (command === "list-org-members") {
      if (args.length !== 1) throw new Error(organizationUsage(command));
      result = await describeOrganization(sharedDb, args[0]);
    } else if (
      command === "add-org-member" ||
      command === "set-org-member-role" ||
      command === "remove-org-member"
    ) {
      const [reference, ...rest] = args;
      if (!reference || reference.startsWith("--") || !rest.length)
        throw new Error(organizationUsage(command));
      const options = appIdentityOptions({
        command,
        args: rest,
        valueFlags:
          command === "remove-org-member" ? ["--user"] : ["--user", "--role"],
        switchFlags: [],
        usage: organizationUsage(command),
      });
      const email = options.get("--user");
      if (!email)
        throw new Error("--user is required. " + organizationUsage(command));
      const user = await requireUserByEmail(sharedDb, parseEmail(email));
      if (command === "add-org-member") {
        result = await addOrganizationMember(
          sharedDb,
          reference,
          { userId: user.id },
          options.get("--role") ?? "member",
        );
        // A team can have Apps shared with it; joining it is a way to gain
        // access to those Apps' accounts.
        await provisionAppAccountsForTeamJoin(
          sharedDb,
          user.id,
          result.organization_id,
        );
      } else if (command === "set-org-member-role") {
        const role = options.get("--role");
        if (!role)
          throw new Error(
            "--role is required. " + organizationUsage(command),
          );
        result = await setOrganizationMemberRole(
          sharedDb,
          reference,
          { userId: user.id },
          role,
        );
      } else
        result = await removeOrganizationMember(sharedDb, reference, {
          userId: user.id,
        });
    } else {
      const [instanceId, reference] = args;
      if (
        args.length !== 2 ||
        instanceId.startsWith("--") ||
        reference.startsWith("--")
      )
        throw new Error(organizationUsage(command));
      result =
        command === "share-app-with-org"
          ? await shareAppWithOrganization(sharedDb, instanceId, reference)
          : await unshareAppWithOrganization(sharedDb, instanceId, reference);
      if (command === "share-app-with-org")
        await provisionAppAccountsForOrganizationShare(
          sharedDb,
          instanceId,
          result.organization_id,
        );
    }
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    // One line and no stack trace: an operator reads a refusal, not a throw.
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }} else if (
  ["show-app-accounts", "provision-app-accounts"].includes(process.argv[2])
) {
  const command = process.argv[2];
  try {
    if (process.argv.length !== 4)
      throw new Error("Usage: " + command + " INSTANCE_ID");
    const instanceId = process.argv[3];
    const instance = db
      .prepare("SELECT id FROM compute_instances WHERE id=?")
      .get(instanceId);
    if (!instance) throw new Error("No Instance " + instanceId);
    let result;
    if (command === "show-app-accounts") {
      // The recorded outcome, per person: never a credential, only what the
      // App was asked to create and how the last attempt ended.
      result = {
        instance_id: instanceId,
        accounts: (await listAppProvisionsForInstance(sharedDb, instanceId)).map(
          (record) => ({
            user_id: record.user_id,
            email: record.email,
            status: record.status,
            account: record.account,
            last_error: record.last_error,
            updated_at: new Date(record.updated_at).toISOString(),
          }),
        ),
      };
    } else {
      result = await retryAppProvisionsForInstance(sharedDb, instanceId);
    }
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    // One line and no stack trace: an operator reads a refusal, not a throw.
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "set-user-email") {
  try {
    if (process.argv.length !== 5)
      throw new Error("Usage: set-user-email CURRENT_EMAIL NEW_EMAIL");
    const current = parseEmail(process.argv[3]);
    const next = parseEmail(process.argv[4]);
    const user = await requireUserByEmail(sharedDb, current);
    changeEmail(db, current, next);
    await recordEvent(sharedDb, {
      actorUserId: null,
      action: "user.set_email",
      targetKind: "user",
      targetId: user.id,
      detail: { email: next },
    });
    console.log("Changed the email address and signed the user out everywhere");
  } finally {
    db.close();
  }} else if (process.argv[2] === "set-user-password") {
  try {
    if (process.argv.length !== 4)
      throw new Error("Usage: set-user-password EMAIL < PASSWORD_FILE");
    const email = parseEmail(process.argv[3]);
    const user = await requireUserByEmail(sharedDb, email);
    changePassword(db, email, await readPassword(process.stdin));
    // Only the address is recorded; the password itself never is.
    await recordEvent(sharedDb, {
      actorUserId: null,
      action: "user.set_password",
      targetKind: "user",
      targetId: user.id,
      detail: { email },
    });
    console.log("Changed the password and signed the user out everywhere");
  } finally {
    db.close();
  }} else if (process.argv[2] === "remove-user-passkeys") {
  try {
    if (process.argv.length !== 4)
      throw new Error("Usage: remove-user-passkeys EMAIL");
    const email = parseEmail(process.argv[3]);
    const user = await requireUserByEmail(sharedDb, email);
    const removed = removePasskeys(db, email);
    await recordEvent(sharedDb, {
      actorUserId: null,
      action: "user.remove_passkeys",
      targetKind: "user",
      targetId: user.id,
      detail: { email, removed },
    });
    console.log(
      `Removed ${removed} passkey(s) and signed the user out everywhere`,
    );
  } finally {
    db.close();
  }} else if (process.argv[2] === "delete-user") {
  try {
    if (process.argv.length !== 4) throw new Error("Usage: delete-user EMAIL");
    const user = await requireUserByEmail(sharedDb, parseEmail(process.argv[3]));
    const result = await deleteAccount(sharedDb, user.id);
    console.log(JSON.stringify(result));
  } catch (error) {
    // One line and no stack trace: an operator reads a refusal, not a throw.
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }} else if (["link-identity", "unlink-identity"].includes(process.argv[2])) {
  try {
    const [, , command, email, provider, subject] = process.argv;
    if (process.argv.length !== 6)
      throw new Error(`Usage: ${command} USER_EMAIL PROVIDER SUBJECT`);
    const user = await requireUserByEmail(sharedDb, parseEmail(email));
    if (command === "link-identity") {
      linkIdentity(db, parseEmail(email), provider, subject);
      console.log("Linked the identity to the user");
    } else {
      unlinkIdentity(db, parseEmail(email), provider, subject);
      console.log("Removed the link and ended the sessions opened through it");
    }
    await recordEvent(sharedDb, {
      actorUserId: null,
      action: command === "link-identity" ? "identity.link" : "identity.unlink",
      targetKind: "user",
      targetId: user.id,
      detail: { provider },
    });
  } finally {
    db.close();
  }} else if (process.argv[2] === "pair") {
  try {
    if (process.argv.length !== 4) throw new Error("Usage: pair USER_EMAIL");
    if (!authConfig(process.env).methods.includes("local_pairing"))
      throw new Error("local_pairing is not enabled in ATO_AUTH_METHODS");
    const email = parseEmail(process.argv[3]);
    const code = createPairingCode(db, email);
    const user = await requireUserByEmail(sharedDb, email);
    await recordEvent(sharedDb, {
      actorUserId: null,
      action: "user.pair",
      targetKind: "user",
      targetId: user.id,
      detail: {},
    });
    // The code travels in the fragment: a browser never sends it in the
    // request for the page, so no server or proxy log records it.
    console.log(
      `Open this address in the browser to sign in. It works once, within 5 minutes.\n\n  ${origin.origin}/pair#${code}\n\nOr open ${origin.origin}/pair and enter the code:\n\n  ${code}\n`,
    );
  } finally {
    db.close();
  }} else if (process.argv[2] === "issue-setup-code") {
  try {
    const args = process.argv.slice(3);
    const email = parseEmail(args[0]);
    const usage = "issue-setup-code EMAIL [--ttl-hours N]";
    let ttlHours;
    if (args.length === 3 && args[1] === "--ttl-hours") {
      ttlHours = args[2];
    } else if (args.length !== 1) throw new Error("Usage: " + usage);
    const user = await requireUserByEmail(sharedDb, email);
    const issued = await issueSetupCode(sharedDb, user.id, {
      origin: origin.origin,
      ttlHours,
    });
    const hours = (Date.parse(issued.expires_at) - Date.now()) / 3_600_000;
    // Shown to the operator once; the code is never stored or logged.
    console.log(
      `Give this to ${email} once. It opens the account setup and works once, within ${Math.round(hours)} hours.\n\n  ${issued.url}\n\nOr enter the code at ${origin.origin}/setup:\n\n  ${issued.code}\n`,
    );
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }} else if (process.argv[2] === "issue-runner-enrollment") {
  try {
    const args = process.argv.slice(3);
    const usage = "issue-runner-enrollment OWNER_EMAIL [--name DISPLAY_NAME]";
    const email = parseEmail(args[0]);
    let name;
    if (args.length === 3 && args[1] === "--name") name = args[2];
    else if (args.length !== 1) throw new Error("Usage: " + usage);
    const issued = await issueRunnerEnrollment(sharedDb, email, { name });
    // Standard output carries ONLY the single-use code, so the operator can
    // pipe it straight into the Runner's enrollment. Everything a human reads
    // is a diagnostic on stderr, and the code is never written to either log.
    console.error(
      "Issued a one-time Runner enrollment code for " +
        issued.email +
        " (enrollment " +
        issued.enrollment_id +
        "); it works once, within 10 minutes.",
    );
    process.stdout.write(issued.code + "\n");
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }} else if (process.argv[2] === "list-identities") {
  try {
    if (process.argv.length !== 3) throw new Error("Usage: list-identities");
    console.log(JSON.stringify(listIdentities(db), null, 2));
  } finally {
    db.close();
  }
} else if (process.argv[2] === "mail-test") {
  db.close();
  if (process.argv.length !== 4) throw new Error("Usage: mail-test RECIPIENT");
  const mail = mailSettings(process.env);
  if (!mail) throw new Error("ATO_MAIL is none; there is no mail server to test");
  try {
    await sendMail(mail, {
      to: parseEmail(process.argv[3]),
      subject: "Ato mail test",
      text: `This is a test message from the Ato installation at ${origin.host}.\n`,
    });
    console.log("The mail server accepted the test message");
  } catch (error) {
    // Only the failure class: server replies can repeat what was sent.
    console.error(
      "Mail test failed: " +
        (error instanceof MailError ? error.kind : "invalid_recipient"),
    );
    process.exitCode = 1;
  }
} else if (
  ["plan-network-transfer", "transfer-network"].includes(process.argv[2])
) {
  try {
    const [, , command, source, target, runner, path] = process.argv;
    if (command === "plan-network-transfer" && process.argv.length === 6) {
      console.log(
        JSON.stringify(
          networkTransferPlan(db, source, target, runner),
          null,
          2,
        ),
      );
    } else if (command === "transfer-network" && process.argv.length === 7) {
      transferNetwork(
        db,
        source,
        target,
        runner,
        JSON.parse(readFileSync(path, "utf8")),
      );
      console.log("Moved the stopped Instance's fixed TCP reservations");
    } else {
      throw new Error(
        "Usage: plan-network-transfer SOURCE TARGET RUNNER or transfer-network SOURCE TARGET RUNNER PLAN.json",
      );
    }
  } finally {
    db.close();
  }
} else if (process.argv[2] === "configure-network") {
  try {
    if (process.argv.length !== 6)
      throw new Error(
        "Usage: configure-network INSTANCE_ID RUNNER_ID POLICY.json",
      );
    const [, , , instanceId, runnerId, path] = process.argv;
    configureNetwork(
      db,
      instanceId,
      runnerId,
      JSON.parse(readFileSync(path, "utf8")),
    );
    console.log("Initial Runner network policy installed");
  } finally {
    db.close();
  }
} else if (process.argv[2] === "upload-bundle") {
  try {
    if (process.argv.length !== 4)
      throw new Error("Usage: " + UPLOAD_BUNDLE_USAGE);
    const email = parseEmail(process.argv[3]);
    const bytes = await readStdinBytes(MAX_WORKER_CAPSULE_UPLOAD_BYTES);
    const owner = db
      .prepare("SELECT id FROM user WHERE lower(email)=?")
      .get(email);
    if (!owner) throw new Error("No user has the email address " + email);
    console.log(
      JSON.stringify(
        await uploadCapsuleBundleForOwner(updateBindings(), {
          ownerUserId: owner.id,
          bytes,
        }),
      ),
    );
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "show-bundle") {
  try {
    if (process.argv.length !== 4)
      throw new Error("Usage: " + SHOW_BUNDLE_USAGE);
    console.log(
      JSON.stringify(
        await readCapsuleBundleForOperator(updateBindings(), process.argv[3]),
      ),
    );
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "import-bundle") {
  try {
    const [, , , ownerEmail, bundleId, ...rest] = process.argv;
    if (!ownerEmail || !bundleId || bundleId.startsWith("--"))
      throw new Error("Usage: " + IMPORT_BUNDLE_USAGE);
    let derivationRef;
    let runnerId;
    let bindingsStdin = false;
    for (let index = 0; index < rest.length; index += 1) {
      if (rest[index] === "--bindings-stdin") {
        if (bindingsStdin) throw new Error("Usage: " + IMPORT_BUNDLE_USAGE);
        bindingsStdin = true;
        continue;
      }
      if (
        (rest[index] === "--derivation" || rest[index] === "--runner") &&
        rest[index + 1] !== undefined
      ) {
        if (rest[index] === "--derivation") {
          if (derivationRef !== undefined)
            throw new Error("Usage: " + IMPORT_BUNDLE_USAGE);
          derivationRef = rest[index + 1];
        } else {
          if (runnerId !== undefined)
            throw new Error("Usage: " + IMPORT_BUNDLE_USAGE);
          runnerId = rest[index + 1];
        }
        index += 1;
        continue;
      }
      throw new Error("Usage: " + IMPORT_BUNDLE_USAGE);
    }
    const email = parseEmail(ownerEmail);
    // Read and check the Binding values before anything is imported.
    const bindings = bindingsStdin ? await readUpdateBindings() : {};
    const owner = db
      .prepare("SELECT id FROM user WHERE lower(email)=?")
      .get(email);
    if (!owner) throw new Error("No user has the email address " + email);
    // The same import the owner's HTTP route serves, run in this process as
    // the owner; the operator supplies the owner's address, not their session.
    const imported = await importCapsuleBundleForOwner(runtimeBindings(), {
      ownerUserId: owner.id,
      ownerEmail: email,
      bundleId,
      derivationRef,
      runnerId,
      bindings,
    });
    // The operator installed the App for somebody: no signed-in actor, and no
    // Binding value in the record.
    await recordEvent(sharedDb, {
      actorUserId: null,
      action: "app.import",
      targetKind: "instance",
      targetId: imported.instance_id,
      detail: {
        email,
        bundle_id: bundleId,
        instance_id: imported.instance_id,
      },
    });
    console.log(JSON.stringify(imported));
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (["update-app", "show-app-update"].includes(process.argv[2])) {
  try {
    const command = process.argv[2];
    const [, , , instanceId, bundleId, ...rest] = process.argv;
    if (command === "show-app-update") {
      if (!instanceId || process.argv.length !== 4)
        throw new Error("Usage: show-app-update INSTANCE_ID");
      console.log(
        JSON.stringify(
          {
            update: await readAppUpdate(
              createDb(localDatabase(db)),
              instanceId,
            ),
          },
          null,
          2,
        ),
      );
    } else {
      if (!instanceId || !bundleId)
        throw new Error("Usage: " + UPDATE_APP_USAGE);
      let derivationRef;
      let bindingsStdin = false;
      let allowStatefulStop = false;
      for (let index = 0; index < rest.length; index += 1) {
        if (rest[index] === "--bindings-stdin") {
          if (bindingsStdin) throw new Error("Usage: " + UPDATE_APP_USAGE);
          bindingsStdin = true;
          continue;
        }
        if (rest[index] === "--allow-stateful-stop") {
          if (allowStatefulStop) throw new Error("Usage: " + UPDATE_APP_USAGE);
          allowStatefulStop = true;
          continue;
        }
        if (
          rest[index] === "--derivation" &&
          rest[index + 1] !== undefined &&
          derivationRef === undefined
        ) {
          derivationRef = rest[index + 1];
          index += 1;
          continue;
        }
        throw new Error("Usage: " + UPDATE_APP_USAGE);
      }
      // Read and check the new Binding values before any update is recorded.
      const bindings = bindingsStdin ? await readUpdateBindings() : {};
      const instance = db
        .prepare(
          "SELECT owner_user_id AS owner FROM compute_instances WHERE id=? AND status='active'",
        )
        .get(instanceId);
      if (!instance) throw new Error("Instance not found");
      // The same Bindings an HTTP request is served with: a Static Web update
      // stages the new workspace's Data Ports, which the Executor wiring and
      // both data-resource switches are part of.
      const env = runtimeBindings();
      const dbClient = createDb(env.DB);
      const result = await requestAppUpdate(dbClient, env, {
        instanceId,
        ownerUserId: instance.owner,
        requestedBy: "selfhost-host-operator",
        bundleId,
        derivationRef,
        bindings,
        allowStatefulStop,
      });
      if (!result.ok) {
        const stoppedStatefulServices =
          result.code === "stateful_service_stop_not_allowed" &&
          result.detail &&
          typeof result.detail === "object" &&
          Array.isArray(result.detail.services)
            ? result.detail.services.join(", ")
            : null;
        console.error(
          stoppedStatefulServices
            ? "Update refused: " +
                result.code +
                " would stop stateful service(s) " +
                stoppedStatefulServices +
                "; pass --allow-stateful-stop to proceed"
            : "Update refused: " +
                result.code +
                (result.detail ? " " + JSON.stringify(result.detail) : ""),
        );
        process.exitCode = 1;
      } else {
        await advanceAppUpdate(dbClient, env, result.value.id).catch(
          () => undefined,
        );
        const updated = await readAppUpdate(dbClient, instanceId);
        // A Static Web update finishes in this process. The operator installed
        // a Bundle for somebody: no signed-in actor and no Binding value in the
        // record, exactly like the install event.
        if (updated?.path === "static" && updated.state === "completed") {
          const owner = db
            .prepare("SELECT email FROM user WHERE id=?")
            .get(instance.owner);
          await recordEvent(sharedDb, {
            actorUserId: null,
            action: "app.update",
            targetKind: "instance",
            targetId: instanceId,
            detail: {
              email: owner?.email ?? null,
              bundle_id: bundleId,
              instance_id: instanceId,
            },
          });
        }
        console.log(JSON.stringify({ update: updated }, null, 2));
      }
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Command failed");
    process.exitCode = 1;
  } finally {
    db.close();
  }
} else if (process.argv[2] === "repair-recovered-runs") {
  try {
    const [, , , instanceId, flag] = process.argv;
    if (
      !instanceId ||
      process.argv.length > 5 ||
      (flag !== undefined && flag !== "--apply")
    )
      throw new Error("Usage: repair-recovered-runs INSTANCE_ID [--apply]");
    console.log(
      JSON.stringify(
        await repairRecoveredRuns(
          localDatabase(db),
          instanceId,
          flag === "--apply",
        ),
        null,
        2,
      ),
    );
  } finally {
    db.close();
  }
} else {
  if (process.argv.length > 2) throw new Error("Unknown Coordinator command");
  const listenHost = process.env.HOST ?? "127.0.0.1";
  let access;
  try {
    access = authConfig(process.env);
    if (access.methods.includes("no_auth")) {
      assertLocalOnly({
        listenHost,
        originHost: origin.hostname,
        proxy: access.proxy,
      });
      // The fixed local owner is the installation's one user.
      if (db.prepare("SELECT count(*) AS n FROM user").get().n !== 1)
        throw new Error(
          "no_auth requires exactly one user; create the owner with create-owner",
        );
    }
  } catch (error) {
    db.close();
    throw error;
  }
  const { mail, proxy } = access;
  // A session that depended on a method the host no longer enables ends now.
  for (const method of ["trusted_proxy", "no_auth"]) {
    if (!access.methods.includes(method))
      db.prepare(
        "DELETE FROM session WHERE id IN (SELECT session_id FROM selfhost_session_methods WHERE method=?)",
      ).run(method);
  }
  // Headers only the trusted proxy may set. They are removed from every other
  // request, and from every request to an application host.
  const proxyHeaders = [proxy.clientAddressHeader, proxy.identity?.header].filter(
    Boolean,
  );
  // The self-hosted PWA is served on this same origin. Without PUBLIC_APP_ORIGIN
  // and MANAGED_CLOUD_APP_ORIGIN the shared app proxy falls back to
  // https://ato.run for the pages it sends a person to (a refused start, auth
  // recovery), which leaves the install; runtimeBindings() carries both, and
  // the operator's ATO_DATA_RESOURCES=on adds the Executor bindings.
  const env = runtimeBindings();
  const surfaces = selfhostSurfaces(
    env,
    appsHost,
    runnerIngressOrigins(
      process.env.ATO_RUNNER_INGRESS_ORIGIN,
      process.env.ATO_RUNNER_INGRESS_ORIGINS,
    ),
  );
  const app = selfhostApp(env, appsHost, {
    methods: access.methods,
    auto: access.auto,
    trustedProxy: proxy.identity
      ? {
          provider: proxy.identity.provider,
          verify: identityVerifier(proxy.identity, proxy.clientAddressHeader),
        }
      : undefined,
    sendSignInCode: mail
      ? (to, code) =>
          sendMail(mail, {
            to,
            subject: "Your Ato sign-in code",
            text: `Your sign-in code for ${origin.host} is ${code}. It expires in 10 minutes. If you did not request it, you can ignore this message.\n`,
          })
      : undefined,
    // The administrator's alternative to a setup code. One message, no code,
    // token or parameterised link: it says who created an account and where
    // the person enters this address to receive a sign-in code.
    sendInvitation: mail
      ? (to) =>
          sendMail(mail, {
            to,
            subject: `Ato のアカウント / Your Ato account (${origin.host})`,
            text:
              `${origin.host} に Ato のアカウントが作成されました。${origin.origin}/ を開き、このメールアドレスを入力すると、サインインのコードが届きます。\n\n` +
              `An Ato account was created for you at ${origin.host}. Open ${origin.origin}/ and enter this address to receive a sign-in code.\n`,
          })
      : undefined,
  }).route(
    "/v1/selfhost/surfaces",
    surfaces.control,
  );
  // `proxySocket` marks the listener only the trusted reverse proxy can reach.
  // The listener module owns the one request builder and the one upgrade
  // handler, so an HTTP request and a WebSocket handshake are admitted by the
  // same gateway path; a management-origin upgrade stays closed.
  const wsRecheckMs = Number(
    process.env.ATO_SELFHOST_WS_RECHECK_MS ?? String(30_000),
  );
  if (!Number.isInteger(wsRecheckMs) || wsRecheckMs < 50)
    throw new Error("Invalid ATO_SELFHOST_WS_RECHECK_MS");
  function createListener(app, bindings, surfaces, proxySocket = false) {
    return createCoordinatorListener({
      app,
      bindings,
      surfaces,
      proxySocket,
      env,
      origin,
      proxy,
      proxyHeaders,
      wsRecheckMs,
    });
  }
  const port = Number(process.env.PORT ?? "8787");
  if (!Number.isInteger(port) || port < 0 || port > 65535)
    throw new Error("Invalid PORT");
  const server = createListener(app, env, surfaces);
  const listeners = [server];
  if (process.env.CAPSULE_VALIDATOR_AGENT_TOKEN_FILE) {
    const token = readFileSync(
      process.env.CAPSULE_VALIDATOR_AGENT_TOKEN_FILE,
      "utf8",
    ).trim();
    if (token.length < 32 || token.length > 256 || /\s/.test(token))
      throw new Error("Invalid validator secret file");
    const validatorPort = Number(process.env.VALIDATOR_PORT ?? "8788");
    if (
      !Number.isInteger(validatorPort) ||
      validatorPort < 1 ||
      validatorPort > 65535
    )
      throw new Error("Invalid VALIDATOR_PORT");
    const validator = createListener(validatorApp(), {
      ...env,
      CAPSULE_VALIDATOR_AGENT_TOKEN: token,
    });
    validator.listen(validatorPort, "127.0.0.1");
    listeners.push(validator);
  }
  if (proxy.socket) {
    try {
      if (lstatSync(proxy.socket).isSocket()) unlinkSync(proxy.socket);
    } catch {}
    const proxied = createListener(app, env, surfaces, true);
    // Created under umask 077: only this user can connect.
    proxied.listen(proxy.socket);
    listeners.push(proxied);
  }
  server.listen(port, listenHost, () =>
    console.log(
      `Self-hosted Coordinator listening on port ${server.address().port}`,
    ),
  );
  // Runner polling is also a wake signal. A single sweep can overlap that
  // signal safely via the existing claim fencing in the shared services.
  let pending;
  function sweep() {
    if (!pending)
      pending = reconcileInstances(env)
        .catch(() => console.error("Coordinator reconciliation failed"))
        .finally(() => {
          pending = undefined;
        });
  }
  const sweepInterval = Number(
    process.env.ATO_SELFHOST_SWEEP_MS ?? String(60_000),
  );
  if (!Number.isInteger(sweepInterval) || sweepInterval < 50)
    throw new Error("Invalid ATO_SELFHOST_SWEEP_MS");
  const timer = setInterval(sweep, sweepInterval);
  sweep();
  async function shutdown() {
    clearInterval(timer);
    await Promise.all(
      listeners.map((listener) => new Promise((done) => listener.close(done))),
    );
    await pending;
    db.close();
  }
  for (const signal of ["SIGTERM", "SIGINT"]) process.once(signal, shutdown);
}
