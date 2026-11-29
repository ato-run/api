import { DatabaseSync } from "node:sqlite";
import { randomBytes, createHash } from "node:crypto";
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

// The shared routes use Drizzle's D1 driver. Translate just its SQL API to
// the single local SQLite writer; a batch must never yield between statements.
export function localDatabase(db) {
  class Statement {
    constructor(sql, args = []) {
      this.sql = sql;
      this.args = args;
    }

    bind(...args) {
      return new Statement(
        this.sql,
        args.map((value) =>
          Array.isArray(value) ? new Uint8Array(value) : value,
        ),
      );
    }

    execute() {
      const stmt = db.prepare(this.sql);
      const before = db.prepare("SELECT total_changes() AS n").get().n;
      const results = stmt.all(...this.args);
      const { n, rowid } = db
        .prepare("SELECT total_changes() AS n, last_insert_rowid() AS rowid")
        .get();
      return {
        success: true,
        results,
        meta: { changes: n - before, last_row_id: rowid },
      };
    }

    async run() {
      return this.execute();
    }
    async all() {
      return this.execute();
    }

    async raw(options = {}) {
      const stmt = db.prepare(this.sql);
      stmt.setReturnArrays(true);
      const rows = stmt.all(...this.args);
      return options.columnNames
        ? [stmt.columns().map((col) => col.name), ...rows]
        : rows;
    }

    async first(column) {
      const row = db.prepare(this.sql).get(...this.args);
      if (!row) return null;
      if (column === undefined) return row;
      if (!Object.hasOwn(row, column)) throw new Error("Unknown result column");
      return row[column];
    }
  }
  return {
    prepare(sql) {
      return new Statement(sql);
    },
    async batch(statements) {
      return transaction(db, () =>
        statements.map((statement) => {
          if (!(statement instanceof Statement))
            throw new Error("Batch statements must share a database");
          return statement.execute();
        }),
      );
    },
  };
}

export function transaction(db, work) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const value = work();
    db.exec("COMMIT");
    return value;
  } catch (error) {
    if (db.isTransaction) db.exec("ROLLBACK");
    throw error;
  }
}

/**
 * Open the Coordinator's database file without installing a schema and without
 * the release hash check openStorage() owns. The explicit migrate-schema
 * command needs the file alone so it can inspect and re-stamp it; the server
 * path always goes through openStorage().
 * @param {string} directory the installation's data directory
 */
export function openCoordinatorDatabase(directory) {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(join(directory, "coordinator.sqlite"));
  db.exec(
    "PRAGMA busy_timeout=10000; PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON",
  );
  return db;
}

export function openStorage(directory) {
  const db = openCoordinatorDatabase(directory);
  try {
    // The distribution ships the derived self-hosted schema and nothing else;
    // there is no hosted migration journal to replay.
    const schema = readFileSync(new URL("schema.sql", import.meta.url), "utf8");
    const version = createHash("sha256").update(schema).digest("hex");
    return transaction(db, () => {
      const initialized = db
        .prepare(
          "SELECT 1 FROM sqlite_master WHERE type='table' AND name='selfhost_install'",
        )
        .get();
      if (!initialized) {
        // Existing foreign/stale databases must never be adopted or overwritten.
        if (db.prepare("SELECT 1 FROM sqlite_master LIMIT 1").get())
          throw new Error("Expected an empty Coordinator database");
        db.exec(schema);
        db.exec(
          "CREATE TABLE selfhost_install (id INTEGER PRIMARY KEY CHECK (id=1), schema_hash TEXT NOT NULL, auth_secret TEXT NOT NULL, control_secret TEXT NOT NULL)",
        );
        db.prepare("INSERT INTO selfhost_install VALUES (1, ?, ?, ?)").run(
          version,
          randomBytes(32).toString("hex"),
          randomBytes(32).toString("hex"),
        );
      }
      // State the Coordinator owns (tables and columns added after the first
      // release) is applied on every start; see applySelfhostStartupSchema().
      applySelfhostStartupSchema(db);
      const config = db
        .prepare("SELECT * FROM selfhost_install WHERE id=1")
        .get();
      if (config?.schema_hash !== version)
        throw new Error(
          'Coordinator schema differs from this release; run "migrate-schema" on the host (see the upgrade notes) before starting',
        );
      // Independent installations keep service-group state on the owned Runner.
      // An existing operator decision still takes precedence on every restart.
      db.exec(`INSERT INTO platform_flags(flag, enabled, reason, updated_by)
        VALUES ('persistent_state_volumes', 1, 'Store service-group state on the owned Runner', 'selfhost-bootstrap')
        ON CONFLICT(flag) DO NOTHING`);
      return {
        db,
        authSecret: config.auth_secret,
        controlSecret: config.control_secret,
      };
    });
  } catch (error) {
    db.close();
    throw error;
  }
}

/**
 * The Coordinator's own run-time state. These tables and columns were added
 * after the first release, so a fresh database gets them here too instead of
 * from the shipped schema: creating them on every start is what upgrades an
 * existing installation. Nothing here changes the hashed shipped schema.
 * @param {import("node:sqlite").DatabaseSync} db
 */
export function applySelfhostStartupSchema(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_surface_grants (
    ticket_hash TEXT PRIMARY KEY, cookie_hash TEXT UNIQUE,
    instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL REFERENCES session(id) ON DELETE CASCADE,
    ticket_expires INTEGER NOT NULL, expires INTEGER NOT NULL
  )`);
  // Identity delivery: the host administrator decides, per Instance,
  // whether the app gateway tells the app who is using it, in which
  // headers, and how an account is derived when none was linked.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_app_identity (
    instance_id TEXT PRIMARY KEY REFERENCES compute_instances(id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK (mode IN ('none','headers')),
    account_header TEXT NOT NULL,
    email_header TEXT,
    auto_account TEXT NOT NULL CHECK (auto_account IN ('none','email','email_local')),
    provision_path TEXT,
    auto_domain TEXT,
    updated_at INTEGER NOT NULL
  )`);
  // Where the app expects the Coordinator's account-provisioning request,
  // and the address domain automatic mapping is limited to. Added after
  // the identity table shipped, so an existing installation gains them by
  // starting this version; nothing in the hashed baseline changes.
  const appIdentityColumns = new Set(
    db
      .prepare("PRAGMA table_info(selfhost_app_identity)")
      .all()
      .map((column) => column.name),
  );
  if (!appIdentityColumns.has("provision_path"))
    db.exec("ALTER TABLE selfhost_app_identity ADD COLUMN provision_path TEXT");
  if (!appIdentityColumns.has("auto_domain"))
    db.exec("ALTER TABLE selfhost_app_identity ADD COLUMN auto_domain TEXT");
  // Whether this installation's management origin may frame an Instance's
  // App: `app` (the default, no row) keeps the App's own headers, `allow`
  // replaces X-Frame-Options and frame-ancestors with that one origin. Set
  // by the host CLI; created here so an existing installation gains it by
  // starting this version.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_app_embed (
    instance_id TEXT PRIMARY KEY REFERENCES compute_instances(id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK (mode IN ('app','allow')),
    updated_at INTEGER NOT NULL
  )`);
  // What the App itself said about being framed, as of its last forwarded
  // HTML document: 0 when its own headers refuse this installation's
  // management origin, 1 when they admit it. The workspace asks before it
  // frames, so an App it cannot frame is opened in the browser instead of
  // showing the browser's blocked-frame page. Written only when the answer
  // changes; a Static Web App has no row (the platform owns its framing).
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_app_frame_observed (
    instance_id TEXT PRIMARY KEY REFERENCES compute_instances(id) ON DELETE CASCADE,
    frameable INTEGER NOT NULL CHECK (frameable IN (0,1)),
    observed_at INTEGER NOT NULL
  )`);
  // One verified account per person per Instance. The UNIQUE constraint on
  // the account is what makes two people unable to collide on it.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_app_accounts (
    instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    account TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('admin','auto')),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (instance_id, user_id),
    UNIQUE (instance_id, account)
  )`);
  // The result of asking an App to create one person's account. The
  // Coordinator owns the retry: a row that is not provisioned is attempted
  // again when the person opens the App, when they read /v1/selfhost/me,
  // and from the host CLI. last_error is an operator-readable code and
  // never a credential. A revocation failure is recorded here too, with
  // the "revoke:" prefix the CLI retries.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_app_account_provisions (
    instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('provisioned','pending','failed')),
    account TEXT NOT NULL,
    last_error TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (instance_id, user_id)
  )`);
  // The Coordinator as an OpenID Provider for the Apps it hosts: one
  // client per Instance (its redirect target is that Instance's app
  // origin), the single-use authorization codes and bearer tokens it
  // issues, and the one RS256 key those tokens are signed with. A row is
  // added after the first release, so an existing installation gains the
  // tables by starting this version.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_oidc_clients (
    instance_id TEXT PRIMARY KEY REFERENCES compute_instances(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL UNIQUE,
    secret_hash TEXT NOT NULL,
    auto_account TEXT NOT NULL CHECK (auto_account IN ('none','email','email_local')),
    deliver_email INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  )`);
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_oidc_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    account TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    nonce TEXT,
    code_challenge TEXT,
    scope TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
  )`);
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_oidc_tokens (
    token_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    account TEXT NOT NULL,
    scope TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  )`);
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_oidc_keys (
    kid TEXT PRIMARY KEY,
    private_key TEXT NOT NULL,
    public_jwk TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`);
  // Sign-in state added after the first release. Created here on every
  // start, so an existing installation gains the tables by starting the
  // new version; nothing in the hashed baseline changes.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_identity_links (
    provider TEXT NOT NULL, subject TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (provider, subject)
  )`);
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_session_methods (
    session_id TEXT PRIMARY KEY REFERENCES session(id) ON DELETE CASCADE,
    method TEXT NOT NULL, provider TEXT, subject TEXT,
    checked_at INTEGER NOT NULL
  )`);
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_pairing_codes (
    code_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  )`);
  // The operating organization's branding: one row, set by the host
  // administrator and read by the shell before sign-in. The images live
  // in this installation's SQLite, never on an external service.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_branding (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    display_name TEXT, page_title TEXT, accent_color TEXT,
    logo BLOB, logo_type TEXT, logo_sha256 TEXT,
    favicon BLOB, favicon_type TEXT, favicon_sha256 TEXT,
    updated_at INTEGER NOT NULL
  )`);
  // The host administrator's accounts: a short title for display and
  // management (it grants nothing), the suspension that refuses access
  // without deleting anything, the installation's first administrator, and
  // one row for every management action. Each is created on every start,
  // so an existing installation gains them by starting the new version.
  // The Library's add sources: the ordered ways a person may add an App.
  // One row, stored as JSON so the administrator's order survives; no row
  // means the built-in import, which is what a fresh installation shows.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_library_sources (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    sources_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`);
  // The workspace's built-in app presets: which Instance the installation
  // shows as Ato Mail. One row, stored as JSON like the Library's add
  // sources; no row means every preset is unset. Set by the host CLI.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_workspace_presets (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    presets_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`);
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_user_profiles (
    user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE,
    title TEXT,
    instructions TEXT,
    updated_at TEXT NOT NULL
  )`);
  // The instructions were added after the profile table shipped. A fresh
  // installation gets the column above; an existing one gains it here.
  const profileColumns = new Set(
    db
      .prepare("PRAGMA table_info(selfhost_user_profiles)")
      .all()
      .map((column) => column.name),
  );
  if (!profileColumns.has("instructions"))
    db.exec("ALTER TABLE selfhost_user_profiles ADD COLUMN instructions TEXT");
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_user_suspensions (
    user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE,
    suspended_at TEXT NOT NULL,
    suspended_by TEXT
  )`);
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_host_owner (
    user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE
  )`);
  // Never holds a secret value: detail_json is what the administrator did,
  // never the password, code or token they did it with. actor_session_id is
  // the session a REST caller acted from, so an action can be tied to the
  // operator's own named session; a CLI action has none.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_admin_events (
    id TEXT PRIMARY KEY,
    actor_user_id TEXT,
    actor_session_id TEXT,
    action TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    detail_json TEXT,
    created_at TEXT NOT NULL
  )`);
  const adminEventColumns = new Set(
    db
      .prepare("PRAGMA table_info(selfhost_admin_events)")
      .all()
      .map((column) => column.name),
  );
  if (!adminEventColumns.has("actor_session_id"))
    db.exec(
      "ALTER TABLE selfhost_admin_events ADD COLUMN actor_session_id TEXT",
    );
  db.exec(`CREATE INDEX IF NOT EXISTS selfhost_admin_events_created
    ON selfhost_admin_events (created_at DESC)`);
  // A one-time hand-over code for one account. Only the hash is stored, a
  // row replaces any earlier one for the same person, and spending it
  // deletes it: one code, one use.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_setup_codes (
    code_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  )`);
  // The label a person gave one of their own sessions ("Hermes (host-b)").
  // The session row itself is Better Auth's; this only names it.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_session_labels (
    session_id TEXT PRIMARY KEY REFERENCES session(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`);
  // A Port may declare who provides its Resource. The declaration is part of
  // the imported App's Schema, and the Runtime reads it from here instead of
  // re-reading the bundle: this installation's per-person provisioning
  // happens on first use, long after the import's workspace is gone.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_port_provisions (
    schema_id TEXT NOT NULL REFERENCES compute_schemas(id) ON DELETE CASCADE,
    port_name TEXT NOT NULL,
    provision TEXT NOT NULL CHECK (provision IN ('personal','organization')),
    PRIMARY KEY (schema_id, port_name)
  )`);
  // The organization-owned Resource one shared App uses for one Port.
  // Every CURRENT member of the organization is connected to the same row;
  // it is created once per (organization, Instance, Port) and found again on
  // every later request. A NULL resource_id is the creation claim: the
  // request that inserts it creates the Resource and fills it in, so two
  // simultaneous first requests can never create two Resources.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_org_port_resources (
    organization_id TEXT NOT NULL,
    instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
    port_name TEXT NOT NULL,
    resource_id TEXT REFERENCES data_resources(id) ON DELETE CASCADE,
    PRIMARY KEY (organization_id, instance_id, port_name)
  )`);
  // The Data Explorer's own arrangement: the folder tree of each owner
  // scope, the folder each Resource is placed in, and each person's default
  // App per Resource. A folder grants nothing and a placement changes no
  // ownership, Binding or Grant row; a Resource with no placement (or one
  // whose placement sits in another scope) stays at its scope's root, and
  // deleting a folder moves its Resources to the parent. Created here on
  // every start, so an existing installation gains the tables by starting
  // the new version; nothing in the hashed baseline changes.
  db.exec(`CREATE TABLE IF NOT EXISTS data_explorer_folders (
    id TEXT PRIMARY KEY NOT NULL,
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('user','organization')),
    scope_id TEXT NOT NULL,
    parent_id TEXT REFERENCES data_explorer_folders(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    name_key TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`);
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS data_explorer_folders_sibling_name
    ON data_explorer_folders (scope_kind, scope_id, COALESCE(parent_id, ''), name_key)`);
  db.exec(`CREATE TABLE IF NOT EXISTS data_explorer_placements (
    resource_id TEXT PRIMARY KEY NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
    folder_id TEXT NOT NULL REFERENCES data_explorer_folders(id) ON DELETE CASCADE,
    placed_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`);
  db.exec(`CREATE TABLE IF NOT EXISTS data_explorer_default_apps (
    user_id TEXT NOT NULL,
    resource_id TEXT NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
    instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (user_id, resource_id)
  )`);
  // One resumable in-place app update per Instance. The table is the
  // update's cursor: the Coordinator's sweep advances it, so a restart
  // resumes exactly where the last step committed.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_app_updates (
    id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
    from_import_id TEXT NOT NULL,
    from_schema_id TEXT NOT NULL,
    to_bundle_id TEXT NOT NULL,
    to_derivation_ref TEXT NOT NULL,
    to_import_id TEXT,
    to_schema_id TEXT,
    checkpoint_revision_id TEXT,
    checkpoint_operation_id TEXT,
    restore_operation_id TEXT,
    adoption_id TEXT,
    verification_job_id TEXT,
    state TEXT NOT NULL,
    failure_code TEXT,
    previous_policy_json TEXT,
    binding_config_encrypted TEXT,
    stop_requested INTEGER NOT NULL DEFAULT 0,
    candidate_launched INTEGER NOT NULL DEFAULT 0,
    advancer TEXT,
    advancing_until TEXT,
    path TEXT,
    replaced_services_json TEXT,
    stopped_services_json TEXT,
    service_replacement_id TEXT,
    reverse_replacement_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`);
  // A row is advanced by one caller at a time across processes. These
  // columns were added after the first release, so an existing
  // installation gains them by starting the new version; the CREATE above
  // gives a fresh one the same shape.
  const appUpdateColumns = new Set(
    db
      .prepare("PRAGMA table_info(selfhost_app_updates)")
      .all()
      .map((column) => column.name),
  );
  if (!appUpdateColumns.has("advancer"))
    db.exec("ALTER TABLE selfhost_app_updates ADD COLUMN advancer TEXT");
  if (!appUpdateColumns.has("advancing_until"))
    db.exec(
      "ALTER TABLE selfhost_app_updates ADD COLUMN advancing_until TEXT",
    );
  // Which way the update replaced the program ('services' for a live Run
  // whose changed stateless services were swapped, 'run' for the full
  // stop/checkpoint/launch path), and what that path replaced or stopped.
  if (!appUpdateColumns.has("path"))
    db.exec("ALTER TABLE selfhost_app_updates ADD COLUMN path TEXT");
  if (!appUpdateColumns.has("replaced_services_json"))
    db.exec(
      "ALTER TABLE selfhost_app_updates ADD COLUMN replaced_services_json TEXT",
    );
  if (!appUpdateColumns.has("stopped_services_json"))
    db.exec(
      "ALTER TABLE selfhost_app_updates ADD COLUMN stopped_services_json TEXT",
    );
  if (!appUpdateColumns.has("service_replacement_id"))
    db.exec(
      "ALTER TABLE selfhost_app_updates ADD COLUMN service_replacement_id TEXT",
    );
  if (!appUpdateColumns.has("reverse_replacement_id"))
    db.exec(
      "ALTER TABLE selfhost_app_updates ADD COLUMN reverse_replacement_id TEXT",
    );
  // Service replacements wait for a Runner report, exactly like a volume
  // operation: the row is the pending directive until the report arrives.
  // Created here so an existing installation gains it by starting this
  // version; a hosted deployment never creates or reads it.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_service_replacements (
    id TEXT PRIMARY KEY,
    update_id TEXT NOT NULL REFERENCES selfhost_app_updates(id) ON DELETE CASCADE,
    direction TEXT NOT NULL CHECK (direction IN ('forward','reverse')),
    run_id TEXT NOT NULL,
    lease_id TEXT NOT NULL,
    instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
    services_json TEXT NOT NULL,
    launch_spec_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','completed','failed')),
    report_services_json TEXT,
    error_json TEXT,
    deadline_at TEXT NOT NULL,
    reported_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`);
  db.exec(`CREATE INDEX IF NOT EXISTS selfhost_service_replacements_pending
    ON selfhost_service_replacements (run_id, lease_id) WHERE status = 'pending'`);
  // The guard row an all-or-nothing switch inserts only when its preceding
  // compare-and-set changed nothing: CHECK(ok = 1) aborts the transaction.
  db.exec(`CREATE TABLE IF NOT EXISTS selfhost_app_update_cas_guard (
    ok INTEGER NOT NULL CHECK (ok = 1)
  )`);
  // One non-terminal update per Instance. A finished row is history.
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS selfhost_app_updates_one_active
    ON selfhost_app_updates (instance_id)
    WHERE state NOT IN ('completed', 'failed')`);
}
