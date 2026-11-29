// The explicit schema migration for a self-hosted installation created by an
// earlier release. The Coordinator never migrates implicitly: openStorage()
// refuses a database whose stored schema hash is not this release's, and this
// command is the operator's deliberate step between stopping the old release
// and starting the new one.
//
// Safety rule: the command only ever re-stamps a database that already holds
// every object of the shipped schema with byte-identical SQL. It never creates,
// alters or drops a shipped object, and it never drops the hosted surpluses an
// older installation carries (their rows are data this command does not own).
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { openCoordinatorDatabase, transaction } from "./sqlite.mjs";

/**
 * The schema hashes this release can migrate from, and what each one was.
 * Adding an entry is the claim that its installation holds every object of
 * this release's schema (the command verifies that before it re-stamps).
 */
export const KNOWN_PREDECESSOR_SCHEMAS = Object.freeze({
  "e9e3142b31232d651b618d8cadd606a0ce235d056da579dab3ad47080fb1d5ce":
    "hosted schema with the D1 migration journal (releases up to 61b2781e6)",
});

export const SELFHOST_INSTALL_TABLE = "selfhost_install";
export const SELFHOST_SCHEMA_MIGRATIONS_TABLE = "selfhost_schema_migrations";

// Objects whose name starts with this are the Coordinator's own run-time state
// (created by applySelfhostStartupSchema()), not part of the shipped schema.
const COORDINATOR_STATE_PREFIX = "selfhost_";
const SCHEMA_OBJECT_TYPES = ["table", "index", "trigger", "view"];
const REFUSAL_LIMIT = 20;

/**
 * @param {string} schemaSql
 * @returns {string} the hash stored in selfhost_install.schema_hash
 */
export function schemaHash(schemaSql) {
  return createHash("sha256").update(schemaSql).digest("hex");
}

/**
 * The hash the installation recorded when it was created, or null when this is
 * not an initialized Coordinator database.
 * @param {import("node:sqlite").DatabaseSync} db
 * @returns {string | null}
 */
export function readStoredSchemaHash(db) {
  const installed = db
    .prepare(
      "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
    )
    .get(SELFHOST_INSTALL_TABLE);
  if (!installed) return null;
  const row = db
    .prepare("SELECT schema_hash FROM selfhost_install WHERE id = 1")
    .get();
  return row?.schema_hash ?? null;
}

/**
 * Every object that makes up a schema, keyed by type and name. SQLite's own
 * bookkeeping, auto-indexes (whose sql is null) and internal names are not
 * part of the product schema.
 * @param {import("node:sqlite").DatabaseSync} db
 */
export function readSchemaObjects(db) {
  const objects = new Map();
  for (const row of db
    .prepare(
      "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE type IN ('table','index','trigger','view')",
    )
    .all()) {
    if (!row.sql) continue;
    if (row.name.startsWith("sqlite_")) continue;
    objects.set(row.type + "\u0000" + row.name, {
      type: row.type,
      name: row.name,
      table: row.tbl_name,
      sql: row.sql,
    });
  }
  return objects;
}

/**
 * Every shipped object missing from the installed database or stored under a
 * different SQL text. These are the only differences that block the migration:
 * the command's safety rule is that the installation already holds the whole
 * shipped schema exactly.
 * @param {{ installed: Map<string, object>, shipped: Map<string, object> }} input
 */
export function compareSchemaObjects({ installed, shipped }) {
  const missing = [];
  const differing = [];
  for (const [key, expected] of shipped) {
    const actual = installed.get(key);
    if (!actual) missing.push(expected);
    else if (actual.sql !== expected.sql) differing.push(expected);
  }
  const order = (left, right) =>
    left.type.localeCompare(right.type) ||
    left.name.localeCompare(right.name);
  return { missing: missing.sort(order), differing: differing.sort(order) };
}

/**
 * Objects the installed database holds that the shipped schema does not and
 * the Coordinator's own start-up DDL did not create. The hosted platform's
 * tables are the expected surplus; nothing here is dropped.
 * @param {{ installed: Map<string, object>, shipped: Map<string, object> }} input
 */
export function readSurplusObjects({ installed, shipped }) {
  const surplus = [];
  for (const [key, object] of installed) {
    if (shipped.has(key)) continue;
    if (object.name.startsWith(COORDINATOR_STATE_PREFIX)) continue;
    surplus.push(object);
  }
  return surplus.sort(
    (left, right) =>
      left.type.localeCompare(right.type) ||
      left.name.localeCompare(right.name),
  );
}

/**
 * @param {import("node:sqlite").DatabaseSync} db
 * @param {string} table a table name read from sqlite_master
 */
export function tableRowCount(db, table) {
  return db
    .prepare('SELECT COUNT(*) AS n FROM "' + table.replace(/"/g, '""') + '"')
    .get().n;
}

/**
 * @param {string} dataDir the installation's data directory
 * @param {string} fromHash the schema hash being replaced
 */
export function backupPathFor(dataDir, fromHash) {
  return join(
    dataDir,
    "coordinator.pre-migrate-" + fromHash.slice(0, 8) + ".sqlite",
  );
}

function describeObject(object) {
  return object.type + " " + object.name;
}

function listObjects(objects) {
  return objects
    .slice(0, REFUSAL_LIMIT)
    .map((object) => "  " + describeObject(object))
    .concat(
      objects.length > REFUSAL_LIMIT
        ? ["  ... " + (objects.length - REFUSAL_LIMIT) + " more"]
        : [],
    );
}

function refusal(lines, extra = {}) {
  return { exitCode: 1, status: "refused", lines: [...lines, "nothing was changed"], ...extra };
}

/**
 * Migrate one installation. The predecessor map is a parameter so a test can
 * inject one; the command always uses KNOWN_PREDECESSOR_SCHEMAS.
 *
 * @param {{
 *   dataDir: string,
 *   schemaSql: string,
 *   predecessors?: Record<string, string>,
 *   dryRun?: boolean,
 *   appliedAt?: () => string,
 * }} input
 * @returns {{
 *   exitCode: number,
 *   status: string,
 *   lines: string[],
 *   storedHash?: string | null,
 *   currentHash?: string,
 *   missing?: object[],
 *   differing?: object[],
 *   surplus?: object[],
 *   backupFile?: string,
 * }}
 */
export function migrateSchema({
  dataDir,
  schemaSql,
  predecessors = KNOWN_PREDECESSOR_SCHEMAS,
  dryRun = false,
  appliedAt = () => new Date().toISOString(),
}) {
  const db = openCoordinatorDatabase(dataDir);
  try {
    return migrateOpenDatabase({
      db,
      dataDir,
      schemaSql,
      predecessors,
      dryRun,
      appliedAt,
    });
  } finally {
    db.close();
  }
}

/**
 * The migration body, on an already open database. Exported so a test can hand
 * it a database it built itself.
 * @param {Parameters<typeof migrateSchema>[0] & { db: import("node:sqlite").DatabaseSync }}
 */
export function migrateOpenDatabase({
  db,
  dataDir,
  schemaSql,
  predecessors = KNOWN_PREDECESSOR_SCHEMAS,
  dryRun = false,
  appliedAt = () => new Date().toISOString(),
}) {
  const currentHash = schemaHash(schemaSql);
  const storedHash = readStoredSchemaHash(db);
  if (storedHash === null) {
    return {
      exitCode: 1,
      status: "uninitialized",
      lines: [
        "this is not an initialized Coordinator database (no " +
          SELFHOST_INSTALL_TABLE +
          " table)",
        "nothing was changed",
      ],
    };
  }
  if (storedHash === currentHash) {
    return {
      exitCode: 0,
      status: "current",
      lines: [
        "schema is current (" + currentHash + ")",
        "nothing was changed",
      ],
      storedHash,
      currentHash,
    };
  }
  if (!Object.hasOwn(predecessors, storedHash)) {
    return {
      exitCode: 1,
      status: "unknown-predecessor",
      lines: [
        "the database stores the schema hash " +
          storedHash +
          ", and this release cannot migrate from it",
        "nothing was changed",
      ],
      storedHash,
      currentHash,
    };
  }

  const shippedDatabase = new DatabaseSync(":memory:");
  try {
    shippedDatabase.exec(schemaSql);
    const shipped = readSchemaObjects(shippedDatabase);
    const installed = readSchemaObjects(db);
    const { missing, differing } = compareSchemaObjects({
      installed,
      shipped,
    });
    const surplus = readSurplusObjects({ installed, shipped });
    if (missing.length || differing.length) {
      const lines = [
        "the installed database does not already hold this release's schema; refusing to re-stamp it",
        "missing or differing objects: " +
          (missing.length + differing.length) +
          " (" +
          missing.length +
          " missing, " +
          differing.length +
          " differing)",
      ];
      if (missing.length)
        lines.push("missing objects (" + missing.length + "):", ...listObjects(missing));
      if (differing.length)
        lines.push("differing objects (" + differing.length + "):", ...listObjects(differing));
      return refusal(lines, {
        status: "verification-failed",
        storedHash,
        currentHash,
        missing,
        differing,
        surplus,
      });
    }

    const surplusTables = surplus.filter((object) => object.type === "table");
    const surplusOther = surplus.length - surplusTables.length;
    const lines = [
      "surplus objects left in place: " +
        surplus.length +
        " (" +
        surplusTables.length +
        " tables, " +
        surplusOther +
        " other objects)",
      ...surplusTables.map(
        (table) =>
          "  table " +
          table.name +
          " (" +
          tableRowCount(db, table.name) +
          " rows)",
      ),
      "these objects are not part of this release's schema; left in place; no data was removed",
    ];
    const backupFile = backupPathFor(dataDir, storedHash);
    if (dryRun) {
      lines.push(
        "--dry-run: would back up the database to " + backupFile,
        "--dry-run: would record " +
          storedHash +
          " -> " +
          currentHash +
          " in " +
          SELFHOST_SCHEMA_MIGRATIONS_TABLE +
          " and update " +
          SELFHOST_INSTALL_TABLE +
          ".schema_hash",
        "--dry-run: no backup was written and nothing was changed",
      );
      return {
        exitCode: 0,
        status: "dry-run",
        lines,
        storedHash,
        currentHash,
        missing,
        differing,
        surplus,
        backupFile,
      };
    }
    if (existsSync(backupFile)) {
      return refusal(
        [...lines, "refusing to overwrite the existing backup " + backupFile],
        {
          status: "backup-exists",
          storedHash,
          currentHash,
          missing,
          differing,
          surplus,
          backupFile,
        },
      );
    }
    db.exec('VACUUM INTO ' + quoteSqlString(backupFile));
    transaction(db, () => {
      db.exec(`CREATE TABLE IF NOT EXISTS selfhost_schema_migrations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        from_hash TEXT NOT NULL,
        to_hash TEXT NOT NULL,
        applied_at TEXT NOT NULL,
        backup_file TEXT NOT NULL,
        surplus_objects INTEGER NOT NULL
      )`);
      db.prepare(
        "INSERT INTO selfhost_schema_migrations (from_hash,to_hash,applied_at,backup_file,surplus_objects) VALUES (?,?,?,?,?)",
      ).run(storedHash, currentHash, appliedAt(), backupFile, surplus.length);
      const changed = db
        .prepare(
          "UPDATE selfhost_install SET schema_hash = ? WHERE id = 1 AND schema_hash = ?",
        )
        .run(currentHash, storedHash).changes;
      if (changed !== 1)
        throw new Error(
          "the stored schema hash changed while migrating; nothing was changed",
        );
    });
    lines.push(
      "migrated the Coordinator schema",
      "  backup: " + backupFile,
      "  from: " + storedHash,
      "  to:   " + currentHash,
      "surplus objects remain left in place; no data was removed",
    );
    return {
      exitCode: 0,
      status: "migrated",
      lines,
      storedHash,
      currentHash,
      missing,
      differing,
      surplus,
      backupFile,
    };
  } finally {
    shippedDatabase.close();
  }
}

/**
 * A single-quoted SQL string literal; VACUUM INTO takes a file name, not a
 * bound parameter.
 * @param {string} value
 */
function quoteSqlString(value) {
  return "'" + value.replace(/'/g, "''") + "'";
}
