/**
 * The explicit host command that moves an existing installation from the old
 * hosted schema hash to this release's self-hosted schema hash.
 *
 * The public tests build every installation they need from the schema this
 * distribution actually ships (dist/selfhost/schema.sql); the one test through
 * the real entry starts the built Coordinator and reads its refusal. The
 * functions take the predecessor map as a parameter, so a test injects a fake
 * predecessor instead of the hosted one.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import {
  backupPathFor,
  migrateSchema,
  schemaHash,
} from "./schema-migration.mjs";

const root = resolve(".");
const shippedSchemaPath = join(root, "dist/selfhost/schema.sql");
const schemaSql = await readFile(shippedSchemaPath, "utf8");
const FAKE_PREDECESSOR_HASH = "0123456789abcdef".repeat(4);
const PREDECESSORS = { [FAKE_PREDECESSOR_HASH]: "a test predecessor" };
const UNKNOWN_HASH = "f".repeat(64);

async function scratch(t) {
  const directory = await mkdtemp(join(root, ".tmp/schema-migration-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

function databasePath(directory) {
  return join(directory, "coordinator.sqlite");
}

/**
 * An installation made of exactly this release's shipped schema, stamped with
 * a schema hash of the test's choice, as an earlier release left it.
 */
async function installation(t, { storedHash = FAKE_PREDECESSOR_HASH } = {}) {
  const directory = await scratch(t);
  const db = new DatabaseSync(databasePath(directory));
  try {
    db.exec(schemaSql);
    db.exec(
      "CREATE TABLE selfhost_install (id INTEGER PRIMARY KEY CHECK (id=1), schema_hash TEXT NOT NULL, auth_secret TEXT NOT NULL, control_secret TEXT NOT NULL)",
    );
    db.prepare("INSERT INTO selfhost_install VALUES (1,?,?,?)").run(
      storedHash,
      "auth-secret",
      "control-secret",
    );
  } finally {
    db.close();
  }
  return directory;
}

function readInstallation(directory) {
  const db = new DatabaseSync(databasePath(directory));
  try {
    const hash = db
      .prepare("SELECT schema_hash FROM selfhost_install WHERE id=1")
      .get()?.schema_hash;
    const migrations = db
      .prepare(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='selfhost_schema_migrations'",
      )
      .get()
      ? db
          .prepare(
            "SELECT from_hash,to_hash,applied_at,backup_file,surplus_objects,id FROM selfhost_schema_migrations ORDER BY id",
          )
          .all()
      : [];
    const tables = new Set(
      db
        .prepare("SELECT name FROM sqlite_master WHERE type='table'")
        .all()
        .map((row) => row.name),
    );
    return { hash, migrations, tables };
  } finally {
    db.close();
  }
}

function tableRows(directory, table) {
  const db = new DatabaseSync(databasePath(directory));
  try {
    return db.prepare('SELECT * FROM "' + table + '"').all();
  } finally {
    db.close();
  }
}

function tableRowCount(directory, table) {
  return tableRows(directory, table).length;
}

function backupFiles(directory) {
  return readdir(directory).then((names) =>
    names.filter((name) => name.startsWith("coordinator.pre-migrate-")),
  );
}

function migrate(directory, { storedHash = FAKE_PREDECESSOR_HASH, ...options } = {}) {
  return migrateSchema({
    dataDir: directory,
    schemaSql,
    predecessors: PREDECESSORS,
    ...options,
  });
}

function addSurplusTable(directory) {
  const db = new DatabaseSync(databasePath(directory));
  try {
    db.exec(
      "CREATE TABLE obsolete_hosted_table (id INTEGER PRIMARY KEY, value TEXT NOT NULL)",
    );
    db.prepare("INSERT INTO obsolete_hosted_table (value) VALUES (?), (?)").run(
      "first",
      "second",
    );
  } finally {
    db.close();
  }
}

test("a known predecessor is re-stamped after a verified backup", async (t) => {
  const directory = await installation(t);
  addSurplusTable(directory);
  const result = migrate(directory);
  assert.equal(result.exitCode, 0, result.lines.join("\n"));
  assert.equal(result.status, "migrated");
  assert.equal(result.currentHash, schemaHash(schemaSql));
  assert.deepEqual(result.missing, []);
  assert.deepEqual(result.differing, []);
  assert.deepEqual(
    result.surplus.map((object) => object.type + " " + object.name),
    ["table obsolete_hosted_table"],
  );
  assert.ok(result.lines.includes("migrated the Coordinator schema"));
  assert.ok(
    result.lines.some((line) => line.includes("left in place; no data was removed")),
  );

  // The backup exists, opens, and still carries the old hash without the
  // migration record.
  assert.equal(result.backupFile, backupPathFor(directory, FAKE_PREDECESSOR_HASH));
  assert.ok(existsSync(result.backupFile));
  const backup = new DatabaseSync(result.backupFile);
  try {
    assert.equal(
      backup.prepare("SELECT schema_hash FROM selfhost_install").get()
        .schema_hash,
      FAKE_PREDECESSOR_HASH,
    );
    assert.equal(
      backup
        .prepare(
          "SELECT 1 FROM sqlite_master WHERE type='table' AND name='selfhost_schema_migrations'",
        )
        .get(),
      undefined,
    );
    assert.equal(
      backup.prepare("SELECT COUNT(*) AS n FROM obsolete_hosted_table").get().n,
      2,
    );
  } finally {
    backup.close();
  }

  // The installation is re-stamped, has one migration row, and still holds the
  // surplus table and its rows.
  const after = readInstallation(directory);
  assert.equal(after.hash, schemaHash(schemaSql));
  assert.equal(after.migrations.length, 1);
  assert.equal(after.migrations[0].from_hash, FAKE_PREDECESSOR_HASH);
  assert.equal(after.migrations[0].to_hash, schemaHash(schemaSql));
  assert.equal(after.migrations[0].backup_file, result.backupFile);
  assert.equal(after.migrations[0].surplus_objects, 1);
  assert.ok(after.tables.has("obsolete_hosted_table"));
  assert.equal(tableRowCount(directory, "obsolete_hosted_table"), 2);

  // A second run is a no-op and writes no second backup.
  const second = migrate(directory);
  assert.equal(second.exitCode, 0);
  assert.equal(second.status, "current");
  assert.ok(second.lines.includes("schema is current (" + schemaHash(schemaSql) + ")"));
  assert.deepEqual(await backupFiles(directory), [
    "coordinator.pre-migrate-" + FAKE_PREDECESSOR_HASH.slice(0, 8) + ".sqlite",
  ]);
});

test("an unknown stored hash is refused and nothing changes", async (t) => {
  const directory = await installation(t, { storedHash: UNKNOWN_HASH });
  const result = migrate(directory);
  assert.equal(result.exitCode, 1);
  assert.equal(result.status, "unknown-predecessor");
  assert.ok(result.lines.some((line) => line.includes(UNKNOWN_HASH)));
  assert.ok(result.lines.some((line) => line.includes("cannot migrate from it")));
  assert.equal(readInstallation(directory).hash, UNKNOWN_HASH);
  assert.deepEqual(await backupFiles(directory), []);
  assert.deepEqual(readInstallation(directory).migrations, []);
});

test("a database that is not an initialized Coordinator is refused", async (t) => {
  const directory = await scratch(t);
  const result = migrate(directory);
  assert.equal(result.exitCode, 1);
  assert.equal(result.status, "uninitialized");
  assert.ok(result.lines.join("\n").includes("not an initialized Coordinator"));
});

test("a missing shipped object is refused and listed, and nothing changes", async (t) => {
  const directory = await installation(t);
  const db = new DatabaseSync(databasePath(directory));
  let droppedIndex;
  try {
    droppedIndex = db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type='index' AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 1",
      )
      .get().name;
    db.exec('DROP INDEX "' + droppedIndex + '"');
  } finally {
    db.close();
  }
  const result = migrate(directory);
  assert.equal(result.exitCode, 1);
  assert.equal(result.status, "verification-failed");
  assert.ok(result.missing.some((object) => object.name === droppedIndex));
  assert.ok(result.lines.some((line) => line.includes("index " + droppedIndex)));
  assert.ok(result.lines.some((line) => line.includes("nothing was changed")));
  assert.equal(readInstallation(directory).hash, FAKE_PREDECESSOR_HASH);
  assert.deepEqual(await backupFiles(directory), []);
});

test("a shipped table stored with different SQL is refused", async (t) => {
  const directory = await installation(t);
  const db = new DatabaseSync(databasePath(directory));
  try {
    db.exec('DROP TABLE "account"');
    db.exec("CREATE TABLE account (id TEXT PRIMARY KEY NOT NULL)");
  } finally {
    db.close();
  }
  const result = migrate(directory);
  assert.equal(result.exitCode, 1);
  assert.equal(result.status, "verification-failed");
  assert.ok(
    result.differing.some(
      (object) => object.type === "table" && object.name === "account",
    ),
  );
  assert.ok(result.lines.some((line) => line.includes("table account")));
  assert.equal(readInstallation(directory).hash, FAKE_PREDECESSOR_HASH);
  assert.deepEqual(await backupFiles(directory), []);
});

test("--dry-run reports the plan and changes nothing", async (t) => {
  const directory = await installation(t);
  addSurplusTable(directory);
  const result = migrate(directory, { dryRun: true });
  assert.equal(result.exitCode, 0);
  assert.equal(result.status, "dry-run");
  assert.ok(result.lines.some((line) => line.includes("obsolete_hosted_table (2 rows)")));
  assert.ok(result.lines.some((line) => line.includes("--dry-run: would back up")));
  assert.ok(result.lines.some((line) => line.includes("nothing was changed")));
  assert.deepEqual(await backupFiles(directory), []);
  const after = readInstallation(directory);
  assert.equal(after.hash, FAKE_PREDECESSOR_HASH);
  assert.deepEqual(after.migrations, []);
  assert.equal(tableRowCount(directory, "obsolete_hosted_table"), 2);
});

test("an existing backup file is never overwritten", async (t) => {
  const directory = await installation(t);
  const backup = backupPathFor(directory, FAKE_PREDECESSOR_HASH);
  await writeFile(backup, "not a database");
  const result = migrate(directory);
  assert.equal(result.exitCode, 1);
  assert.equal(result.status, "backup-exists");
  assert.ok(result.lines.some((line) => line.includes("refusing to overwrite the existing backup")));
  assert.equal(readInstallation(directory).hash, FAKE_PREDECESSOR_HASH);
  assert.equal(await readFile(backup, "utf8"), "not a database");
});

test("the server refuses a database it cannot recognize and names migrate-schema", async (t) => {
  const directory = await installation(t);
  const result = spawnSync(
    process.execPath,
    [join(root, "dist/selfhost/server.mjs")],
    {
      env: {
        PATH: process.env.PATH,
        ATO_PUBLIC_ORIGIN: "http://127.0.0.1:18991",
        ATO_DATA_DIR: directory,
      },
      encoding: "utf8",
      timeout: 60000,
    },
  );
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /Coordinator schema differs from this release; run "migrate-schema" on the host \(see the upgrade notes\) before starting/,
  );
});
