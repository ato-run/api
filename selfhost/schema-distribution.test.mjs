import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import {
  KNOWN_PLATFORM_TABLE_DEBT,
  isPlatformOnlyTable,
} from "../scripts/generate-selfhost-schema.mjs";

// The distribution is what an operator installs: exactly the derived
// self-hosted schema, byte for byte, and never the hosted schema's D1
// migration journal. The build itself is the gate: this test runs it, then
// reads the files it wrote instead of trusting the working tree.
const root = resolve(".");
const distribution = join(root, "dist/selfhost");

const build = spawnSync(process.execPath, ["selfhost/build.mjs"], {
  cwd: root,
  encoding: "utf8",
});
const distributionFiles = existsSync(distribution)
  ? (await readdir(distribution)).filter((name) => name.endsWith(".sql")).sort()
  : [];
const shippedSchema = existsSync(join(distribution, "schema.sql"))
  ? await readFile(join(distribution, "schema.sql"), "utf8")
  : null;
const derivedSchema = await readFile(
  join(root, "schema/selfhost-schema.sql"),
  "utf8",
);

test("the distribution build succeeds", () => {
  assert.equal(build.status, 0, build.stderr);
});

test("dist/selfhost ships the derived schema byte for byte", () => {
  assert.ok(shippedSchema !== null, "dist/selfhost/schema.sql was not built");
  assert.equal(shippedSchema, derivedSchema);
});

test("dist/selfhost ships no hosted migration journal", () => {
  assert.deepEqual(distributionFiles, ["schema.sql"]);
  assert.equal(existsSync(join(distribution, "schema-baseline.sql")), false);
  assert.ok(!shippedSchema.includes("d1_migrations"));
});

test("the shipped schema creates no platform-only table outside the known debt", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(shippedSchema);
    const tables = db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
      )
      .all()
      .map((row) => row.name);
    assert.ok(tables.length > 0);
    const unexpected = tables
      .filter(isPlatformOnlyTable)
      .filter((table) => !KNOWN_PLATFORM_TABLE_DEBT.includes(table))
      .sort();
    assert.deepEqual(unexpected, []);
  } finally {
    db.close();
  }
});
