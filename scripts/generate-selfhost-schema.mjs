#!/usr/bin/env node
// Derive the self-hosted Coordinator's SQLite schema from the hosted schema and
// the module graph of the self-hosted bundle. The open-source distribution must
// not ship the commercial platform's tables, but the Coordinator's modules still
// reach many of them today. This script keeps a table only when the self-hosted
// bundle uses it (through its Drizzle definitions, relational queries or raw
// SQL), then closes over foreign keys and trigger bodies so the emitted DDL
// stays self-contained. Tables no module reaches are dropped; views survive only
// when every table they name survives.
//
// Modes:
//   node scripts/generate-selfhost-schema.mjs          write the two files
//   node scripts/generate-selfhost-schema.mjs --check  verify they are current
//
// The platform-table ratchet (KNOWN_PLATFORM_TABLE_DEBT) fails both modes when
// the set of platform tables the bundle still keeps changes, so a new edge from
// the Coordinator to the commercial platform cannot be added unnoticed.
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { posix } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { buildSelfhost } from "../selfhost/build.mjs";
import { PLATFORM_ONLY_TABLES } from "../selfhost/platform-boundary.mjs";

export const REPOSITORY_ROOT = fileURLToPath(new URL("../", import.meta.url));
export const SCHEMA_SOURCE_PATH = "schema/schema.sql";
export const SELFHOST_SCHEMA_PATH = "schema/selfhost-schema.sql";
export const SELFHOST_REPORT_PATH = "schema/selfhost-schema.report.json";

// The modules that declare the Drizzle table definitions. They are the map from
// export names to table names; they are never scanned for usage themselves.
export const DEFINITION_MODULES = Object.freeze([
  "src/db/schema.ts",
  "src/db/data_resource_schema.ts",
  "src/db/distribution_schema.ts",
  "src/db/operation_schema.ts",
  "src/db/process_execution_schema.ts",
]);

const DEFINITION_MODULE_SET = new Set(DEFINITION_MODULES);
const SCRIPT_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);
const INTERNAL_TABLE_NAMES = new Set(["sqlite_sequence", "d1_migrations"]);
const INTERNAL_TABLE_PREFIXES = ["sqlite_", "_cf_"];

// A reason list is capped at this many entries plus a "+N more" marker.
export const WHY_LIMIT = 12;

// Tables a bundled library reaches through the schema namespace instead of
// through an import or a SQL literal: Better Auth resolves its models by name
// at runtime (drizzleAdapter receives the whole `schema` object), so no
// statement names these tables and the static analysis cannot see them. They
// are always kept when they exist in the catalogue, with the library as the
// reason. Only Better Auth plugins that the self-hosted path can enable are
// listed; the hosted Worker's extra plugins are not part of this bundle's
// contract, except where the bundled createAuth() fallback still reaches them
// (see the organization plugin below).
export const LIBRARY_ACCESSED_TABLES = Object.freeze({
  user: "library:better-auth core",
  session: "library:better-auth core",
  account: "library:better-auth core",
  // The emailOTP plugin shares the core verification table.
  verification: "library:better-auth core",
  passkey: "library:better-auth passkey plugin",
  organization: "library:better-auth organization plugin",
  member: "library:better-auth organization plugin",
  invitation: "library:better-auth organization plugin",
});

// MUST ONLY SHRINK. Every entry is a commercial-platform table that the
// self-hosted bundle still reaches today (through Drizzle, raw SQL, a foreign
// key or a trigger); the ratchet fails when a new one appears and when a listed
// one is no longer kept. Delete this list once it is empty.
export const KNOWN_PLATFORM_TABLE_DEBT = Object.freeze([
  // The installation's own administrators (selfhost/accounts.ts,
  // selfhost/server.mjs); core by nature.
  "admin_users",
  // The generic fixed-window rate-limit table (src/services/rate_limit.ts);
  // core by nature.
  "managed_cloud_mvp_rate_limits",
  // Kept by the hosted fleet's capacity triggers on the core runner_leases
  // table (managed_cpu_lease_capacity_insert/_reassign). The triggers only
  // fire for management_kind='ato_managed' Runners, which only the platform
  // provisions, so the tables stay with the functions that own them.
  "managed_cpu_canary_grants",
  // Kept by the managed_cpu_canary_grant_insert trigger on
  // managed_cpu_canary_grants (above), the same hosted-fleet enforcement.
  "managed_cpu_canary_test_accounts",
]);

/**
 * SQLite's own bookkeeping and D1's migration journal are never part of the
 * product schema.
 * @param {string} name object name from sqlite_master
 */
export function isInternalObject(name) {
  return (
    INTERNAL_TABLE_NAMES.has(name) ||
    INTERNAL_TABLE_PREFIXES.some((prefix) => name.startsWith(prefix))
  );
}

/**
 * @param {string} path repository-relative path
 */
export function isScriptModule(path) {
  return SCRIPT_EXTENSIONS.has(posix.extname(path));
}

/**
 * Read every table, index, trigger and view of a schema SQL text, with the
 * exact SQL and the table each object belongs to. Internal objects are left out,
 * as are auto-indexes (their sql is null and they carry their table's name).
 * @param {string} schemaSql full schema SQL
 */
export function readCatalogue(schemaSql) {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(schemaSql);
    const rows = db
      .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master")
      .all();
    const objects = [];
    for (const row of rows) {
      if (!["table", "index", "trigger", "view"].includes(row.type)) continue;
      if (!row.sql) continue;
      if (isInternalObject(row.name)) continue;
      if (row.type === "index" && row.name.startsWith("sqlite_autoindex_"))
        continue;
      objects.push({
        type: row.type,
        name: row.name,
        table: row.tbl_name,
        sql: row.sql,
      });
    }
    const ofType = (type) => objects.filter((object) => object.type === type);
    const tables = new Map(ofType("table").map((table) => [table.name, table]));
    const indexes = ofType("index");
    const triggers = ofType("trigger");
    const views = ofType("view");
    return {
      objects,
      tables,
      indexes,
      triggers,
      views,
      counts: {
        tables: tables.size,
        indexes: indexes.length,
        triggers: triggers.length,
        views: views.length,
      },
    };
  } finally {
    db.close();
  }
}

function scriptKindFor(path) {
  switch (posix.extname(path)) {
    case ".ts":
    case ".mts":
    case ".cts":
      return ts.ScriptKind.TS;
    case ".tsx":
      return ts.ScriptKind.TSX;
    case ".jsx":
      return ts.ScriptKind.JSX;
    default:
      return ts.ScriptKind.JS;
  }
}

function sqliteTableName(initializer) {
  if (!initializer || !ts.isCallExpression(initializer)) return null;
  if (!ts.isIdentifier(initializer.expression)) return null;
  if (initializer.expression.text !== "sqliteTable") return null;
  const [first] = initializer.arguments;
  return first && ts.isStringLiteral(first) ? first.text : null;
}

/**
 * Map every exported sqliteTable declaration of the definition modules:
 * "export const <exportName> = sqliteTable(<table_name>, ...)". The call may
 * span any number of lines: the declaration is read from the TypeScript AST,
 * never from a line regex.
 * @param {{ path: string, text: string }[]} sources
 * @returns {{
 *   byModule: Map<string, Map<string, string>>,
 *   exportTables: Map<string, string>,
 * }}
 */
export function parseDrizzleDefinitions(sources) {
  const byModule = new Map();
  const exportTables = new Map();
  for (const { path, text } of sources) {
    const file = ts.createSourceFile(
      path,
      text,
      ts.ScriptTarget.Latest,
      true,
      scriptKindFor(path),
    );
    const mapping = new Map();
    for (const statement of file.statements) {
      if (!ts.isVariableStatement(statement)) continue;
      const exported = statement.modifiers?.some(
        (modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword,
      );
      if (!exported) continue;
      for (const declaration of statement.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name)) continue;
        const table = sqliteTableName(declaration.initializer);
        if (!table) continue;
        const exportName = declaration.name.text;
        const previous = exportTables.get(exportName);
        if (previous !== undefined && previous !== table)
          throw new Error(
            "table export " +
              exportName +
              " maps to both " +
              previous +
              " and " +
              table,
          );
        mapping.set(exportName, table);
        exportTables.set(exportName, table);
      }
    }
    byModule.set(path, mapping);
  }
  return { byModule, exportTables };
}

const DEFINITION_EXTENSIONS = [
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
];

/**
 * Resolve an import specifier against the definition modules. A relative
 * specifier that designates one of those modules (for example "./schema" from
 * inside src/db, or "../db/schema" from a service) is a definition import.
 * @param {string} importerPath repository-relative path of the importing module
 * @param {string} specifier the import's module specifier
 * @returns {string | null} the definition module path, or null
 */
export function resolveDefinitionModule(importerPath, specifier) {
  if (!specifier.startsWith(".")) return null;
  const base = posix.normalize(
    posix.join(posix.dirname(importerPath), specifier),
  );
  for (const extension of DEFINITION_EXTENSIONS) {
    if (DEFINITION_MODULE_SET.has(base + extension)) return base + extension;
    if (base.endsWith(extension) && DEFINITION_MODULE_SET.has(base)) return base;
  }
  return DEFINITION_MODULE_SET.has(base) ? base : null;
}

// A table reference in raw SQL: one of the keywords SQLite puts before a table
// name, then an optionally quoted identifier. Matching the captured identifier
// against the catalogue is what turns this into a table use. "CREATE TABLE IF
// NOT EXISTS <name>" is covered by the "exists" keyword (and <name> alone would
// also be matched by "table" if the clause were absent).
const SQL_TABLE_REFERENCE =
  /\b(?:from|join|into|update|table|references|exists)\s+["'\x60\[]?([A-Za-z_][A-Za-z0-9_]*)/gi;

const SQL_FOREIGN_KEY =
  /\bREFERENCES\s+["'\x60\[]?([A-Za-z_][A-Za-z0-9_]*)/gi;

function scriptFile(path, text) {
  return ts.createSourceFile(
    path,
    text,
    ts.ScriptTarget.Latest,
    true,
    scriptKindFor(path),
  );
}

function walk(node, visit) {
  const descending = visit(node);
  if (descending === false) return;
  ts.forEachChild(node, (child) => walk(child, visit));
}

/**
 * The tables one module uses, with the rules that matched them:
 *  a. named imports from a definition module,
 *  b. namespace-qualified accesses (import * as schema) by table export name,
 *  c. relational-query accesses (db.query.<exportName>),
 *  d. table names in raw SQL string and template literal chunks.
 * Comments and identifiers are not string literals, so they never count.
 * @param {{
 *   path: string,
 *   text: string,
 *   definitions: { byModule: Map<string, Map<string, string>>, exportTables: Map<string, string> },
 *   tables: Set<string> | Map<string, unknown>,
 * }} input
 * @returns {Map<string, Set<string>>} table name -> reasons
 */
export function analyseModuleUsage({ path, text, definitions, tables }) {
  const usage = new Map();
  const add = (table, reason) => {
    if (!tables.has(table)) return;
    if (!usage.has(table)) usage.set(table, new Set());
    usage.get(table).add(reason);
  };
  const namespaces = new Map();
  const file = scriptFile(path, text);
  walk(file, (node) => {
    if (ts.isImportDeclaration(node)) {
      const specifier = node.moduleSpecifier;
      if (!ts.isStringLiteral(specifier)) return false;
      const modulePath = resolveDefinitionModule(path, specifier.text);
      if (!modulePath) return false;
      const mapping = definitions.byModule.get(modulePath) ?? new Map();
      const bindings = node.importClause?.namedBindings;
      if (!bindings) return false;
      if (ts.isNamespaceImport(bindings)) {
        namespaces.set(bindings.name.text, mapping);
        return false;
      }
      if (!ts.isNamedImports(bindings)) return false;
      for (const element of bindings.elements) {
        const imported = (element.propertyName ?? element.name).text;
        const table = mapping.get(imported);
        if (table) add(table, "drizzle:" + path);
      }
      return false;
    }
    if (ts.isPropertyAccessExpression(node)) {
      const name = node.name.text;
      const expression = node.expression;
      // Rule b: a namespace import is used only through an export name.
      if (ts.isIdentifier(expression) && namespaces.has(expression.text)) {
        const table = namespaces.get(expression.text).get(name);
        if (table) add(table, "drizzle:" + path);
      }
      // Rule c: db.query.<exportName>, the relational-query entry point.
      if (
        ts.isPropertyAccessExpression(expression) &&
        expression.name.text === "query"
      ) {
        const table = definitions.exportTables.get(name);
        if (table) add(table, "drizzle:" + path);
      }
    }
    if (
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      const reference = new RegExp(SQL_TABLE_REFERENCE.source, "gi");
      let match;
      while ((match = reference.exec(node.text))) {
        add(match[1].toLowerCase(), "sql:" + path);
      }
    }
    return true;
  });
  return usage;
}

/**
 * Analyse every module of the bundle except the definition modules.
 * @param {{
 *   modules: { path: string, text: string }[],
 *   definitions: ReturnType<typeof parseDrizzleDefinitions>,
 *   tables: Set<string> | Map<string, unknown>,
 * }} input
 */
export function analyseBundleUsage({ modules, definitions, tables }) {
  const usage = new Map();
  for (const module of modules) {
    if (DEFINITION_MODULE_SET.has(module.path)) continue;
    for (const [table, reasons] of analyseModuleUsage({
      ...module,
      definitions,
      tables,
    })) {
      if (!usage.has(table)) usage.set(table, new Set());
      for (const reason of reasons) usage.get(table).add(reason);
    }
  }
  return usage;
}

/**
 * Merge the always-kept library tables into a usage map. Entries that are not
 * in the catalogue are skipped: the emitted schema can only keep what
 * schema/schema.sql declares.
 * @param {ReturnType<typeof readCatalogue>} catalogue
 * @param {Map<string, Set<string>>} usage
 * @returns {Map<string, Set<string>>}
 */
export function withLibraryAccessedTables(catalogue, usage) {
  const merged = new Map();
  for (const [table, reasons] of usage) merged.set(table, new Set(reasons));
  for (const [table, reason] of Object.entries(LIBRARY_ACCESSED_TABLES)) {
    if (!catalogue.tables.has(table)) continue;
    if (!merged.has(table)) merged.set(table, new Set());
    merged.get(table).add(reason);
  }
  return merged;
}

function foreignKeyTargets(createTableSql) {
  const targets = [];
  const pattern = new RegExp(SQL_FOREIGN_KEY.source, "gi");
  let match;
  while ((match = pattern.exec(createTableSql)))
    targets.push(match[1].toLowerCase());
  return targets;
}

function wholeWordTablePattern(tableNames) {
  const alternatives = [...tableNames]
    .sort(
      (left, right) => right.length - left.length || left.localeCompare(right),
    )
    .map((name) => {
      if (!/^[a-z0-9_]+$/.test(name))
        throw new Error("unexpected table name in the catalogue: " + name);
      return name;
    });
  return new RegExp(
    "(?<![A-Za-z0-9_])(?:" +
      alternatives.join("|") +
      ")(?![A-Za-z0-9_])",
    "gi",
  );
}

function tablesMentioned(text, pattern) {
  const found = new Set();
  pattern.lastIndex = 0;
  let match;
  while ((match = pattern.exec(text))) found.add(match[0].toLowerCase());
  return found;
}

/**
 * Close the used tables over the schema's own structure: a kept table's
 * REFERENCES targets, and every table named in a trigger attached to a kept
 * table. Reasons are recorded only for tables this closure adds.
 * @param {ReturnType<typeof readCatalogue>} catalogue
 * @param {Map<string, Iterable<string>>} usage
 * @returns {Map<string, Set<string>>} kept table -> why it is kept
 */
export function closeTableClosure(catalogue, usage) {
  const kept = new Map();
  for (const [table, reasons] of usage) {
    if (!catalogue.tables.has(table)) continue;
    if (!kept.has(table)) kept.set(table, new Set());
    for (const reason of reasons) kept.get(table).add(reason);
  }
  const pattern = wholeWordTablePattern(catalogue.tables.keys());
  let added = true;
  while (added) {
    added = false;
    const additions = new Map();
    const add = (table, reason) => {
      if (!additions.has(table)) additions.set(table, new Set());
      additions.get(table).add(reason);
    };
    for (const table of kept.keys()) {
      for (const target of foreignKeyTargets(catalogue.tables.get(table).sql)) {
        if (catalogue.tables.has(target) && !kept.has(target))
          add(target, "fk:" + table);
      }
    }
    for (const trigger of catalogue.triggers) {
      if (!kept.has(trigger.table)) continue;
      for (const target of tablesMentioned(trigger.sql, pattern)) {
        if (!kept.has(target))
          add(target, "trigger:" + trigger.name + " on " + trigger.table);
      }
    }
    for (const [table, reasons] of additions) {
      kept.set(table, reasons);
      added = true;
    }
  }
  return kept;
}

/**
 * A view is only kept when every catalogue table it names is kept.
 * @param {ReturnType<typeof readCatalogue>} catalogue
 * @param {Map<string, unknown>} kept
 * @returns {{ keptViews: object[], droppedViews: string[] }}
 */
export function selectViews(catalogue, kept) {
  const pattern = wholeWordTablePattern(catalogue.tables.keys());
  const keptViews = [];
  const droppedViews = [];
  for (const view of catalogue.views) {
    const missing = [...tablesMentioned(view.sql, pattern)].filter(
      (table) => !kept.has(table),
    );
    if (missing.length === 0) keptViews.push(view);
    else droppedViews.push(view.name);
  }
  return { keptViews, droppedViews: droppedViews.sort() };
}

const SCHEMA_HEADER = [
  "-- GENERATED FILE. DO NOT EDIT.",
  "-- The SQLite schema of the self-hosted Coordinator: the tables, indexes,",
  "-- triggers and views reached by the modules of the self-hosted bundle.",
  "-- Derived from schema/schema.sql for the modules of the self-hosted bundle.",
  "-- Regenerate with: pnpm schema:selfhost",
  "",
];

/**
 * Render the kept objects in sqlite_master order, grouped by kind, each
 * statement followed by a semicolon.
 * @param {ReturnType<typeof readCatalogue>} catalogue
 * @param {Map<string, unknown>} kept kept tables
 * @param {{ name: string }[]} keptViews
 */
export function renderSelfhostSchema(catalogue, kept, keptViews) {
  const lines = [...SCHEMA_HEADER];
  const keptViewNames = new Set(keptViews.map((view) => view.name));
  const emit = (object) => {
    lines.push(object.sql.trim().replace(/;+$/, "") + ";", "");
  };
  for (const object of catalogue.objects)
    if (object.type === "table" && kept.has(object.name)) emit(object);
  for (const object of catalogue.objects)
    if (object.type === "index" && kept.has(object.table)) emit(object);
  for (const object of catalogue.objects)
    if (object.type === "trigger" && kept.has(object.table)) emit(object);
  for (const object of catalogue.objects)
    if (object.type === "view" && keptViewNames.has(object.name)) emit(object);
  return lines.join("\n");
}

/**
 * A reason list is sorted and capped so the report stays reviewable.
 * @param {Iterable<string>} reasons
 */
export function capReasons(reasons) {
  const sorted = [...new Set(reasons)].sort();
  if (sorted.length <= WHY_LIMIT) return sorted;
  return [...sorted.slice(0, WHY_LIMIT), "+" + (sorted.length - WHY_LIMIT) + " more"];
}

/**
 * @param {string} table
 */
export function isPlatformOnlyTable(table) {
  return PLATFORM_ONLY_TABLES.some((prefix) => table.startsWith(prefix));
}

/**
 * @param {{
 *   catalogue: ReturnType<typeof readCatalogue>,
 *   kept: Map<string, Set<string>>,
 *   keptViews: { name: string }[],
 *   droppedViews: string[],
 * }} input
 */
export function buildSelfhostReport({
  catalogue,
  kept,
  keptViews,
  droppedViews,
}) {
  const keptIndexes = catalogue.indexes.filter((index) =>
    kept.has(index.table),
  ).length;
  const keptTriggers = catalogue.triggers.filter((trigger) =>
    kept.has(trigger.table),
  ).length;
  const tableNames = [...kept.keys()].sort();
  const tables = {};
  const platformTablesStillKept = {};
  for (const table of tableNames) {
    const why = capReasons(kept.get(table));
    tables[table] = { why };
    if (isPlatformOnlyTable(table)) platformTablesStillKept[table] = why;
  }
  return {
    source: { ...catalogue.counts },
    kept: {
      tables: kept.size,
      indexes: keptIndexes,
      triggers: keptTriggers,
      views: keptViews.length,
    },
    tables,
    droppedTables: [...catalogue.tables.keys()]
      .filter((table) => !kept.has(table))
      .sort(),
    droppedViews: [...droppedViews].sort(),
    platformTablesStillKept,
  };
}

/**
 * The ratchet: the actual platform tables still kept must equal the explicit
 * debt list exactly. A new entry is a regression; a missing entry means the
 * debt list must be updated (it may only shrink).
 * @param {Iterable<string>} actualTables
 */
export function platformDebtDifferences(actualTables) {
  const known = new Set(KNOWN_PLATFORM_TABLE_DEBT);
  const actual = [...new Set(actualTables)].sort();
  return {
    unexpected: actual.filter((table) => !known.has(table)),
    stale: KNOWN_PLATFORM_TABLE_DEBT.filter((table) => !actual.includes(table)),
  };
}

/**
 * @param {Iterable<string>} actualTables
 */
export function assertPlatformDebt(actualTables) {
  const { unexpected, stale } = platformDebtDifferences(actualTables);
  if (unexpected.length === 0 && stale.length === 0) return;
  const lines = [
    "the platform-table ratchet does not match the generated schema:",
  ];
  if (unexpected.length)
    lines.push(
      "  newly kept platform tables (regressions):",
      ...unexpected.map((table) => "    " + table),
    );
  if (stale.length)
    lines.push(
      "  debt entries no longer kept (remove them from KNOWN_PLATFORM_TABLE_DEBT):",
      ...stale.map((table) => "    " + table),
    );
  throw new Error(lines.join("\n"));
}

/**
 * Load the rendered schema into a fresh in-memory database with foreign keys
 * on. It must succeed before the schema can be written.
 * @param {string} schemaSql
 */
export function verifySelfhostSchemaLoads(schemaSql) {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec("PRAGMA foreign_keys=ON");
    db.exec(schemaSql);
  } catch (error) {
    throw new Error(
      "generated self-hosted schema does not load: " +
        (error instanceof Error ? error.message : String(error)),
    );
  } finally {
    db.close();
  }
}

/**
 * Build the self-hosted bundle, read its module graph and derive the schema.
 * Nothing is written; the generated texts are returned for the caller to write
 * or compare.
 * @param {{ root?: string }} [options]
 */
export async function generateSelfhostSchema({ root = REPOSITORY_ROOT } = {}) {
  await mkdir(root + "/.tmp", { recursive: true });
  const outputDir = await mkdtemp(root + "/.tmp/selfhost-schema-");
  try {
    const metafile = await buildSelfhost({ outputDir, metafilePath: undefined });
    const ownModules = Object.keys(metafile.inputs)
      .filter((path) => !path.includes("node_modules"))
      .sort();
    const definitionSources = [];
    for (const path of DEFINITION_MODULES)
      definitionSources.push({
        path,
        text: await readFile(root + "/" + path, "utf8"),
      });
    const definitions = parseDrizzleDefinitions(definitionSources);
    const catalogue = readCatalogue(
      await readFile(root + "/" + SCHEMA_SOURCE_PATH, "utf8"),
    );
    // A table declared in src/db but absent from schema/schema.sql cannot be
    // emitted: it is either created at runtime by the Coordinator (the
    // selfhost_* tables) or schema.sql predates its migration. Keep it as a
    // finding instead of guessing; usage of it is simply never matched.
    const definitionTablesMissingFromSchema = [
      ...new Set(definitions.exportTables.values()),
    ]
      .filter((table) => !catalogue.tables.has(table))
      .sort();
    const modules = [];
    for (const path of ownModules) {
      if (!isScriptModule(path) || DEFINITION_MODULE_SET.has(path)) continue;
      modules.push({ path, text: await readFile(root + "/" + path, "utf8") });
    }
    const usage = withLibraryAccessedTables(
      catalogue,
      analyseBundleUsage({
        modules,
        definitions,
        tables: catalogue.tables,
      }),
    );
    const kept = closeTableClosure(catalogue, usage);
    const { keptViews, droppedViews } = selectViews(catalogue, kept);
    const sql = renderSelfhostSchema(catalogue, kept, keptViews);
    verifySelfhostSchemaLoads(sql);
    const report = buildSelfhostReport({
      catalogue,
      kept,
      keptViews,
      droppedViews,
    });
    return {
      sql,
      report,
      reportText: JSON.stringify(report, null, 2) + "\n",
      catalogue,
      kept,
      keptViews,
      droppedViews,
      modules,
      definitionTablesMissingFromSchema,
      actualPlatformTables: Object.keys(report.platformTablesStillKept),
    };
  } finally {
    if (!outputDir.startsWith(root + "/.tmp/selfhost-schema-"))
      throw new Error("refusing unsafe cleanup");
    await rm(outputDir, { recursive: true, force: true });
  }
}

/**
 * The --check mode: generated output must match both committed files, and the
 * platform-table debt must be exact.
 * @param {{
 *   root?: string,
 *   artifacts?: Awaited<ReturnType<typeof generateSelfhostSchema>>,
 * }} [options]
 */
export async function checkSelfhostSchema({
  root = REPOSITORY_ROOT,
  artifacts,
} = {}) {
  const generated = artifacts ?? (await generateSelfhostSchema({ root }));
  const problems = [];
  try {
    assertPlatformDebt(generated.actualPlatformTables);
  } catch (error) {
    problems.push(error instanceof Error ? error.message : String(error));
  }
  for (const [path, expected] of [
    [SELFHOST_SCHEMA_PATH, generated.sql],
    [SELFHOST_REPORT_PATH, generated.reportText],
  ]) {
    let committed;
    try {
      committed = await readFile(root + "/" + path, "utf8");
    } catch {
      committed = null;
    }
    if (committed === null) problems.push(path + " is missing");
    else if (committed !== expected)
      problems.push(path + " is stale; run: pnpm schema:selfhost");
  }
  return { ok: problems.length === 0, problems, artifacts: generated };
}

function summary(artifacts) {
  const { report } = artifacts;
  return [
    "source: " +
      report.source.tables +
      " tables, " +
      report.source.indexes +
      " indexes, " +
      report.source.triggers +
      " triggers, " +
      report.source.views +
      " views",
    "kept:   " +
      report.kept.tables +
      " tables, " +
      report.kept.indexes +
      " indexes, " +
      report.kept.triggers +
      " triggers, " +
      report.kept.views +
      " views",
    "dropped: " +
      report.droppedTables.length +
      " tables, " +
      report.droppedViews.length +
      " views",
    "platform tables still kept: " +
      Object.keys(report.platformTablesStillKept).length,
  ].join("\n");
}

async function main() {
  const check = process.argv.includes("--check");
  if (check) {
    const { ok, problems } = await checkSelfhostSchema();
    if (!ok) {
      console.error(
        "self-hosted schema check failed:\n" +
          problems.map((problem) => "  - " + problem).join("\n"),
      );
      process.exitCode = 1;
      return;
    }
    console.log("verified " + SELFHOST_SCHEMA_PATH + " and " + SELFHOST_REPORT_PATH);
    return;
  }
  const artifacts = await generateSelfhostSchema();
  assertPlatformDebt(artifacts.actualPlatformTables);
  await writeFile(REPOSITORY_ROOT + "/" + SELFHOST_SCHEMA_PATH, artifacts.sql);
  await writeFile(
    REPOSITORY_ROOT + "/" + SELFHOST_REPORT_PATH,
    artifacts.reportText,
  );
  console.log(summary(artifacts));
  if (artifacts.definitionTablesMissingFromSchema.length)
    console.log(
      "tables declared in src/db but absent from " +
        SCHEMA_SOURCE_PATH +
        " (kept at runtime): " +
        artifacts.definitionTablesMissingFromSchema.join(", "),
    );
  console.log("wrote " + SELFHOST_SCHEMA_PATH + " and " + SELFHOST_REPORT_PATH);
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  try {
    await main();
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
