import { parse } from "acorn";
import {
  parseDeclaration,
  OperationError,
  operationDigest,
  OP_LIMITS,
  type OperationDefinition,
} from "./declaration";
import type { SourceFile } from "../compute_sources/input";
export type ExecutionBundle = {
  protocol: "ato.operation-bundle@1";
  module: string;
  export: string;
  modules: Record<string, string>;
};
export type CatalogOperation = OperationDefinition & {
  implementation_digest: string;
  operation_ref: string;
  validation: "validated";
  provenance: { path: string; kind: "declaration" | "discovery" };
};
export type Catalog = {
  protocol: "ato.operation-catalog@1";
  state_write_policy?: "operations_only";
  operations: CatalogOperation[];
  diagnostics: { path: string; reason: string }[];
};
export function resolveModule(from: string, path: string): string {
  if (!path.startsWith("./") && !path.startsWith("../"))
    throw new OperationError("operations_module_must_be_relative");
  if (/[\\\0?#%]/.test(path))
    throw new OperationError("operations_module_path");
  const parts = from.split("/").slice(0, -1);
  for (const p of path.split("/")) {
    if (p === "." || !p) continue;
    if (p === "..") {
      if (!parts.length)
        throw new OperationError("operations_module_outside_closure");
      parts.pop();
    } else parts.push(p);
  }
  const resolved = parts.join("/");
  if (!resolved.endsWith(".js") && !resolved.endsWith(".mjs"))
    throw new OperationError("operations_module_not_javascript");
  return resolved;
}
// AST is used only for syntax/dependency discovery, never evaluated in the API.
type Node = {
  type: string;
  start: number;
  end: number;
  [key: string]: unknown;
};
function walk(value: unknown, visit: (n: Node) => void) {
  if (!value || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const child of value) walk(child, visit);
    return;
  }
  const n = value as Node;
  if (typeof n.type === "string") visit(n);
  for (const [key, child] of Object.entries(n))
    if (key !== "loc") walk(child, visit);
}
export function buildBundle(
  def: OperationDefinition,
  files: Map<string, string>,
): ExecutionBundle {
  const entry = resolveModule("", def.execution.module),
    modules: Record<string, string> = Object.create(null);
  let size = 0;
  function include(path: string) {
    if (Object.hasOwn(modules, path)) return;
    const code = files.get(path);
    if (code === undefined)
      throw new OperationError("operations_module_missing");
    size += new TextEncoder().encode(code).length;
    if (
      size > OP_LIMITS.bundleBytes ||
      Object.keys(modules).length >= OP_LIMITS.modules
    )
      throw new OperationError("operations_bundle_limit", 413);
    let ast: Node;
    try {
      ast = parse(code, {
        ecmaVersion: 2022,
        sourceType: "module",
      }) as unknown as Node;
    } catch {
      throw new OperationError("operations_invalid_javascript");
    }
    modules[path] = code;
    walk(ast, (n) => {
      if (
        n.type === "ImportExpression" ||
        (n.type === "CallExpression" && (n.callee as Node)?.name === "require")
      )
        throw new OperationError("operations_dynamic_dependency");
      if (
        n.type === "ImportDeclaration" ||
        n.type === "ExportAllDeclaration" ||
        n.type === "ExportNamedDeclaration"
      ) {
        const source = n.source as { value?: unknown } | undefined;
        if (source) {
          if (typeof source.value !== "string")
            throw new OperationError("operations_dynamic_dependency");
          include(resolveModule(path, source.value));
        }
      }
    });
    if (path === entry) {
      const exports = new Set<string>();
      for (const n of ast.body as Node[]) {
        if (n.type === "ExportDefaultDeclaration") exports.add("default");
        if (n.type === "ExportNamedDeclaration") {
          const d = n.declaration as Node | undefined;
          if (d?.id) exports.add(String((d.id as Node).name));
          for (const v of (d?.declarations ?? []) as Node[])
            exports.add(String((v.id as Node)?.name));
          for (const spec of (n.specifiers ?? []) as Node[])
            exports.add(String((spec.exported as Node).name));
        }
      }
      if (!exports.has(def.execution.export))
        throw new OperationError("operations_export_missing");
    }
  }
  include(entry);
  return {
    protocol: "ato.operation-bundle@1",
    module: entry,
    export: def.execution.export,
    modules,
  };
}
/** Narrow legacy conversion: a top-level literal register({operations, prepare})
 * in an ESM module containing only imports, declarations and that registration.
 * UI/async/dynamic code is unsupported. The entire dependency closure is kept. */
function discover(
  files: Map<string, string>,
  origins: Map<string, string>,
): {
  definitions: OperationDefinition[];
  diagnostics: Catalog["diagnostics"];
} {
  const definitions: OperationDefinition[] = [],
    diagnostics: Catalog["diagnostics"] = [];
  function literal(n: Node): unknown {
    if (n.type === "Literal") return n.value;
    if (n.type === "ArrayExpression")
      return (n.elements as Node[]).map(literal);
    if (n.type === "ObjectExpression") {
      const out: Record<string, unknown> = Object.create(null);
      for (const p of n.properties as Node[]) {
        if (
          p.type !== "Property" ||
          p.computed ||
          p.method ||
          p.kind !== "init"
        )
          throw Error();
        const key = String((p.key as Node).name ?? (p.key as Node).value);
        if (
          Object.hasOwn(out, key) ||
          ["__proto__", "constructor", "prototype"].includes(key)
        )
          throw Error();
        out[key] = literal(p.value as Node);
      }
      return out;
    }
    throw Error();
  }
  for (const [path, code] of [...files]) {
    if (
      !/\.(?:m?js|html)$/.test(path) ||
      !/(?:atoInstanceOperations|modelContext|registerTool|registerServerTool)/.test(
        code,
      )
    )
      continue;
    try {
      if (path.endsWith(".html"))
        throw new OperationError("inline_browser_registration_not_supported");
      const ast = parse(code, {
        ecmaVersion: 2022,
        sourceType: "module",
      }) as unknown as Node;
      const body = ast.body as Node[];
      let registration: Node | undefined, call: Node | undefined;
      for (const statement of body) {
        const expr = statement.expression as Node | undefined,
          callee = expr?.callee as Node | undefined;
        if (
          statement.type === "ExpressionStatement" &&
          expr?.type === "CallExpression" &&
          callee?.type === "MemberExpression" &&
          !callee.computed &&
          (callee.object as Node)?.name === "atoInstanceOperations" &&
          (callee.property as Node)?.name === "register"
        ) {
          if (registration) throw Error();
          registration = statement;
          call = expr;
        } else if (
          ![
            "ImportDeclaration",
            "FunctionDeclaration",
            "VariableDeclaration",
          ].includes(statement.type)
        )
          throw Error();
        if (statement.type === "VariableDeclaration")
          for (const d of statement.declarations as Node[]) {
            if (
              d.init &&
              ![
                "Literal",
                "ArrowFunctionExpression",
                "FunctionExpression",
                "ObjectExpression",
                "ArrayExpression",
              ].includes((d.init as Node).type)
            )
              throw Error();
          }
      }
      if (!registration || !call)
        throw new OperationError("registration_syntax_not_supported");
      const args = call.arguments as Node[];
      if (args.length !== 1 || args[0].type !== "ObjectExpression")
        throw Error();
      const props = new Map<string, Node>();
      for (const p of args[0].properties as Node[]) {
        const key = String((p.key as Node).name ?? (p.key as Node).value);
        if (
          p.type !== "Property" ||
          p.computed ||
          p.kind !== "init" ||
          props.has(key) ||
          !["protocol", "operations", "prepare", "observe"].includes(key)
        )
          throw Error();
        props.set(key, p.value as Node);
      }
      const prepare = props.get("prepare");
      if (
        !prepare ||
        ![
          "Identifier",
          "ArrowFunctionExpression",
          "FunctionExpression",
        ].includes(prepare.type) ||
        prepare.async
      )
        throw Error();
      const operations = literal(props.get("operations")!) as Record<
        string,
        unknown
      >[];
      if (!Array.isArray(operations)) throw Error();
      const base =
        code.slice(0, registration.start) + code.slice(registration.end);
      for (const [index, op] of operations.entries()) {
        if (
          Object.keys(op).some(
            (k) => !["name", "description", "inputSchema"].includes(k),
          )
        )
          throw Error();
        const module = path + ".ato-discovered-" + index + ".js";
        if (files.has(module)) throw Error();
        files.set(
          module,
          base +
            `\nexport function __atoOperation({arguments:args,state}) { return (${code.slice(prepare.start, prepare.end)})(${JSON.stringify(op.name)},args,state); }`,
        );
        const def = parseDeclaration(
          JSON.stringify({
            schema: "ato.operations/v1",
            operations: [
              {
                id: op.name,
                title: op.name,
                description: op.description,
                input: op.inputSchema,
                execution: {
                  kind: "state_transform",
                  use: "ato.javascript@1",
                  module: "./" + module,
                  export: "__atoOperation",
                },
                state: {
                  protocol: "ato.browser-instance-state@1",
                  access: "read_write",
                },
                effects: { external: "none" },
                expose: { mcp: true, webmcp: false },
              },
            ],
          }),
        ).operations[0];
        const bundle = buildBundle(def, files);
        for (const text of Object.values(bundle.modules))
          walk(
            parse(text, { ecmaVersion: 2022, sourceType: "module" }),
            (n) => {
              if (
                n.async ||
                n.type === "ThisExpression" ||
                n.type === "AwaitExpression" ||
                (n.type === "Identifier" &&
                  /^(?:window|document|navigator|localStorage|sessionStorage|globalThis|self|fetch|WebSocket|XMLHttpRequest|Date|performance|crypto|eval|Function|require|process|Deno|Bun|setTimeout|setInterval)$/.test(
                    String(n.name),
                  ))
              )
                throw new OperationError(
                  "discovery_requires_browser_async_or_ambient_dependency",
                );
            },
          );
        if (definitions.length >= OP_LIMITS.operations)
          throw new OperationError("operations_count_limit", 413);
        definitions.push(def);
        origins.set(def.execution.module, path);
      }
    } catch (e) {
      diagnostics.push({
        path,
        reason:
          e instanceof OperationError
            ? e.code
            : "registration_requires_literal_metadata_and_synchronous_pure_prepare",
      });
    }
  }
  return { definitions, diagnostics };
}
export async function compileCatalog(
  source: SourceFile[],
): Promise<{ catalog: Catalog; bundles: Map<string, ExecutionBundle> }> {
  const explicit = source.some((f) => f.path === "ato.operations.yaml");
  const decodingDiagnostics: Catalog["diagnostics"] = [];
  if (
    !explicit &&
    source
      .filter((f) => /\.(?:m?js|html)$/.test(f.path))
      .reduce((n, f) => n + f.bytes.length, 0) > OP_LIMITS.bundleBytes
  )
    return {
      catalog: {
        protocol: "ato.operation-catalog@1",
        operations: [],
        diagnostics: [{ path: "", reason: "source_scan_limit" }],
      },
      bundles: new Map(),
    };
  const files = new Map<string, string>();
  for (const f of source)
    if (/\.(?:m?js|html)$/.test(f.path) || f.path === "ato.operations.yaml") {
      try {
        files.set(
          f.path,
          new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
            f.bytes,
          ),
        );
      } catch {
        if (explicit) throw new OperationError("operations_invalid_utf8");
        decodingDiagnostics.push({
          path: f.path,
          reason: "operations_invalid_utf8",
        });
      }
    }

  const declaration = explicit
    ? parseDeclaration(files.get("ato.operations.yaml")!)
    : null;
  const origins = new Map<string, string>();
  const parsed = explicit
    ? {
        definitions: declaration!.operations,
        diagnostics: [],
      }
    : discover(files, origins);
  const catalog: Catalog = {
      protocol: "ato.operation-catalog@1",
      ...(declaration?.state_write_policy
        ? { state_write_policy: declaration.state_write_policy }
        : {}),
      operations: [],
      diagnostics: [...decodingDiagnostics, ...parsed.diagnostics],
    },
    bundles = new Map<string, ExecutionBundle>();
  const ids = new Set<string>();
  for (const def of parsed.definitions) {
    try {
      if (ids.has(def.id)) throw new OperationError("operations_duplicate_id");
      ids.add(def.id);
      const bundle = buildBundle(def, files),
        digest = await operationDigest(bundle);
      const normalized = {
        ...def,
        execution: { ...def.execution, module: "./" + bundle.module },
      };
      catalog.operations.push({
        ...normalized,
        implementation_digest: digest,
        operation_ref: await operationDigest({
          definition: normalized,
          implementation_digest: digest,
        }),
        validation: "validated",
        provenance: {
          path: explicit
            ? "ato.operations.yaml"
            : (origins.get(def.execution.module) ?? def.execution.module),
          kind: explicit ? "declaration" : "discovery",
        },
      });
      bundles.set(digest, bundle);
    } catch (error) {
      if (explicit) throw error;
      catalog.diagnostics.push({
        path: def.execution.module,
        reason:
          error instanceof OperationError
            ? error.code
            : "unsupported_operation",
      });
    }
  }
  catalog.operations.sort((a, b) => a.id.localeCompare(b.id));
  return { catalog, bundles };
}
