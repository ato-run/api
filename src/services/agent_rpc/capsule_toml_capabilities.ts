/**
 * Server-side capsule.toml fetch + parse for the Managed Cloud capability preflight.
 *
 * This is NOT a full TOML parser (the workspace has no toml dependency — all parsers
 * are hand-rolled). It extracts only what the capability check needs from the common
 * real shapes:
 *   - top-level `default_target`
 *   - each `[targets.<label>]` block: `run`, `build`, `port`, `runtime`,
 *     `runtime_version`, `runtime_tools` (string array OR inline table `{ node = "20" }`)
 *   - detection of `[services]` / `[[services]]`, `[state]` / `volume(s)`, `gpu`,
 *     and `[secrets]` / `required_env` / `secrets`.
 *
 * The fetch is bounded (timeout, max size, NO auth — public capsules only) and the
 * fetchImpl is injectable for tests. The Workers runtime "Illegal invocation"
 * gotcha (passing a bare `fetch` reference) is handled by wrapping with a default
 * arrow that calls the global directly.
 */

const TOML_FETCH_TIMEOUT_MS = 8000;
const TOML_MAX_BYTES = 256 * 1024; // 256 KiB

export type CapsuleTomlFetchResult =
  | { ok: true; content: string }
  | { ok: false; code: "capsule_toml_missing" };

export type FetchImpl = (
  input: string,
  init?: RequestInit,
) => Promise<Response>;

/** A parsed `[targets.<label>]` block (only the capability-relevant fields). */
export interface ParsedCapsuleTomlTarget {
  run?: string;
  build?: string;
  port?: number;
  runtime?: string;
  runtimeVersion?: string;
  /** OCI image reference, when `runtime = "oci"` (e.g. "docker.io/library/nginx:1.27").
   *  The image is the workload — the runner pulls + runs it rather than a source repo. */
  image?: string;
  /** Tool names declared via `runtime_tools` (array or inline-table keys). */
  runtimeTools: string[];
}

/** Structured result of parsing a capsule.toml for the capability check. */
export interface ParsedCapsuleToml {
  defaultTarget?: string;
  targets: Record<string, ParsedCapsuleTomlTarget>;
  /** `[services]` or `[[services]]` present → multi-service. */
  hasServices: boolean;
  /** `[state]` block or a top-level `volume`/`volumes` key present. */
  hasState: boolean;
  /** A `gpu` key/section present (truthy). */
  hasGpu: boolean;
  /** Declared required secrets / env (names) the runner won't inject. */
  requiredSecrets: string[];
}

/**
 * Fetch a public capsule.toml from the resolved GitHub source. Bounded by timeout
 * and max size; NO auth is injected (public capsules only). On 404 / unreachable /
 * oversize → `capsule_toml_missing` (a resolver error, not a capability error).
 */
export async function fetchPublicCapsuleToml(
  owner: string,
  repo: string,
  ref: string,
  fetchImpl?: FetchImpl,
): Promise<CapsuleTomlFetchResult> {
  // Default to a wrapped global fetch — never pass a bare `fetch` reference
  // (Workers throws "Illegal invocation" when the receiver is lost).
  const doFetch: FetchImpl = fetchImpl ?? ((i, init) => fetch(i, init));
  const url = `https://raw.githubusercontent.com/${owner}/${repo}/${ref}/capsule.toml`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TOML_FETCH_TIMEOUT_MS);
  let res: Response;
  try {
    res = await doFetch(url, { signal: controller.signal });
  } catch {
    return { ok: false, code: "capsule_toml_missing" };
  } finally {
    clearTimeout(timer);
  }

  if (!res.ok) {
    return { ok: false, code: "capsule_toml_missing" };
  }

  // Enforce the size bound. Prefer Content-Length when present; always re-check the
  // decoded length (a server can lie or omit the header).
  const declared = Number(res.headers.get("content-length") ?? "");
  if (Number.isFinite(declared) && declared > TOML_MAX_BYTES) {
    return { ok: false, code: "capsule_toml_missing" };
  }
  let content: string;
  try {
    content = await res.text();
  } catch {
    return { ok: false, code: "capsule_toml_missing" };
  }
  if (content.length > TOML_MAX_BYTES) {
    return { ok: false, code: "capsule_toml_missing" };
  }

  return { ok: true, content };
}

function stripInlineComment(value: string): string {
  // Drop a trailing `# comment` outside quotes. Cheap heuristic: cut at the first
  // `#` that isn't inside a quoted span. Values here are simple (paths, numbers,
  // short commands), so a quote-aware scan is sufficient.
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "#" && !inSingle && !inDouble) {
      return value.slice(0, i);
    }
  }
  return value;
}

/** Parse a `key = "value"` (single/double quoted) → unquoted string, or null. */
function parseQuotedValue(line: string, key: string): string | null {
  const re = new RegExp(`^\\s*${key}\\s*=\\s*(.+)$`);
  const m = line.match(re);
  if (!m) return null;
  const raw = stripInlineComment(m[1]).trim();
  const q = raw.match(/^["'](.*)["']$/);
  return q ? q[1] : raw || null;
}

/** Parse a `key = 123` integer → number, or null. */
function parseIntValue(line: string, key: string): number | null {
  const re = new RegExp(`^\\s*${key}\\s*=\\s*([0-9]+)\\s*(?:#.*)?$`);
  const m = line.match(re);
  return m ? Number.parseInt(m[1], 10) : null;
}

/**
 * Parse `runtime_tools` from a line. Supports two shapes:
 *   runtime_tools = ["node", "python"]   → ["node", "python"]
 *   runtime_tools = { node = "20", uv = "*" }  → ["node", "uv"]  (table KEYS)
 * Returns the list of TOOL NAMES (versions are irrelevant to the capability check).
 */
function parseRuntimeTools(line: string): string[] | null {
  const m = line.match(/^\s*runtime_tools\s*=\s*(.+)$/);
  if (!m) return null;
  const body = stripInlineComment(m[1]).trim();

  if (body.startsWith("[")) {
    const names: string[] = [];
    const re = /"([^"]+)"|'([^']+)'/g;
    let mm: RegExpExecArray | null;
    while ((mm = re.exec(body)) !== null) {
      const name = (mm[1] || mm[2] || "").trim();
      if (name) names.push(name);
    }
    return names;
  }

  if (body.startsWith("{")) {
    const names: string[] = [];
    // Inline table: capture each `key = ...` left-hand side.
    const re = /([A-Za-z0-9_.-]+)\s*=/g;
    let mm: RegExpExecArray | null;
    while ((mm = re.exec(body)) !== null) {
      const name = mm[1].trim();
      if (name) names.push(name);
    }
    return names;
  }

  return [];
}

/** Parse a string array `key = ["a", "b"]` → values, or null if not that shape. */
function parseStringArray(line: string, key: string): string[] | null {
  const re = new RegExp(`^\\s*${key}\\s*=\\s*\\[(.*)\\]\\s*(?:#.*)?$`);
  const m = line.match(re);
  if (!m) return null;
  const values: string[] = [];
  const r = /"([^"]+)"|'([^']+)'/g;
  let mm: RegExpExecArray | null;
  while ((mm = r.exec(m[1])) !== null) {
    const v = (mm[1] || mm[2] || "").trim();
    if (v) values.push(v);
  }
  return values;
}

/**
 * Parse a capsule.toml into the structured shape the capability check needs.
 * Tolerant of the common real shapes; returns whatever it can extract. The caller
 * decides "no targets at all" → `capsule_toml_invalid`.
 */
export function parseCapsuleTomlForCapabilities(
  content: string,
): ParsedCapsuleToml {
  const targets: Record<string, ParsedCapsuleTomlTarget> = {};
  let defaultTarget: string | undefined;
  let hasServices = false;
  let hasState = false;
  let hasGpu = false;
  const requiredSecrets: string[] = [];

  let section = ""; // normalized current section header (lowercase)
  let currentTargetLabel: string | null = null;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine;

    // Section header: [name] or [[name]].
    const sectionMatch = line.match(/^\s*\[\[?([^\]]+)\]\]?\s*$/);
    if (sectionMatch) {
      section = sectionMatch[1].trim().toLowerCase();
      currentTargetLabel = null;
      if (section.startsWith("targets.")) {
        const label = sectionMatch[1].trim().slice("targets.".length).trim();
        if (label) {
          currentTargetLabel = label;
          targets[label] ??= { runtimeTools: [] };
        }
      } else if (section === "services" || section.startsWith("services.")) {
        hasServices = true;
      } else if (section === "state" || section.startsWith("state.")) {
        hasState = true;
      } else if (section === "gpu") {
        hasGpu = true;
      }
      continue;
    }

    // Within a target block: capture run/build/port/runtime/runtime_version/image/runtime_tools.
    if (currentTargetLabel) {
      const t = targets[currentTargetLabel];
      const run = parseQuotedValue(line, "run");
      if (run !== null) {
        t.run = run;
        continue;
      }
      const build = parseQuotedValue(line, "build");
      if (build !== null) {
        t.build = build;
        continue;
      }
      const runtime = parseQuotedValue(line, "runtime");
      if (runtime !== null) {
        t.runtime = runtime.toLowerCase();
        continue;
      }
      const runtimeVersion = parseQuotedValue(line, "runtime_version");
      if (runtimeVersion !== null) {
        t.runtimeVersion = runtimeVersion;
        continue;
      }
      const image = parseQuotedValue(line, "image");
      if (image !== null) {
        t.image = image;
        continue;
      }
      const tools = parseRuntimeTools(line);
      if (tools !== null) {
        t.runtimeTools = tools;
        continue;
      }
      const port = parseIntValue(line, "port");
      if (port !== null) {
        t.port = port;
        continue;
      }
      continue;
    }

    // Top-level (no section): default_target, and a top-level volume/gpu/secrets shape.
    if (!section) {
      const dt = parseQuotedValue(line, "default_target");
      if (dt !== null) {
        defaultTarget = dt;
        continue;
      }
      if (/^\s*(volume|volumes)\s*=/.test(line)) {
        hasState = true;
        continue;
      }
      if (/^\s*gpu\s*=/.test(line)) {
        // `gpu = true` / `gpu = "..."` → requires GPU (false/"" → no).
        const v = parseQuotedValue(line, "gpu");
        const truthy =
          v !== null
            ? v.toLowerCase() !== "false" && v !== "0" && v !== ""
            : /^\s*gpu\s*=\s*true\s*$/.test(line);
        if (truthy) hasGpu = true;
        continue;
      }
      const reqEnv =
        parseStringArray(line, "required_env") ??
        parseStringArray(line, "secrets");
      if (reqEnv) {
        for (const s of reqEnv) requiredSecrets.push(s);
        continue;
      }
      continue;
    }

    // [secrets] block: each `NAME = ...` (or `required = [...]`) declares a secret.
    if (section === "secrets") {
      const arr =
        parseStringArray(line, "required") ?? parseStringArray(line, "secrets");
      if (arr) {
        for (const s of arr) requiredSecrets.push(s);
        continue;
      }
      const keyMatch = line.match(/^\s*([A-Za-z0-9_.-]+)\s*=/);
      if (keyMatch) requiredSecrets.push(keyMatch[1]);
      continue;
    }
  }

  return {
    defaultTarget,
    targets,
    hasServices,
    hasState,
    hasGpu,
    requiredSecrets,
  };
}
