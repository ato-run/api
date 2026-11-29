/**
 * Private Static Web delivery for a ComputeInstance.
 *
 * The public Static Web lane (`ato-edge`) serves anonymous, immutable,
 * content-addressed hosts. This lane serves the SAME artifacts to exactly one
 * authorized member, under a stable per-instance host, with that instance's
 * state injected into the entry document.
 *
 * The public deployment path is deliberately not reused: it exists to hand
 * bytes to anonymous visitors and refuses anything stateful. A private
 * instance has no public deployment, no `p-`/`s-` host label and no
 * eligibility to evaluate — only an owner.
 */

import {
  blobR2Key,
  manifestR2Key,
  parseStaticWebManifest,
  sha256Digest,
  validDigest,
  type StaticWebFileV1,
  type StaticWebManifestV1,
} from "../static_web/contract";
import { hasRuntimeScript } from "./runtime_script_tags";
import { escapeStateForHtml } from "./browser_state";
import { CLAUDE_STORAGE_BRIDGE_PATH } from "./claude_storage_bridge";
import type { HttpTiming } from "../../http_timing";

/** Matches `ato-edge`'s decoder: a path that cannot be decoded is refused. */
function fullyDecode(pathname: string): string | null {
  let decoded = pathname;
  for (let index = 0; index < 8; index += 1) {
    // Re-encoded separators would smuggle a traversal past normalization.
    if (/%(?:2f|5c|00)/i.test(decoded)) return null;
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) return next;
      decoded = next;
    } catch {
      return null;
    }
  }
  return null;
}

/** Normalized manifest path, `""` for root, or null when unsafe. */
export function normalizeInstanceRequestPath(pathname: string): string | null {
  const decoded = fullyDecode(pathname);
  if (decoded === null || decoded.includes("\\") || decoded.includes("\0")) {
    return null;
  }
  const withoutLeadingSlash = decoded.replace(/^\/+/, "");
  if (!withoutLeadingSlash) return "";
  const segments = withoutLeadingSlash.split("/");
  if (
    segments.some((segment) => !segment || segment === "." || segment === "..")
  ) {
    return null;
  }
  const normalized = segments.join("/").normalize("NFC");
  return normalized === withoutLeadingSlash ? normalized : null;
}

export function isHtmlNavigation(request: Request): boolean {
  return (
    request.method === "GET" &&
    (request.headers.get("accept") || "").toLowerCase().includes("text/html")
  );
}

export type ManifestLoad =
  | { ok: true; manifest: StaticWebManifestV1 }
  | { ok: false; code: string };

/** Only immutable artifact bytes live here. Authority and hydrated state never do. */
class ArtifactCache<T> {
  private values = new Map<string, { value: T; units: number }>();
  private units = 0;
  constructor(
    private maxUnits: number,
    private maxEntries = 32,
  ) {}
  get(key: string): T | undefined {
    const entry = this.values.get(key);
    if (!entry) return undefined;
    this.values.delete(key);
    this.values.set(key, entry);
    return entry.value;
  }
  set(key: string, value: T, units: number) {
    if (units > this.maxUnits) return;
    const previous = this.values.get(key);
    if (previous) this.units -= previous.units;
    this.values.delete(key);
    this.values.set(key, { value, units });
    this.units += units;
    while (this.values.size > this.maxEntries || this.units > this.maxUnits) {
      const oldest = this.values.keys().next().value!;
      this.units -= this.values.get(oldest)!.units;
      this.values.delete(oldest);
    }
  }
}

type PreparedTextAsset = {
  body: string;
  etag: string;
  size: number;
  allowsInlineRuntime: boolean;
};
type PreparedAsset = {
  body: ReadableStream<Uint8Array> | string;
  etag: string;
  size: number;
  allowsInlineRuntime?: boolean;
};
type ArtifactCaches = {
  manifests: ArtifactCache<Extract<ManifestLoad, { ok: true }>>;
  text: ArtifactCache<PreparedTextAsset>;
  /** Concurrent first requests for the same immutable object share one read.
   *  Without this, an app that loads 20–40 assets at once makes every one of
   *  them miss the cache and hit R2 in parallel. */
  manifestInflight: Map<string, Promise<ManifestLoad>>;
  textInflight: Map<string, Promise<PreparedTextAsset | null>>;
};
// Retain only completed values: R2 streams and pending I/O belong to the
// originating Workers request and must not be shared across requests.
const artifactCaches = new WeakMap<R2Bucket, ArtifactCaches>();
function cachesFor(artifacts: R2Bucket): ArtifactCaches {
  let caches = artifactCaches.get(artifacts);
  if (!caches) {
    caches = {
      manifests: new ArtifactCache(1024 * 1024),
      text: new ArtifactCache(4 * 1024 * 1024),
      manifestInflight: new Map(),
      textInflight: new Map(),
    };
    artifactCaches.set(artifacts, caches);
  }
  return caches;
}

export function loadInstanceManifest(
  artifacts: R2Bucket,
  manifestDigest: string,
  timing?: HttpTiming,
): Promise<ManifestLoad> {
  const cache = cachesFor(artifacts);
  const hit = cache.manifests.get(manifestDigest);
  if (hit) {
    timing?.point("manifest_cache_hit");
    return Promise.resolve(hit);
  }
  const shared = cache.manifestInflight.get(manifestDigest);
  if (shared) {
    timing?.point("manifest_shared");
    return shared;
  }
  const task = (async (): Promise<ManifestLoad> => {
    const object = await (timing?.measure("manifest_origin", () =>
      artifacts.get(manifestR2Key(manifestDigest)),
    ) ?? artifacts.get(manifestR2Key(manifestDigest)));
    if (!object) return { ok: false, code: "static_web_manifest_missing" };
    const raw = await (timing?.measure("manifest_body", () => object.text()) ??
      object.text());
    // Verify on admission to the cache, never trust the digest supplied by D1.
    const loaded = await (timing?.measure("manifest_verify", () =>
      parseStaticWebManifest(raw, manifestDigest),
    ) ?? parseStaticWebManifest(raw, manifestDigest));
    if (loaded.ok) {
      for (const file of Object.values(loaded.manifest.files))
        Object.freeze(file);
      Object.freeze(loaded.manifest.files);
      Object.freeze(loaded.manifest.routing);
      Object.freeze(loaded.manifest.security.connect_src);
      Object.freeze(loaded.manifest.security.frame_ancestors);
      Object.freeze(loaded.manifest.security);
      Object.freeze(loaded.manifest);
      Object.freeze(loaded);
      cache.manifests.set(manifestDigest, loaded, raw.length);
    }
    return loaded;
  })();
  cache.manifestInflight.set(manifestDigest, task);
  const settle = () => {
    if (cache.manifestInflight.get(manifestDigest) === task)
      cache.manifestInflight.delete(manifestDigest);
  };
  void task.then(settle, settle);
  return task;
}

export interface ResolvedFile {
  path: string;
  file: StaticWebFileV1;
  isEntry: boolean;
}

export const INSTANCE_ASSET_NAMESPACE = "__ato/assets";

/** Stable identity of a versioned asset namespace. */
export function versionedInstanceAssetPath(
  manifestDigest: string,
  path: string,
): string {
  if (!validDigest(manifestDigest)) throw new Error("invalid manifest digest");
  return `/${INSTANCE_ASSET_NAMESPACE}/${manifestDigest}/${path.replace(/^\/+/, "")}`;
}

function assetNamespacePath(pathname: string): {
  path: string;
  manifestDigest: string | null;
} | null {
  const decoded = fullyDecode(pathname);
  if (decoded === null) return null;
  const prefix = `/${INSTANCE_ASSET_NAMESPACE}/`;
  if (!decoded.startsWith(prefix))
    return { path: decoded, manifestDigest: null };
  const rest = decoded.slice(prefix.length);
  const slash = rest.indexOf("/");
  if (slash <= 0) return null;
  const digest = rest.slice(0, slash);
  if (!validDigest(digest)) return null;
  return { path: `/${rest.slice(slash + 1)}`, manifestDigest: digest };
}

export function instanceAssetNamespaceDigest(pathname: string): string | null {
  return assetNamespacePath(pathname)?.manifestDigest ?? null;
}

/** Maps root-relative references into the same manifest namespace. */
export function namespaceAssetReferences(
  body: string,
  manifest: StaticWebManifestV1,
  manifestDigest: string,
  sourcePath = "index.html",
  rewriteRelative = true,
): string {
  const prefix = `/${INSTANCE_ASSET_NAMESPACE}/${manifestDigest}/`;
  const namespaceReference = (reference: string): string => {
    // Relative references in JS/CSS already resolve within the versioned
    // request pathname. Only the entry document needs them made absolute,
    // because it is served from the stable Instance root URL.
    if (!reference.startsWith("/") && !rewriteRelative) {
      return reference;
    }
    if (
      reference.startsWith("#") ||
      reference.startsWith("data:") ||
      reference.startsWith("blob:") ||
      /^[a-z][a-z\d+.-]*:/i.test(reference) ||
      reference.startsWith("//")
    ) {
      return reference;
    }
    let resolved: URL;
    try {
      resolved = new URL(reference, `https://ato.invalid/${sourcePath}`);
    } catch {
      return reference;
    }
    const clean = resolved.pathname.replace(/^\/+/, "");
    if (!manifest.files[clean]) return reference;
    const query = `${resolved.search}${resolved.hash}`;
    return `${prefix}${clean}${query}`;
  };
  const namespaced = body.replace(
    /(["'(])((?:\/|\.{0,2}\/|[A-Za-z0-9_-]+\/)[^\s"'()<>]+)/g,
    (match, opener: string, reference: string) =>
      `${opener}${namespaceReference(reference)}`,
  );
  return namespaced.replace(
    /(\bsrcset\s*=\s*["'])([^"']*)(["'])/gi,
    (_match, opener: string, value: string, closer: string) => {
      const rewritten = value
        .split(",")
        .map((candidate) => {
          const leading = candidate.match(/^\s*/)?.[0] ?? "";
          const trimmed = candidate.slice(leading.length);
          const url = trimmed.split(/\s+/, 1)[0];
          if (!url) return candidate;
          return `${leading}${namespaceReference(url)}${trimmed.slice(url.length)}`;
        })
        .join(",");
      return `${opener}${rewritten}${closer}`;
    },
  );
}

function isTextAsset(mediaType: string): boolean {
  return /^(text\/html|text\/css|text\/javascript|application\/javascript|application\/json|application\/manifest\+json|image\/svg\+xml)/i.test(
    mediaType,
  );
}

/** Conservatively retain external scripts whenever an authored CSP is present. */
async function hasMetaCsp(html: string): Promise<boolean> {
  // The Workers runtime provides HTMLRewriter; the self-hosted Coordinator runs
  // on Node, which does not. Without a parser, "a policy might be authored" is
  // the honest answer: the host's bridge tags stay external script tags, which
  // a strict policy can allow, instead of inlined code the policy might reject.
  if (typeof HTMLRewriter === "undefined") return true;
  let present = false;
  await new HTMLRewriter()
    .on("meta", {
      element(element) {
        const directive = (element.getAttribute("http-equiv") ?? "")
          .trim()
          .toLowerCase();
        // HTMLRewriter exposes raw entity references in attributes. An encoded
        // directive could be CSP, so keep external SDKs without guessing or
        // introducing a second HTML entity parser.
        if (directive === "content-security-policy" || directive.includes("&"))
          present = true;
      },
    })
    .transform(new Response(html))
    .text();
  return present;
}

export async function prepareInstanceAsset(
  artifacts: R2Bucket,
  file: StaticWebFileV1,
  manifest: StaticWebManifestV1,
  manifestDigest: string,
  sourcePath = "index.html",
  rewriteRelative = false,
  timing?: HttpTiming,
): Promise<PreparedAsset | null> {
  if (!isTextAsset(file.media_type)) {
    const object = await readInstanceBlob(artifacts, file.blob);
    return object
      ? { body: object.body, etag: `"${file.blob}"`, size: file.size }
      : null;
  }
  const cache = cachesFor(artifacts);
  const key = JSON.stringify([
    manifestDigest,
    file.blob,
    sourcePath,
    rewriteRelative,
  ]);
  const hit = cache.text.get(key);
  if (hit) {
    timing?.point("artifact_cache_hit");
    return hit;
  }
  const shared = cache.textInflight.get(key);
  if (shared) {
    timing?.point("artifact_shared");
    return shared;
  }
  const task = (async (): Promise<PreparedTextAsset | null> => {
    const object = await (timing?.measure("artifact_origin", () =>
      readInstanceBlob(artifacts, file.blob),
    ) ?? readInstanceBlob(artifacts, file.blob));
    if (!object) return null;
    const bytes = await (timing?.measure("artifact_body", () =>
      object.arrayBuffer(),
    ) ?? object.arrayBuffer());
    // Cache only bytes whose content identity has been checked. A corrupt
    // object is not transformed, served or retained as a successful read.
    if (
      (await (timing?.measure("artifact_verify", () => sha256Digest(bytes)) ??
        sha256Digest(bytes))) !== file.blob
    )
      throw new Error("static_web_blob_digest_mismatch");
    const text = new TextDecoder().decode(bytes);
    const body = namespaceAssetReferences(
      text,
      manifest,
      manifestDigest,
      sourcePath,
      rewriteRelative,
    );
    const prepared = Object.freeze({
      allowsInlineRuntime:
        /^text\/html(?:;|$)/i.test(file.media_type) && !(await hasMetaCsp(body)),
      body,
      etag: `"${await sha256Digest(body)}"`,
      size: new TextEncoder().encode(body).length,
    });
    cache.text.set(key, prepared, body.length);
    return prepared;
  })();
  cache.textInflight.set(key, task);
  const settle = () => {
    if (cache.textInflight.get(key) === task) cache.textInflight.delete(key);
  };
  void task.then(settle, settle);
  return task;
}

/**
 * Resolves a request path to a manifest file, applying SPA fallback for HTML
 * navigations only. A missing asset must stay a 404 — falling back to the
 * entry document for a `.js` request turns a typo into a confusing parse
 * error instead of a missing file.
 */
export function resolveInstanceFile(
  manifest: StaticWebManifestV1,
  request: Request,
  pathname: string,
): ResolvedFile | null {
  const namespaced = assetNamespacePath(pathname);
  if (namespaced === null) return null;
  const normalized = normalizeInstanceRequestPath(namespaced.path);
  if (normalized === null) return null;

  const direct = normalized === "" ? manifest.entry_path : normalized;
  const directFile = manifest.files[direct];
  if (directFile) {
    return {
      path: direct,
      file: directFile,
      isEntry: direct === manifest.entry_path,
    };
  }

  if (
    manifest.routing.spa_fallback &&
    normalized !== "" &&
    isHtmlNavigation(request)
  ) {
    const entry = manifest.files[manifest.entry_path];
    if (entry) {
      return { path: manifest.entry_path, file: entry, isEntry: true };
    }
  }
  return null;
}

export function matchesIfNoneMatch(
  value: string | null,
  etag: string,
): boolean {
  if (!value) return false;
  return value.split(",").some((candidate) => {
    const normalized = candidate.trim().replace(/^W\//, "");
    return normalized === "*" || normalized === etag;
  });
}

/** Artifact placeholder; private instance delivery replaces it and upgrades
 * reserved runtime scripts. Public immutable artifact delivery remains inert. */
export const INSTANCE_STATE_PLACEHOLDER =
  '<script id="__ato_instance_state_v1" type="application/json">null</script>';

/** Observed-schema document: which ComputeSchema the entry was rendered from. */
export const INSTANCE_SCHEMA_ELEMENT_ID = "__ato_schema_v1";

function schemaDocument(schemaId: string): string {
  return (
    '<script id="__ato_schema_v1" type="application/json">' +
    JSON.stringify({ schema_id: schemaId }).replace(/</g, "\\u003c") +
    "</script>"
  );
}

/** Reserved host-managed bridge path, overriding any bundled copy. */
export const INSTANCE_STATE_BRIDGE_PATH = "__ato/instance-state-bridge-v1.js";

/** COOP Presence bridge: ephemeral cursor/focus/typing overlay, state lane untouched. */
export const COOP_PRESENCE_BRIDGE_PATH = "__ato/coop-presence-v1.js";

const BRIDGE_TAG = `<script src="/${INSTANCE_STATE_BRIDGE_PATH}"></script>`;
const COOP_BRIDGE_TAG = `<script src="/${COOP_PRESENCE_BRIDGE_PATH}" defer></script>`;
// NOT deferred: an app that reads `window.storage` at module scope must not
// see it undefined, so this one blocks the parser ahead of application code.
const CLAUDE_STORAGE_BRIDGE_TAG = `<script src="/${CLAUDE_STORAGE_BRIDGE_PATH}"></script>`;

function stateDocument(canonicalState: string): string {
  return (
    '<script id="__ato_instance_state_v1" type="application/json">' +
    escapeStateForHtml(canonicalState) +
    "</script>"
  );
}

/**
 * Where an injected bridge has to go: ahead of the document's first script.
 *
 * Hydration is only meaningful if it finishes before the App reads
 * `localStorage`, and the App's first read can be in its first script. This
 * mirrors the materializer's own insertion point exactly.
 */
function bridgeInsertionPoint(html: string): number {
  const lower = html.toLowerCase();
  const script = lower.indexOf("<script");
  if (script !== -1) return script;
  const head = lower.indexOf("</head>");
  return head !== -1 ? head : 0;
}

export function injectInstanceState(
  html: string,
  canonicalState: string,
  schemaId?: string,
  sync?: { revision: number; generation: number; persistence?: "session" },
  runtime?: { state: string; afterState: string },
): string {
  // Replace bundled runtime tags, even those without a placeholder. The
  // versioned query also bypasses an older cached v1 asset after rollout.
  html = html
    .replace(
      /<script\b[^>]*\bsrc\s*=\s*["'][^"']*__ato\/instance-state-bridge-v1\.js(?:\?[^"']*)?["'][^>]*>\s*<\/script>/gi,
      "",
    )
    .replace(
      /<script\b[^>]*\bid=["']__ato_(?:instance_state|schema|state_sync)_v1["'][^>]*>[\s\S]*?<\/script>/gi,
      "",
    );
  const at = bridgeInsertionPoint(html);
  const meta =
    '<script id="__ato_state_sync_v1" type="application/json">' +
    JSON.stringify(sync ?? { revision: 0, generation: 0 }) +
    "</script>";
  return (
    html.slice(0, at) +
    stateDocument(canonicalState) +
    (schemaId ? schemaDocument(schemaId) : "") +
    meta +
    (runtime?.state ?? BRIDGE_TAG.replace('v1.js"', 'v1.js?sync=2"')) +
    (runtime?.afterState ?? "") +
    html.slice(at)
  );
}

/** COOP Presence is a separate lane from state: splice its tag if absent. */
export function injectCoopPresence(html: string): string {
  if (html.includes(COOP_PRESENCE_BRIDGE_PATH)) return html;
  const at = bridgeInsertionPoint(html);
  return html.slice(0, at) + COOP_BRIDGE_TAG + html.slice(at);
}

/** `window.storage` is its own lane too: splice its tag if absent. */
export function injectClaudeStorage(
  html: string,
  tag = CLAUDE_STORAGE_BRIDGE_TAG,
): string {
  if (hasRuntimeScript(html, CLAUDE_STORAGE_BRIDGE_PATH)) return html;
  const at = bridgeInsertionPoint(html);
  return html.slice(0, at) + tag + html.slice(at);
}

export function instanceAssetHeaders(
  file: StaticWebFileV1,
  etag: string,
): Headers {
  return new Headers({
    "Accept-Ranges": "bytes",
    // Content-addressed by digest, but private to one owner: a shared cache
    // must never hold it, even though the bytes themselves are immutable.
    "Cache-Control": "private, max-age=31536000, immutable",
    "Content-Type": file.media_type,
    ETag: etag,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
  });
}

/**
 * Immutable bytes of a PUBLIC Discover Try.
 *
 * A Try instance owns no durable user data and the App it serves is already
 * public, so these responses may be shared by every visitor and held at the
 * edge. The path is content-addressed, which makes the bytes — not the
 * instance or the visitor — the cache identity. Hydrated documents, instance
 * state and every mutating route stay on the authenticated lane.
 */
export function publicInstanceAssetHeaders(
  file: StaticWebFileV1,
  etag: string,
): Headers {
  return new Headers({
    "Accept-Ranges": "bytes",
    "Cache-Control": "public, max-age=31536000, immutable",
    "Content-Type": file.media_type,
    ETag: etag,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
  });
}

/** The entry document carries per-instance state, so it is never stored. */
export function instanceEntryHeaders(mediaType: string): Headers {
  return new Headers({
    "Cache-Control": "private, no-store",
    "Content-Type": mediaType,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
  });
}

export async function readInstanceBlob(
  artifacts: R2Bucket,
  digest: string,
): Promise<R2ObjectBody | null> {
  return artifacts.get(blobR2Key(digest));
}
