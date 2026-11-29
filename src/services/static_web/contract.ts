/**
 * Static Web manifest / receipt / deployment contract validation.
 *
 * The SAME bytes and digests the Rust producer (ato#1227) and `ato-edge` (the
 * data plane) pin. This module is the API-side mirror: a loose third schema
 * here would let the API accept bytes the edge refuses, so every field, limit,
 * MIME, path rule, connect_src rule, frame-ancestor set, key derivation, and
 * metadata requirement is re-implemented and re-tested against the golden
 * fixtures.
 *
 * Registration trusts an authenticated builder's byte hashes and HEAD-checks
 * R2 size + metadata. Instance delivery additionally verifies the manifest and
 * text blob bytes before retaining them in its immutable cache; this does not
 * establish full-closure verification, including binary blobs, at activation.
 * A hostile-builder threat model still needs a separate complete verifier.
 */

import { canonicalJson } from "../execution_contract_v1";

const DIGEST = /^sha256:[a-f0-9]{64}$/;
const MIME_TYPES = new Set([
  "application/javascript; charset=utf-8",
  "application/json; charset=utf-8",
  "application/manifest+json; charset=utf-8",
  "application/wasm",
  "application/octet-stream",
  "application/vnd.ms-fontobject",
  "font/otf",
  "font/ttf",
  "font/woff",
  "font/woff2",
  "image/avif",
  "image/gif",
  "image/x-icon",
  "image/jpeg",
  "image/png",
  "image/svg+xml",
  "image/webp",
  "text/css; charset=utf-8",
  "text/html; charset=utf-8",
  "text/javascript; charset=utf-8",
  "text/plain; charset=utf-8",
]);
export const MAX_FILE_COUNT = 10_000;
export const MAX_FILE_SIZE = 64 * 1024 * 1024;
export const MAX_TOTAL_SIZE = 1024 * 1024 * 1024;
export const MAX_CONNECT_SRC = 64;

export const STATIC_WEB_MANIFEST_V1_SCHEMA = "ato.static-web-manifest/v1";
export const STATIC_WEB_BUNDLE_RECEIPT_V1_SCHEMA =
  "ato.static-web-bundle-receipt/v1";
export const STATIC_WEB_BLOB_V1_SCHEMA = "ato.static-blob/v1";
export const STATIC_WEB_DEPLOYMENT_V1_SCHEMA = "ato.static-deployment/v1";

/** The embedding origins a v1 manifest is produced with, in the only
 *  permitted order. Mirrored byte-for-byte by the Rust producer and the
 *  ato-contents edge validators. */
export const STATIC_WEB_FRAME_ANCESTORS = [
  "https://ato.run",
  "https://app.ato.run",
  "https://stg-app.ato.run",
] as const;

/** The set every manifest published before 2026-11 carries. It still lists
 *  the retired Store origin; those manifests stay valid (and content-addressed)
 *  so they are accepted, never produced. */
export const STATIC_WEB_FRAME_ANCESTORS_LEGACY_V1 = [
  "https://ato.run",
  "https://app.ato.run",
  "https://staging.store.ato.run",
  "https://stg-app.ato.run",
] as const;

/** True when `list` is exactly one of the accepted v1 frame-ancestor sets. */
export function isAcceptedStaticWebFrameAncestors(
  list: readonly string[],
): boolean {
  const joined = list.join("\0");
  return (
    joined === STATIC_WEB_FRAME_ANCESTORS.join("\0") ||
    joined === STATIC_WEB_FRAME_ANCESTORS_LEGACY_V1.join("\0")
  );
}

export type StaticWebEnvironment = "production" | "staging";

export interface StaticWebFileV1 {
  blob: string;
  size: number;
  media_type: string;
}

export interface StaticWebManifestV1 {
  schema: typeof STATIC_WEB_MANIFEST_V1_SCHEMA;
  materialization_id: string;
  entry_path: string;
  routing: { spa_fallback: boolean };
  files: Record<string, StaticWebFileV1>;
  security: { connect_src: string[]; frame_ancestors: string[] };
}

export interface StaticWebBlobMetadataV1 {
  schema: typeof STATIC_WEB_BLOB_V1_SCHEMA;
  sha256: string;
}

export interface StaticWebBlobReceiptV1 {
  digest: string;
  size: number;
  r2_key: string;
  custom_metadata: StaticWebBlobMetadataV1;
}

export interface StaticWebBundleReceiptV1 {
  schema: typeof STATIC_WEB_BUNDLE_RECEIPT_V1_SCHEMA;
  materialization_id: string;
  manifest_digest: string;
  manifest_r2_key: string;
  production_host_label: string;
  staging_host_label: string;
  entry_path: string;
  file_count: number;
  total_size: number;
  blobs: StaticWebBlobReceiptV1[];
}

export interface StaticWebDeploymentV1 {
  schema: typeof STATIC_WEB_DEPLOYMENT_V1_SCHEMA;
  environment: StaticWebEnvironment;
  host_label: string;
  status: "preparing" | "active" | "suspended" | "retired";
  manifest_digest: string;
  materialization_id: string;
  policy_version: "static-policy-v1";
  activated_at: string;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function hasOnlyKeys(
  value: Record<string, unknown>,
  keys: readonly string[],
): boolean {
  return Object.keys(value).every((key) => keys.includes(key));
}

/** RFC 8785 JSON Canonicalization Scheme — matches `ato-edge` exactly. */
export { canonicalJson };

export async function sha256Digest(
  value: string | ArrayBuffer,
): Promise<string> {
  const bytes =
    typeof value === "string" ? new TextEncoder().encode(value) : value;
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return `sha256:${Array.from(hash, (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("")}`;
}

export function validMaterializationId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(value);
}

export function validDigest(value: unknown): value is string {
  return typeof value === "string" && DIGEST.test(value);
}

/** RFC 4648 base32 (lowercase, `a-z2-7`), matching `ato-edge::hexToBase32`. */
export function hexToBase32(hexDigest: string): string {
  const bytes =
    hexDigest.match(/../g)?.map((pair) => Number.parseInt(pair, 16)) ?? [];
  let buffer = 0;
  let bits = 0;
  let output = "";
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += "abcdefghijklmnopqrstuvwxyz234567"[
        (buffer >>> (bits - 5)) & 31
      ];
      bits -= 5;
    }
  }
  if (bits > 0)
    output += "abcdefghijklmnopqrstuvwxyz234567"[(buffer << (5 - bits)) & 31];
  return output;
}

export function hostLabel(environment: "p" | "s", digest: string): string {
  if (!validDigest(digest)) throw new Error("static_web_invalid_digest");
  return `${environment}-${hexToBase32(digest.slice("sha256:".length))}`;
}

export function manifestR2Key(digest: string): string {
  if (!validDigest(digest)) throw new Error("static_web_invalid_digest");
  return `static/v1/manifests/sha256/${digest.slice("sha256:".length)}.json`;
}

export function receiptR2Key(digest: string): string {
  if (!validDigest(digest)) throw new Error("static_web_invalid_digest");
  return `static/v1/receipts/sha256/${digest.slice("sha256:".length)}.json`;
}

export function blobR2Key(digest: string): string {
  if (!validDigest(digest)) throw new Error("static_web_invalid_digest");
  return `static/v1/blobs/sha256/${digest.slice("sha256:".length)}`;
}

function normalizeRequestPath(path: string): string | null {
  if (!path.startsWith("/")) return null;
  const segments = path.split("/");
  if (segments.some((segment) => segment === "." || segment === "..")) {
    return null;
  }
  const normalized = segments.filter((segment) => segment.length > 0).join("/");
  return normalized;
}

function isPublicDnsHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.includes(":") ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)
  ) {
    return false;
  }
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(
    host,
  );
}

function validConnectOrigin(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      (url.protocol === "https:" || url.protocol === "wss:") &&
      url.origin === value &&
      !url.username &&
      !url.password &&
      isPublicDnsHostname(url.hostname)
    );
  } catch {
    return false;
  }
}

function validFrameAncestor(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      url.protocol === "https:" &&
      url.origin === value &&
      !url.username &&
      !url.password
    );
  } catch {
    return false;
  }
}

function validStringArray(
  value: unknown,
  validate: (item: string) => boolean,
): value is string[] {
  return (
    Array.isArray(value) &&
    value.every((item) => typeof item === "string" && validate(item))
  );
}

function parseFile(value: unknown): StaticWebFileV1 | null {
  if (!isRecord(value) || !hasOnlyKeys(value, ["blob", "size", "media_type"])) {
    return null;
  }
  const { blob, size, media_type: mediaType } = value;
  if (
    typeof blob !== "string" ||
    !DIGEST.test(blob) ||
    typeof size !== "number" ||
    !Number.isSafeInteger(size) ||
    size < 0 ||
    size > MAX_FILE_SIZE ||
    typeof mediaType !== "string" ||
    !MIME_TYPES.has(mediaType)
  ) {
    return null;
  }
  return { blob, size, media_type: mediaType };
}

export type ParsedStaticWebManifest =
  | { ok: true; manifest: StaticWebManifestV1 }
  | { ok: false; code: string };

/**
 * Parse + validate a manifest, binding it to the expected digest. This is the
 * SAME validation the data plane performs — a manifest that passes here is
 * exactly the bytes `ato-edge` will serve.
 */
export async function parseStaticWebManifest(
  raw: string,
  expectedDigest: string,
): Promise<ParsedStaticWebManifest> {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return { ok: false, code: "static_web_manifest_invalid_json" };
  }
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "schema",
      "materialization_id",
      "entry_path",
      "routing",
      "files",
      "security",
    ])
  ) {
    return { ok: false, code: "static_web_manifest_shape" };
  }
  let canonical: string;
  try {
    canonical = canonicalJson(value);
  } catch {
    return { ok: false, code: "static_web_manifest_not_json" };
  }
  if (raw !== canonical) {
    return { ok: false, code: "static_web_manifest_not_canonical" };
  }
  if ((await sha256Digest(canonical)) !== expectedDigest) {
    return { ok: false, code: "static_web_manifest_digest_mismatch" };
  }
  if (value.schema !== STATIC_WEB_MANIFEST_V1_SCHEMA) {
    return { ok: false, code: "static_web_manifest_schema" };
  }
  if (!validMaterializationId(value.materialization_id)) {
    return { ok: false, code: "static_web_manifest_materialization_id" };
  }
  const entryPath = value.entry_path;
  if (
    typeof entryPath !== "string" ||
    normalizeRequestPath(`/${entryPath}`) !== entryPath
  ) {
    return { ok: false, code: "static_web_manifest_entry_path" };
  }
  if (
    !isRecord(value.routing) ||
    !hasOnlyKeys(value.routing, ["spa_fallback"]) ||
    typeof value.routing.spa_fallback !== "boolean"
  ) {
    return { ok: false, code: "static_web_manifest_routing" };
  }
  if (!isRecord(value.files) || !isRecord(value.security)) {
    return { ok: false, code: "static_web_manifest_files_or_security" };
  }
  if (!hasOnlyKeys(value.security, ["connect_src", "frame_ancestors"])) {
    return { ok: false, code: "static_web_manifest_security_shape" };
  }
  if (
    !validStringArray(value.security.connect_src, validConnectOrigin) ||
    !validStringArray(value.security.frame_ancestors, validFrameAncestor) ||
    value.security.frame_ancestors.length === 0 ||
    new Set(value.security.connect_src).size !==
      value.security.connect_src.length ||
    new Set(value.security.frame_ancestors).size !==
      value.security.frame_ancestors.length
  ) {
    return { ok: false, code: "static_web_manifest_security" };
  }
  // Sorted ASCII order, mirroring the Rust contract's ASCII-dictionary rule.
  const sortedConnectSrc = [...value.security.connect_src].sort();
  if (
    sortedConnectSrc.join("\0") !== value.security.connect_src.join("\0") ||
    value.security.connect_src.length > MAX_CONNECT_SRC
  ) {
    return { ok: false, code: "static_web_manifest_connect_src_order" };
  }
  if (!isAcceptedStaticWebFrameAncestors(value.security.frame_ancestors)) {
    return { ok: false, code: "static_web_manifest_frame_ancestors" };
  }

  const entries = Object.entries(value.files);
  if (!entries.length || entries.length > MAX_FILE_COUNT) {
    return { ok: false, code: "static_web_manifest_closure" };
  }
  let totalSize = 0;
  const files: Record<string, StaticWebFileV1> = {};
  for (const [path, fileValue] of entries) {
    if (
      normalizeRequestPath(`/${path}`) !== path ||
      Object.hasOwn(files, path)
    ) {
      return { ok: false, code: "static_web_manifest_file_path" };
    }
    const file = parseFile(fileValue);
    if (!file) return { ok: false, code: "static_web_manifest_file" };
    totalSize += file.size;
    if (totalSize > MAX_TOTAL_SIZE) {
      return { ok: false, code: "static_web_manifest_closure" };
    }
    files[path] = file;
  }
  if (!files[entryPath]) {
    return { ok: false, code: "static_web_manifest_missing_entry" };
  }
  return {
    ok: true,
    manifest: {
      schema: STATIC_WEB_MANIFEST_V1_SCHEMA,
      materialization_id: value.materialization_id,
      entry_path: entryPath,
      routing: { spa_fallback: value.routing.spa_fallback },
      files,
      security: {
        connect_src: [...value.security.connect_src],
        frame_ancestors: [...value.security.frame_ancestors],
      },
    },
  };
}

export async function parseStaticWebReceipt(
  raw: string,
  manifest: StaticWebManifestV1,
  expectedReceiptDigest: string,
): Promise<
  { ok: true; receipt: StaticWebBundleReceiptV1 } | { ok: false; code: string }
> {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return { ok: false, code: "static_web_receipt_invalid_json" };
  }
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "schema",
      "materialization_id",
      "manifest_digest",
      "manifest_r2_key",
      "production_host_label",
      "staging_host_label",
      "entry_path",
      "file_count",
      "total_size",
      "blobs",
    ])
  ) {
    return { ok: false, code: "static_web_receipt_shape" };
  }
  let canonical: string;
  try {
    canonical = canonicalJson(value);
  } catch {
    return { ok: false, code: "static_web_receipt_not_json" };
  }
  if (raw !== canonical) {
    return { ok: false, code: "static_web_receipt_not_canonical" };
  }
  if ((await sha256Digest(canonical)) !== expectedReceiptDigest) {
    return { ok: false, code: "static_web_receipt_digest_mismatch" };
  }

  const manifestDigest = await manifestBlobDigest(manifest);
  if (value.schema !== STATIC_WEB_BUNDLE_RECEIPT_V1_SCHEMA) {
    return { ok: false, code: "static_web_receipt_schema" };
  }
  if (
    value.materialization_id !== manifest.materialization_id ||
    value.manifest_digest !== manifestDigest ||
    value.manifest_r2_key !== manifestR2Key(manifestDigest) ||
    value.production_host_label !== hostLabel("p", manifestDigest) ||
    value.staging_host_label !== hostLabel("s", manifestDigest) ||
    value.entry_path !== manifest.entry_path ||
    value.file_count !== Object.keys(manifest.files).length ||
    value.total_size !==
      Object.values(manifest.files).reduce((sum, file) => sum + file.size, 0)
  ) {
    return { ok: false, code: "static_web_receipt_manifest_mismatch" };
  }
  if (!Array.isArray(value.blobs) || value.blobs.length === 0) {
    return { ok: false, code: "static_web_receipt_blobs" };
  }
  const expectedByDigest = new Map<string, number>();
  for (const file of Object.values(manifest.files)) {
    expectedByDigest.set(file.blob, file.size);
  }
  if (value.blobs.length !== expectedByDigest.size) {
    return { ok: false, code: "static_web_receipt_blob_count" };
  }
  let previous: string | null = null;
  for (const blobValue of value.blobs) {
    if (
      !isRecord(blobValue) ||
      !hasOnlyKeys(blobValue, ["digest", "size", "r2_key", "custom_metadata"])
    ) {
      return { ok: false, code: "static_web_receipt_blob_shape" };
    }
    const { digest, size, r2_key, custom_metadata } = blobValue;
    if (
      typeof digest !== "string" ||
      !DIGEST.test(digest) ||
      typeof size !== "number" ||
      size > MAX_FILE_SIZE ||
      (previous !== null && digest <= previous) ||
      typeof r2_key !== "string" ||
      r2_key !== blobR2Key(digest) ||
      !isRecord(custom_metadata) ||
      !hasOnlyKeys(custom_metadata, ["schema", "sha256"]) ||
      custom_metadata.schema !== STATIC_WEB_BLOB_V1_SCHEMA ||
      custom_metadata.sha256 !== digest
    ) {
      return { ok: false, code: "static_web_receipt_blob" };
    }
    previous = digest;
    if (expectedByDigest.get(digest) !== size) {
      return { ok: false, code: "static_web_receipt_blob_inventory" };
    }
  }
  return {
    ok: true,
    receipt: value as unknown as StaticWebBundleReceiptV1,
  };
}

/** The manifest's own content digest (canonical bytes → sha256). */
export async function manifestBlobDigest(
  manifest: StaticWebManifestV1,
): Promise<string> {
  return sha256Digest(canonicalJson(manifest));
}

/**
 * The deployment record that `ato-edge` reads from KV. The API constructs
 * these from D1 desired state — the edge only ever consumes the `active` form.
 */
export function deploymentRecord(input: {
  environment: StaticWebEnvironment;
  hostLabel: string;
  status: "preparing" | "active" | "suspended" | "retired";
  manifestDigest: string;
  materializationId: string;
  activatedAt: string;
}): StaticWebDeploymentV1 {
  if (
    input.hostLabel !==
    hostLabel(
      input.environment === "production" ? "p" : "s",
      input.manifestDigest,
    )
  ) {
    throw new Error("static_web_host_label_mismatch");
  }
  return {
    schema: STATIC_WEB_DEPLOYMENT_V1_SCHEMA,
    environment: input.environment,
    host_label: input.hostLabel,
    status: input.status,
    manifest_digest: input.manifestDigest,
    materialization_id: input.materializationId,
    policy_version: "static-policy-v1",
    activated_at: input.activatedAt,
  };
}
