import { z } from "zod";

import { blake3DigestLabel } from "./hash";

// Mirrors the Rust SSOT: origin/nightly crates/capsule/src/contract/execution_contract.rs
// (ato-run/ato, schema `ato.execution-contract/v1`, landed via #1099-#1103). Any change to
// the identity-bearing field set here must be a matching change there — see that file's
// module doc for the normative RFC 8785 canonical form and the §4.2 facet mapping table.

export const EXECUTION_CONTRACT_V1_SCHEMA = "ato.execution-contract/v1";
export const SNAPSHOT_MANIFEST_V1_SCHEMA = "ato.snapshot-manifest/v1";
export const ARTIFACT_ENVELOPE_V1_SCHEMA = "ato.snapshot-artifact-envelope/v1";

// A content digest addresses concrete materialized bytes and may be blake3 or sha256.
const contentDigest = z.string().regex(/^(?:blake3|sha256):[0-9a-f]{64}$/);
// An opaque sub-contract digest commits a sub-contract under a fixed preimage rule
// (blake3(domain || 0x00 || JCS(payload))): it is ALWAYS blake3, never a producer choice.
// A sha256-spelled value is not a valid opaque digest (Rust: InvalidOpaqueContractDigest).
const opaqueDigest = z.string().regex(/^blake3:[0-9a-f]{64}$/);
const nonBlankString = z.string().refine((value) => value.trim().length > 0, {
  message: "must not be empty or whitespace-only",
});
const asciiIdentifier = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9._:/@+\-]*$/, {
  message: "must be a canonical ASCII identifier",
});

// Rust rejects the non-canonical spellings of absence (explicit `null`, explicit `{}`/`[]`)
// for optional identity collections/maps: the only canonical spelling for "nothing here" is
// omitting the key. `z.optional()` already rejects an explicit `null` (it allows `undefined`,
// not `null`); these two helpers add the "non-empty if present" half of that rule.
function nonEmptyIfPresent<T extends z.ZodTypeAny>(schema: T) {
  return schema.refine(
    (value) =>
      Array.isArray(value)
        ? value.length > 0
        : typeof value === "object" && value !== null
          ? Object.keys(value as Record<string, unknown>).length > 0
          : true,
    { message: "must be omitted when empty (explicit {} / [] is non-canonical)" },
  );
}

// --- Canonical guest paths (RFC "Canonical guest paths and ports") -------------------

// Mirrors Rust's `char::is_control()`: the C0 range (incl. NUL, DEL) and the C1 range
// U+0080..=U+009F. A byte-wise C0/DEL-only check would wrongly accept C1 controls such as
// U+0085 (NEL), so this scans by code point, matching the `invalid-c1-control-target` vector.
function isUnicodeControlChar(codePoint: number): boolean {
  return (codePoint >= 0x00 && codePoint <= 0x1f) || codePoint === 0x7f || (codePoint >= 0x80 && codePoint <= 0x9f);
}

// A canonical absolute guest path: leading `/`, no bare `/` root (JSON deserialization on the
// Rust side always uses `GuestPath::parse`, never `parse_allowing_root`), no `.`/`..` segment,
// no repeated or trailing `/`, no backslash, no Unicode control character.
function isCanonicalGuestPath(value: string): boolean {
  if (!value.startsWith("/")) return false;
  for (const ch of value) {
    const codePoint = ch.codePointAt(0)!;
    if (ch === "\\" || isUnicodeControlChar(codePoint)) return false;
  }
  if (value === "/") return false;
  if (value.endsWith("/")) return false;
  const segments = value.split("/").slice(1);
  return segments.every((segment) => segment.length > 0 && segment !== "." && segment !== "..");
}

const guestPath = z.string().refine(isCanonicalGuestPath, {
  message:
    "must be a canonical absolute guest path (no bare '/' root, no '.'/'..' segment, no repeated/trailing slash, no backslash, no Unicode control character)",
});

const utf8Encoder = new TextEncoder();

function compareUtf8Bytes(a: string, b: string): number {
  const bytesA = utf8Encoder.encode(a);
  const bytesB = utf8Encoder.encode(b);
  const len = Math.min(bytesA.length, bytesB.length);
  for (let index = 0; index < len; index += 1) {
    if (bytesA[index] !== bytesB[index]) return bytesA[index] - bytesB[index];
  }
  return bytesA.length - bytesB.length;
}

// Guest-path lists sort segment-wise, and WITHIN each segment by UTF-8 byte lexicographic
// order — NOT UTF-16 code units. The two orders diverge for astral-plane characters: U+E000
// precedes U+10000 under UTF-8/code-point order but follows it under UTF-16 (the astral
// char's lead surrogate 0xD800 sorts below the single unit 0xE000). Pinned by the
// `guest-path-utf8-order` (accepted) / `invalid-guest-path-utf16-order` (rejected) vectors.
// This mirrors Rust's `GuestPath::cmp`: `self.0.split('/').cmp(other.0.split('/'))`.
function compareGuestPaths(a: string, b: string): number {
  const segmentsA = a.split("/");
  const segmentsB = b.split("/");
  const len = Math.min(segmentsA.length, segmentsB.length);
  for (let index = 0; index < len; index += 1) {
    const cmp = compareUtf8Bytes(segmentsA[index], segmentsB[index]);
    if (cmp !== 0) return cmp;
  }
  return segmentsA.length - segmentsB.length;
}

// Plain UTF-16 string comparison. Safe ONLY for ASCII-identifier-keyed lists (dependency /
// build-output / environment-variable / external-state names, content-digest strings): every
// key there is validated `asciiIdentifier` or a `blake3:`/`sha256:` + lowercase-hex digest, so
// UTF-8-byte order and UTF-16-code-unit order coincide (ASCII is single-unit in both). This
// must NEVER be reused for `writable_paths` (arbitrary Unicode `GuestPath`s) — use
// `compareGuestPaths` there instead.
function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function requireSortedUnique<T>(
  values: T[],
  key: (value: T) => string,
  compare: (a: string, b: string) => number,
  ctx: z.RefinementCtx,
): void {
  for (let index = 1; index < values.length; index += 1) {
    if (compare(key(values[index - 1]), key(values[index])) >= 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "must be sorted and contain no duplicates",
        path: [index],
      });
      return;
    }
  }
}

const sortedUniqueStrings = z
  .array(asciiIdentifier)
  .superRefine((values, ctx) => requireSortedUnique(values, (value) => value, compareAscii, ctx));

const sortedUniqueDigests = z
  .array(contentDigest)
  .superRefine((values, ctx) => requireSortedUnique(values, (value) => value, compareAscii, ctx));

const sortedUniqueGuestPaths = z
  .array(guestPath)
  .superRefine((values, ctx) => requireSortedUnique(values, (value) => value, compareGuestPaths, ctx));

export const executionContractV1Schema = z
  .object({
    schema: z.literal(EXECUTION_CONTRACT_V1_SCHEMA),
    // NOTE: `source.kind` / `source.immutable_ref` are deliberately NOT here. The resolved
    // ref that names how these bytes were obtained is non-identity provenance (RFC §4.2):
    // it lives on the non-identity envelope (`ResolvedRefProvenanceV1` on the Rust side),
    // never in the identity-bearing contract, so an alias (mirror URL, tag vs commit) can
    // never split an execution_id. Pinned by the `source-kind-alias` /
    // `source-immutable-ref-alias` shared vectors.
    source: z
      .object({
        digest: contentDigest,
        projection_digest: opaqueDigest,
      })
      .strict(),
    target: z
      .object({
        os: asciiIdentifier,
        architecture: asciiIdentifier,
        abi: asciiIdentifier,
        libc: asciiIdentifier.optional(),
        observable_features: nonEmptyIfPresent(z.record(asciiIdentifier, nonBlankString)).optional(),
      })
      .strict(),
    // `runtime.resolved_ref` is likewise NOT here — see the `source` note above and the
    // `runtime-resolved-ref-alias` vector.
    runtime: z
      .object({
        kind: asciiIdentifier,
        digest: contentDigest,
        dynamic_contract_digest: opaqueDigest,
      })
      .strict(),
    dependencies: nonEmptyIfPresent(
      z.array(
        z
          .object({
            name: asciiIdentifier,
            derivation_digest: contentDigest,
            output_digest: contentDigest,
          })
          .strict(),
      ).superRefine((values, ctx) =>
        requireSortedUnique(values, (value) => value.name, compareAscii, ctx),
      ),
    ).optional(),
    build_outputs: nonEmptyIfPresent(
      z.array(
        z
          .object({
            name: asciiIdentifier,
            digest: contentDigest,
            projection_digest: opaqueDigest,
          })
          .strict(),
      ).superRefine((values, ctx) =>
        requireSortedUnique(values, (value) => value.name, compareAscii, ctx),
      ),
    ).optional(),
    launch: z
      .object({
        argv: z.array(nonBlankString).min(1),
        cwd: guestPath,
        process_model_digest: opaqueDigest,
        environment: nonEmptyIfPresent(
          z.array(
            z
              .object({
                name: asciiIdentifier,
                // The digest of a versioned, self-describing non-secret value payload
                // (`ato.environment-value/v1`), NOT a raw content digest of the value
                // bytes — always blake3, never a producer-chosen preimage.
                value_digest: opaqueDigest,
              })
              .strict(),
          ).superRefine((values, ctx) =>
            requireSortedUnique(values, (value) => value.name, compareAscii, ctx),
          ),
        ).optional(),
        environment_policy_digest: opaqueDigest,
        secret_bindings: nonEmptyIfPresent(sortedUniqueStrings).optional(),
      })
      .strict(),
    filesystem: z
      .object({
        view_digest: contentDigest,
        topology_digest: opaqueDigest,
        readonly_layers: sortedUniqueDigests,
        writable_paths: sortedUniqueGuestPaths,
      })
      .strict(),
    // All three policy digests are opaque sub-contract digests on the same footing as the
    // other opaque facets (always blake3; payload schemas land in a later PR) — NOT generic
    // content digests, so `sha256:`-spelled values are rejected here too.
    policy: z
      .object({
        network_digest: opaqueDigest,
        capability_digest: opaqueDigest,
        filesystem_digest: opaqueDigest,
      })
      .strict(),
    guest_surface: z
      .object({
        bind_address: nonBlankString,
        protocol: asciiIdentifier,
        port: z.number().int().min(1).max(65535).optional(),
        features: nonEmptyIfPresent(sortedUniqueStrings).optional(),
      })
      .strict(),
    external_state: nonEmptyIfPresent(
      z.array(
        z
          .object({
            name: asciiIdentifier,
            target: guestPath,
            access: z.enum(["read-only", "read-write"]),
            schema: nonBlankString,
            snapshot: z.literal("exclude"),
          })
          .strict(),
      ).superRefine((values, ctx) =>
        requireSortedUnique(values, (value) => value.name, compareAscii, ctx),
      ),
    ).optional(),
  })
  .strict();

export type ExecutionContractV1 = z.infer<typeof executionContractV1Schema>;

// --- Canonical JSON (RFC 8785 JCS) -----------------------------------------------------

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("non-finite JSON number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    // Native UTF-16 key sort is intentional here, NOT a bug: every object key in this
    // schema is validated `asciiIdentifier` (including `target.observable_features`'
    // map keys), so UTF-8-byte order and UTF-16-code-unit order always coincide for keys.
    // The real UTF-8-vs-UTF-16 divergence risk in this file is `writable_paths` element
    // ORDER, which arbitrary Unicode `GuestPath`s can exercise — see `compareGuestPaths`.
    // Do not "fix" this sort to byte order without first re-checking against
    // expected/unicode-strings.canonical.json in the shared vector corpus.
    // zod may retain an absent optional contract field as an own property with
    // `undefined`. That is not a JSON value, and JSON serialization omits it;
    // omit it here as well before applying JCS, rather than rejecting a valid
    // wire contract after schema validation.
    return `{${Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
      .join(",")}}`;
  }
  throw new TypeError("execution contract contains a non-JSON value");
}

export function computeExecutionId(contract: ExecutionContractV1): string {
  const encoder = new TextEncoder();
  const domain = encoder.encode(`${EXECUTION_CONTRACT_V1_SCHEMA}\0`);
  // A validated ExecutionContractV1 never has an optional key present-and-empty (the schema
  // rejects that at parse time) or present-and-omitted-as-undefined (zod simply omits an
  // absent optional key rather than including it as `undefined`), so canonicalJson can hash
  // the parsed object directly — no manual "delete if empty" projection needed.
  const canonical = encoder.encode(canonicalJson(contract));
  const input = new Uint8Array(domain.length + canonical.length);
  input.set(domain);
  input.set(canonical, domain.length);
  return blake3DigestLabel(input);
}

// --- Fail-closed duplicate-key detection ------------------------------------------------

/**
 * Scan raw JSON text for a duplicate key at any single object nesting level, before
 * `JSON.parse` gets a chance to silently resolve it to "last value wins". Mirrors Rust's
 * fail-closed duplicate-field rejection (serde's derived struct deserializers, plus the
 * custom `UniqueMapVisitor` for `target.observable_features`): a repeated JSON key must
 * never silently collapse so that two byte-distinct inputs could share a canonical form.
 * Pinned by the `invalid-duplicate-top-level-field` / `invalid-duplicate-nested-field` /
 * `invalid-duplicate-observable-feature` vectors.
 *
 * This only tokenizes enough of the JSON grammar to track object/array nesting and string
 * boundaries (including escapes) — it does not validate full JSON syntax; malformed input
 * either trips this scanner or fails the subsequent `JSON.parse`, and either way the
 * request is rejected, so both outcomes are fail-closed.
 */
export function assertNoDuplicateJsonKeys(text: string): void {
  type Frame = { isObject: boolean; keys: Set<string> | null };
  const stack: Frame[] = [];
  let expectKey = false;
  let index = 0;
  const length = text.length;

  function parseStringLiteral(): string {
    // Precondition: text[index] === '"'.
    index += 1;
    let value = "";
    while (index < length) {
      const ch = text[index];
      if (ch === '"') {
        index += 1;
        return value;
      }
      if (ch === "\\") {
        const escape = text[index + 1];
        switch (escape) {
          case '"':
            value += '"';
            break;
          case "\\":
            value += "\\";
            break;
          case "/":
            value += "/";
            break;
          case "b":
            value += "\b";
            break;
          case "f":
            value += "\f";
            break;
          case "n":
            value += "\n";
            break;
          case "r":
            value += "\r";
            break;
          case "t":
            value += "\t";
            break;
          case "u": {
            const hex = text.slice(index + 2, index + 6);
            value += String.fromCharCode(Number.parseInt(hex, 16));
            index += 4;
            break;
          }
          default:
            throw new Error("invalid JSON string escape");
        }
        index += 2;
        continue;
      }
      value += ch;
      index += 1;
    }
    throw new Error("unterminated JSON string");
  }

  while (index < length) {
    const ch = text[index];
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      index += 1;
      continue;
    }
    if (ch === "{") {
      stack.push({ isObject: true, keys: new Set() });
      index += 1;
      expectKey = true;
      continue;
    }
    if (ch === "[") {
      stack.push({ isObject: false, keys: null });
      index += 1;
      expectKey = false;
      continue;
    }
    if (ch === "}" || ch === "]") {
      stack.pop();
      index += 1;
      expectKey = false;
      continue;
    }
    if (ch === ",") {
      index += 1;
      const top = stack[stack.length - 1];
      expectKey = top !== undefined && top.isObject;
      continue;
    }
    if (ch === ":") {
      index += 1;
      expectKey = false;
      continue;
    }
    if (ch === '"') {
      const stringStart = index;
      const value = parseStringLiteral();
      const top = stack[stack.length - 1];
      if (expectKey && top?.isObject && top.keys) {
        if (top.keys.has(value)) {
          throw new Error(`duplicate JSON object key: ${JSON.stringify(value)}`);
        }
        top.keys.add(value);
      }
      expectKey = false;
      void stringStart;
      continue;
    }
    // A number, `true`, `false`, or `null` literal: skip past it without needing its value.
    const runStart = index;
    while (index < length && !'{}[],:"'.includes(text[index]) && !/\s/.test(text[index])) {
      index += 1;
    }
    if (index === runStart) index += 1;
    expectKey = false;
  }
}

export function parseExecutionContractV1(rawContractJson: string, executionId: string): ExecutionContractV1 {
  assertNoDuplicateJsonKeys(rawContractJson);
  const parsed = executionContractV1Schema.parse(JSON.parse(rawContractJson));
  if (computeExecutionId(parsed) !== executionId) {
    throw new Error("execution_id does not match execution_contract");
  }
  return parsed;
}
