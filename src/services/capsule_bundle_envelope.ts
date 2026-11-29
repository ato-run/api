/**
 * The leading JSON envelope of a `.capsule` bundle — the ONLY part of the bytes
 * the TypeScript API is allowed to read.
 *
 * A wire v3/v4 bundle starts with plain JSON: `{"index":{…},"payloads":…}`. The
 * Rust bundle validator is the authority over canonicalisation, digests, closure
 * and the declared routes; TypeScript must not re-implement any of that
 * (workspace AGENTS.md "Portable application bundle interoperability"). What it
 * may do — for example to decide which existing upload lane a .capsule belongs
 * to, or to fail a large Hub upload closed — is read `index.version` and
 * `index.profile` from the first bytes and require them to be a pair this
 * codebase knows.
 *
 * The parser is deliberately strict about the serialized SHAPE (the index must
 * start at byte 0 and be followed by `,"payloads"`): a byte string that does not
 * have that shape is not a bundle this API can classify, and answering "unknown"
 * with a 400 is the correct fail-closed outcome. It never reads past the caller's
 * prefix, so a caller can hand it a bounded Range read of a multi-gigabyte
 * object without buffering the object.
 */

/** How much of the head of a bundle the envelope is allowed to occupy. */
export const CAPSULE_BUNDLE_ENVELOPE_PREFIX_BYTES = 64 * 1024;

export type CapsuleBundleFormatVersion = 3 | 4;
export type CapsuleBundleProfile =
  | "ato.portable-application/1"
  | "ato.portable-application/2";

export type CapsuleBundleEnvelope = {
  format_version: CapsuleBundleFormatVersion;
  profile: CapsuleBundleProfile;
};

/** The version → profile pairing the wire format defines. */
export const CAPSULE_BUNDLE_PROFILE_BY_VERSION: Readonly<
  Record<CapsuleBundleFormatVersion, CapsuleBundleProfile>
> = {
  3: "ato.portable-application/1",
  4: "ato.portable-application/2",
};

export type CapsuleBundleEnvelopeFailure =
  | "bundle_index_missing"
  | "bundle_index_too_large"
  | "bundle_index_invalid"
  | "unsupported_profile";

export type CapsuleBundleEnvelopeRead =
  | { ok: true; envelope: CapsuleBundleEnvelope }
  | { ok: false; code: CapsuleBundleEnvelopeFailure };

/**
 * Read the envelope from a prefix of the bundle bytes.
 *
 * `prefix` must be the FIRST bytes of the object (offset 0) and should be
 * bounded by the caller — {@link CAPSULE_BUNDLE_ENVELOPE_PREFIX_BYTES} is the
 * bound this codebase considers sufficient. The prefix does not have to contain
 * the whole bundle, only its `index` object.
 */
export function readCapsuleBundleEnvelope(
  prefix: Uint8Array,
): CapsuleBundleEnvelopeRead {
  const text = new TextDecoder().decode(prefix);
  const marker = '{"index":';
  if (!text.startsWith(marker)) return { ok: false, code: "bundle_index_missing" };
  const end = text.indexOf('},"payloads"');
  if (end < 0) return { ok: false, code: "bundle_index_too_large" };
  let index: { version?: unknown; profile?: unknown };
  try {
    index = JSON.parse(text.slice(marker.length, end + 1)) as {
      version?: unknown;
      profile?: unknown;
    };
  } catch {
    return { ok: false, code: "bundle_index_invalid" };
  }
  const version = index.version;
  const profile = index.profile;
  if (version === 3 || version === 4) {
    if (profile === CAPSULE_BUNDLE_PROFILE_BY_VERSION[version]) {
      return {
        ok: true,
        envelope: {
          format_version: version,
          profile: CAPSULE_BUNDLE_PROFILE_BY_VERSION[version],
        },
      };
    }
  }
  return { ok: false, code: "unsupported_profile" };
}
