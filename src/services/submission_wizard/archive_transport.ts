/**
 * Getting a source archive to and from object storage, without giving the
 * builder a key to the store.
 *
 * # Why presigned, and why the builder never names the object
 *
 * A builder host holding permanent R2 credentials can read and write every
 * object in the bucket for as long as the credential lives. Presigning moves
 * that authority to the API: the builder receives a URL that permits one method,
 * on one object, for a short time, and holds nothing after it expires.
 *
 * The object key is NEVER an input. It is derived here from the archive digest
 * via {@link expectedObjectKey}, which is the same derivation the intake and the
 * database CHECK use. A builder that could name the key could write bytes to a
 * key describing different bytes — and since the key is what everything
 * downstream fetches by, that is the whole attack.
 *
 * # What a URL is, and is not
 *
 * A presigned URL is a bearer credential with a short life. So:
 *
 * - it is never stored — not in D1, not in a receipt, not in a job row
 * - it is never logged, and {@link redactPresignedUrl} exists for the cases
 *   where something is tempted to
 * - a retry gets a NEW url; expiry is not something to work around
 * - it authorizes ONE key and ONE method
 *
 * # What presigning does not do
 *
 * It does not enforce the size cap. A query-presigned PUT constrains method,
 * key and time, not body length. The cap is therefore checked twice, both
 * post-hoc: once when authorization is requested (a builder that already knows
 * its archive is too large is refused a URL at all) and once at intake, where
 * the stored object's length is HEADed and must equal the receipt. An oversize
 * upload that slips between the two is refused at intake and leaves an orphaned
 * object — which is a garbage-collection problem, not a correctness one.
 *
 * Nothing here trusts R2 object metadata. It is written because it makes the
 * bucket self-describing for an operator, and it is compared on HEAD as a cheap
 * early check — but the authoritative verification is re-digesting the bytes,
 * which happens in the builder after download.
 */
import { presignS3Url } from "../s3_presign";
import { expectedObjectKey } from "./materialization_intake";
import { DIGEST_LABEL } from "./source_revision";
import type { Bindings } from "../../bindings";

/**
 * The largest source archive the wizard will transport.
 *
 * A source tree, compressed. Well above any plausible application repository and
 * well below anything that would make a builder's disk a denial-of-service
 * surface.
 */
export const SOURCE_ARCHIVE_MAX_BYTES = 512 * 1024 * 1024;

/**
 * How long an upload authorization lives.
 *
 * Long enough for one upload of a large archive on a slow link; short enough
 * that a leaked URL is not a standing grant. A builder that needs longer has a
 * problem retrying will not fix, and retrying is what it should do.
 */
export const UPLOAD_TTL_SECONDS = 300;

/** How long a download authorization lives. Same reasoning, shorter body. */
export const DOWNLOAD_TTL_SECONDS = 300;

/** R2 object metadata keys. Descriptive only — never the basis for a decision. */
export const ARCHIVE_DIGEST_METADATA_KEY = "x-amz-meta-ato-archive-digest";
export const ARCHIVE_FORMAT_METADATA_KEY = "x-amz-meta-ato-archive-format";

export type ArchiveTransportConfig = {
  endpoint: string;
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
};

/** The environment slice the archive transport reads. */
export type ArchiveTransportEnv = Partial<
  Pick<
    Bindings,
    | "APP_ENV"
    | "ARTIFACT_S3_ENDPOINT"
    | "ARTIFACT_S3_ACCESS_KEY_ID"
    | "ARTIFACT_S3_SECRET_ACCESS_KEY"
    | "ARTIFACT_S3_REGION"
    | "SOURCE_ARCHIVE_S3_BUCKET"
    | "SOURCE_ARCHIVE_S3_ENDPOINT"
    | "SOURCE_ARCHIVE_S3_ACCESS_KEY_ID"
    | "SOURCE_ARCHIVE_S3_SECRET_ACCESS_KEY"
    | "R2_ACCOUNT_ID"
    | "R2_ACCESS_KEY_ID"
    | "R2_SECRET_ACCESS_KEY"
  >
>;

/**
 * The credential scoped to the source-archive bucket and nothing else.
 *
 * This is the only credential production will use. The endpoint defaults to the
 * account's R2 S3 endpoint because a bucket-scoped R2 token is issued against
 * that same account — `SOURCE_ARCHIVE_S3_ENDPOINT` exists for the case where it
 * is not (a different account, or an S3-compatible store that is not R2).
 */
function scopedSourceArchiveCredential(env: ArchiveTransportEnv) {
  const accessKeyId = env.SOURCE_ARCHIVE_S3_ACCESS_KEY_ID;
  const secretAccessKey = env.SOURCE_ARCHIVE_S3_SECRET_ACCESS_KEY;
  if (!accessKeyId || !secretAccessKey) return null;
  const endpoint =
    env.SOURCE_ARCHIVE_S3_ENDPOINT ??
    (env.R2_ACCOUNT_ID
      ? `https://${env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`
      : undefined);
  if (!endpoint) return null;
  return { endpoint, accessKeyId, secretAccessKey };
}

/**
 * Read the transport config, or report that it is absent.
 *
 * All-or-nothing: a half-configured store is a misconfiguration, and treating
 * it as "partially available" produces a lane that fails at upload time instead
 * of at boot.
 *
 * # Production takes the scoped credential or nothing
 *
 * Presigning is what keeps a permanent key off every builder host, and it is
 * worth exactly as much as the key doing the signing. Signed by the worker's
 * account-wide `R2_ACCESS_KEY_ID`, a presigned URL is still a one-object grant —
 * but the credential BEHIND it can read and write `ato-releases-prod`,
 * `ato-store-artifacts-prod`, every snapshot artifact and every published
 * release binary, and it lives in the same worker that runs submitter-supplied
 * source through a build lane. The blast radius of one bug in that lane is the
 * difference between "someone wrote a junk source archive" and "someone rewrote
 * a release artifact".
 *
 * So production resolves the scoped credential or returns `null`, and `null`
 * makes the wizard's archive lane refuse (`SOURCE_ARCHIVE_TRANSPORT_UNCONFIGURED`)
 * rather than fall back to something wider. A missing secret has to look like a
 * missing secret; the failure that silently keeps working on the account-wide
 * key is the one nobody would have found.
 *
 * Dev and staging keep the fallbacks. Staging is where the lane was built and
 * its buckets hold nothing that outlives a test.
 */
export function archiveTransportFromEnv(
  env: ArchiveTransportEnv,
): ArchiveTransportConfig | null {
  const bucket = env.SOURCE_ARCHIVE_S3_BUCKET;
  const scoped = scopedSourceArchiveCredential(env);

  if (env.APP_ENV === "production") {
    if (!scoped || !bucket) return null;
    return {
      endpoint: scoped.endpoint,
      bucket,
      region: env.ARTIFACT_S3_REGION ?? "auto",
      accessKeyId: scoped.accessKeyId,
      secretAccessKey: scoped.secretAccessKey,
    };
  }

  // ── dev / staging only, below ──
  const artifactLane =
    env.ARTIFACT_S3_ENDPOINT &&
    env.ARTIFACT_S3_ACCESS_KEY_ID &&
    env.ARTIFACT_S3_SECRET_ACCESS_KEY
      ? {
          endpoint: env.ARTIFACT_S3_ENDPOINT,
          accessKeyId: env.ARTIFACT_S3_ACCESS_KEY_ID,
          secretAccessKey: env.ARTIFACT_S3_SECRET_ACCESS_KEY,
        }
      : null;
  // Staging compatibility: the worker already owns an account-wide R2
  // credential, while builders still receive only short-lived one-object
  // grants. Production does NOT reach this line.
  const accountWide =
    env.R2_ACCOUNT_ID && env.R2_ACCESS_KEY_ID && env.R2_SECRET_ACCESS_KEY
      ? {
          endpoint: `https://${env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
          accessKeyId: env.R2_ACCESS_KEY_ID,
          secretAccessKey: env.R2_SECRET_ACCESS_KEY,
        }
      : null;
  const resolved = scoped ?? artifactLane ?? accountWide;
  const endpoint = resolved?.endpoint;
  const accessKeyId = resolved?.accessKeyId;
  const secretAccessKey = resolved?.secretAccessKey;
  if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) return null;
  return {
    endpoint,
    bucket,
    region: env.ARTIFACT_S3_REGION ?? "auto",
    accessKeyId,
    secretAccessKey,
  };
}

export type ArchiveAuthorizationFailureCode =
  | "SOURCE_ARCHIVE_TOO_LARGE"
  | "SOURCE_ARCHIVE_TRANSPORT_UNCONFIGURED"
  | "SOURCE_ARCHIVE_DIGEST_INVALID";

export class ArchiveTransportError extends Error {
  readonly code: ArchiveAuthorizationFailureCode;
  constructor(code: ArchiveAuthorizationFailureCode, message: string) {
    super(message);
    this.name = "ArchiveTransportError";
    this.code = code;
  }
}

/**
 * One authorization. The URL is for immediate use and is not persisted anywhere.
 */
export type ArchiveAuthorization = {
  url: string;
  /** Derived from the digest. Returned so the caller can assert, not choose. */
  objectKey: string;
  expiresInSeconds: number;
};

/**
 * Authorize an upload of exactly one archive.
 *
 * `sizeBytes` is the builder's declared length. It is checked against the cap
 * here so an archive that cannot be accepted is refused before it is
 * transferred, and checked again at intake against what actually landed —
 * because a declaration is not a measurement.
 */
export async function authorizeArchiveUpload(
  config: ArchiveTransportConfig | null,
  input: { sourceArchiveDigest: string; sizeBytes: number; now: Date },
): Promise<ArchiveAuthorization> {
  const cfg = requireConfig(config);
  requireDigestLabel(input.sourceArchiveDigest);
  if (!Number.isSafeInteger(input.sizeBytes) || input.sizeBytes < 0) {
    throw new ArchiveTransportError(
      "SOURCE_ARCHIVE_TOO_LARGE",
      "declared archive size is not a non-negative safe integer",
    );
  }
  if (input.sizeBytes > SOURCE_ARCHIVE_MAX_BYTES) {
    throw new ArchiveTransportError(
      "SOURCE_ARCHIVE_TOO_LARGE",
      `declared archive size ${input.sizeBytes} exceeds ${SOURCE_ARCHIVE_MAX_BYTES}`,
    );
  }
  // Derived, never accepted. This is the line that stops a builder from writing
  // bytes to a key that describes different bytes.
  const objectKey = expectedObjectKey(input.sourceArchiveDigest);
  return {
    url: await presignS3Url({
      method: "PUT",
      endpoint: cfg.endpoint,
      bucket: cfg.bucket,
      key: objectKey,
      region: cfg.region,
      expiresInSeconds: UPLOAD_TTL_SECONDS,
      accessKeyId: cfg.accessKeyId,
      secretAccessKey: cfg.secretAccessKey,
      now: input.now,
    }),
    objectKey,
    expiresInSeconds: UPLOAD_TTL_SECONDS,
  };
}

/**
 * Authorize a download of exactly one archive.
 *
 * Grants read on one key for a few minutes. The bytes it returns are still
 * re-digested by the consumer: this authorizes a fetch, it does not vouch for
 * what comes back.
 */
export async function authorizeArchiveDownload(
  config: ArchiveTransportConfig | null,
  input: { sourceArchiveDigest: string; now: Date },
): Promise<ArchiveAuthorization> {
  const cfg = requireConfig(config);
  requireDigestLabel(input.sourceArchiveDigest);
  const objectKey = expectedObjectKey(input.sourceArchiveDigest);
  return {
    url: await presignS3Url({
      method: "GET",
      endpoint: cfg.endpoint,
      bucket: cfg.bucket,
      key: objectKey,
      region: cfg.region,
      expiresInSeconds: DOWNLOAD_TTL_SECONDS,
      accessKeyId: cfg.accessKeyId,
      secretAccessKey: cfg.secretAccessKey,
      now: input.now,
    }),
    objectKey,
    expiresInSeconds: DOWNLOAD_TTL_SECONDS,
  };
}

/** What the store says about a stored archive. `null` when the key holds nothing. */
export type StoredArchiveHead = {
  size: number;
  /** Declared by the uploader. Compared, never believed on its own. */
  declaredDigest: string | null;
  declaredFormat: string | null;
};

/**
 * Look at what actually landed.
 *
 * Signed as HEAD rather than reusing a GET signature, because SigV4 puts the
 * method in the canonical request.
 *
 * The metadata this returns is the uploader's own claim echoed back. It is
 * compared as a cheap early check; the verification that matters is
 * re-digesting the bytes, and that happens after download.
 */
export async function headStoredArchive(
  config: ArchiveTransportConfig | null,
  input: { sourceArchiveDigest: string; now: Date; fetchImpl?: typeof fetch },
): Promise<StoredArchiveHead | null> {
  const cfg = requireConfig(config);
  requireDigestLabel(input.sourceArchiveDigest);
  const objectKey = expectedObjectKey(input.sourceArchiveDigest);
  const url = await presignS3Url({
    method: "HEAD",
    endpoint: cfg.endpoint,
    bucket: cfg.bucket,
    key: objectKey,
    region: cfg.region,
    expiresInSeconds: DOWNLOAD_TTL_SECONDS,
    accessKeyId: cfg.accessKeyId,
    secretAccessKey: cfg.secretAccessKey,
    now: input.now,
  });

  const doFetch = input.fetchImpl ?? fetch;
  const response = await doFetch(url, { method: "HEAD" });
  if (response.status === 404 || response.status === 403) {
    // 403 is how a missing object presents on a bucket that denies listing.
    return null;
  }
  if (!response.ok) {
    throw new Error(
      `HEAD on the source archive failed with ${response.status}`,
    );
  }
  const length = response.headers.get("content-length");
  const size = length === null ? Number.NaN : Number(length);
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new Error("HEAD on the source archive returned no usable length");
  }
  return {
    size,
    declaredDigest: response.headers.get(ARCHIVE_DIGEST_METADATA_KEY),
    declaredFormat: response.headers.get(ARCHIVE_FORMAT_METADATA_KEY),
  };
}

/**
 * A presigned URL with its signature and credential removed.
 *
 * For the cases where something wants to log "which object" — the query string
 * carries the bearer part, so the whole URL must never reach a log line, a
 * receipt, or an error body.
 */
export function redactPresignedUrl(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.origin}${parsed.pathname}?<presigned>`;
  } catch {
    return "<unparseable presigned url>";
  }
}

/**
 * The digest must be `<algorithm>:<lowercase hex>` before it becomes a key.
 *
 * Not merely a shape check. `expectedObjectKey` is textual, so a digest
 * containing `..` derives a key containing `..`, and a URL path is normalized by
 * the client and the server before it reaches the bucket — `source-archives/
 * sha256/../../etc/passwd` resolves to `etc/passwd`, OUTSIDE the prefix. A test
 * asserting the segments were escaped found they were collapsed instead.
 *
 * The intake validates its digests already, so nothing reachable today is
 * exploitable. This is here because the transport must not depend on that: it
 * signs a grant, and a function that signs grants should not be safe only by
 * virtue of who currently calls it.
 */
function requireDigestLabel(digest: string): void {
  if (!DIGEST_LABEL.test(digest)) {
    throw new ArchiveTransportError(
      "SOURCE_ARCHIVE_DIGEST_INVALID",
      "archive digest must be <algorithm>:<lowercase hex>",
    );
  }
}

function requireConfig(
  config: ArchiveTransportConfig | null,
): ArchiveTransportConfig {
  if (!config) {
    throw new ArchiveTransportError(
      "SOURCE_ARCHIVE_TRANSPORT_UNCONFIGURED",
      "source archive transport is not configured on this environment",
    );
  }
  return config;
}
