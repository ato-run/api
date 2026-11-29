/**
 * AWS SigV4 query-presign for S3-compatible endpoints (WebCrypto, no deps).
 *
 * The single SigV4 implementation in this codebase: `r2_presign.ts` (Store
 * artifact uploads/downloads) delegates here, and the snapshot artifact-
 * transport lane (ato#1002) presigns short-lived GETs for `r2://` artifact
 * locations in restore leases. Path-style addressing
 * (`<endpoint>/<bucket>/<key>`), `host` as the only signed header, and
 * UNSIGNED-PAYLOAD — the shape R2's S3 API expects.
 *
 * `now` is caller-supplied (injectable) so signatures are deterministic under
 * test; production callers pass `new Date()`.
 */

const textEncoder = new TextEncoder();

export type S3PresignOptions = {
  /** HEAD is signed explicitly rather than reusing a GET signature: SigV4 puts
   *  the method in the canonical request, so a GET-presigned URL is not
   *  guaranteed to validate for HEAD on every S3 implementation. */
  method: "GET" | "PUT" | "HEAD";
  /** S3-compatible endpoint origin, e.g. "https://<account>.r2.cloudflarestorage.com".
   *  A path prefix (if any) is preserved ahead of the bucket. */
  endpoint: string;
  bucket: string;
  /** Object key; "/" separates path segments (each segment is RFC3986-encoded). */
  key: string;
  /** SigV4 credential-scope region. R2 uses "auto". */
  region: string;
  expiresInSeconds: number;
  accessKeyId: string;
  secretAccessKey: string;
  /** Signing time (X-Amz-Date) — injectable for deterministic tests. */
  now: Date;
  /**
   * Additional headers the client MUST send for the signature to validate.
   * Each entry is added to the canonical headers and `X-Amz-SignedHeaders`
   * exactly as given (lowercased names, `name:value\n`). Used to force
   * object metadata on a PUT (e.g. `x-amz-meta-schema`, `x-amz-meta-sha256`).
   */
  requiredHeaders?: Record<string, string>;
};

export async function presignS3Url(options: S3PresignOptions): Promise<string> {
  const url = new URL(options.endpoint);
  const amzDate = toAmzDate(options.now); // YYYYMMDD'T'HHMMSS'Z'
  const dateStamp = amzDate.slice(0, 8);

  const host = url.host; // includes a non-default port, which SigV4 signs
  const credentialScope = `${dateStamp}/${options.region}/s3/aws4_request`;

  const basePath = url.pathname === "/" ? "" : url.pathname.replace(/\/$/, "");
  const canonicalUri = encodePath(
    `${basePath}/${options.bucket}/${options.key}`,
  );

  const canonicalHeaderEntries = [
    ["host", host] as const,
    ...Object.entries(options.requiredHeaders ?? {}).map(
      ([name, value]) => [name.toLowerCase(), value] as const,
    ),
  ].sort(([left], [right]) => left.localeCompare(right));
  const signedHeaders = canonicalHeaderEntries
    .map(([name]) => name)
    .join(";");
  const canonicalHeaders = canonicalHeaderEntries
    .map(([name, value]) => `${name}:${value}\n`)
    .join("");

  const queryParams: Record<string, string> = {
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${options.accessKeyId}/${credentialScope}`,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(options.expiresInSeconds),
    "X-Amz-SignedHeaders": signedHeaders,
  };

  const canonicalQuery = canonicalizeQuery(queryParams);
  const payloadHash = "UNSIGNED-PAYLOAD";

  const canonicalRequest = [
    options.method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join("\n");

  const signingKey = await getSigningKey(
    options.secretAccessKey,
    dateStamp,
    options.region,
  );
  const signature = await hmacHex(signingKey, stringToSign);

  const signedQuery = `${canonicalQuery}&X-Amz-Signature=${signature}`;

  return `${url.protocol}//${host}${canonicalUri}?${signedQuery}`;
}

function toAmzDate(date: Date): string {
  const pad = (value: number) => String(value).padStart(2, "0");
  return (
    date.getUTCFullYear().toString() +
    pad(date.getUTCMonth() + 1) +
    pad(date.getUTCDate()) +
    "T" +
    pad(date.getUTCHours()) +
    pad(date.getUTCMinutes()) +
    pad(date.getUTCSeconds()) +
    "Z"
  );
}

function canonicalizeQuery(params: Record<string, string>): string {
  return Object.keys(params)
    .sort()
    .map((key) => `${encodeRFC3986(key)}=${encodeRFC3986(params[key])}`)
    .join("&");
}

function encodeRFC3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function encodePath(path: string): string {
  return path
    .split("/")
    .map((segment) => encodeRFC3986(segment))
    .join("/");
}

async function sha256Hex(message: string): Promise<string> {
  const data = textEncoder.encode(message);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return toHex(hash);
}

async function hmacHex(key: ArrayBuffer, message: string): Promise<string> {
  const data = textEncoder.encode(message);
  const signature = await crypto.subtle.sign(
    "HMAC",
    await importHmacKey(key),
    data,
  );
  return toHex(signature);
}

async function getSigningKey(
  secretAccessKey: string,
  dateStamp: string,
  region: string,
): Promise<ArrayBuffer> {
  const kDate = await hmacRaw(
    textEncoder.encode(`AWS4${secretAccessKey}`),
    dateStamp,
  );
  const kRegion = await hmacRaw(kDate, region);
  const kService = await hmacRaw(kRegion, "s3");
  const kSigning = await hmacRaw(kService, "aws4_request");
  return kSigning;
}

async function hmacRaw(
  key: ArrayBuffer | Uint8Array,
  message: string,
): Promise<ArrayBuffer> {
  const data = textEncoder.encode(message);
  const cryptoKey = await importHmacKey(key);
  return crypto.subtle.sign("HMAC", cryptoKey, data);
}

async function importHmacKey(
  key: ArrayBuffer | Uint8Array,
): Promise<CryptoKey> {
  const rawKey = key instanceof ArrayBuffer ? key : Uint8Array.from(key).buffer;
  return crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

function toHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
