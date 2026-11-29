/**
 * The immutable Source Revision — which source a build ACTUALLY resolved.
 *
 * # What this is not
 *
 * Not the Source SELECTION (`capsule_submissions.source_json` plus
 * `source_selection_version`): that is what the submitter asked for, it is
 * mutable, and `main` moves. Not a Capsule Revision (Source Closure +
 * Normalized Program Intent) either — `capsule_revisions` is shaped for that
 * and carries none of the columns here.
 *
 * # What `source_tree_digest` does and does not cover
 *
 * It digests the projected source TREE. It is deliberately not called
 * `source_closure_digest`, because the v1 recipe still runs an unpinned
 * dependency install inside the Docker build AFTER this digest is fixed — so
 * two builds sharing one digest can contain different dependency bytes. Naming
 * it a closure would have claimed otherwise, and a name that overstates what a
 * value covers is how a digest becomes a rubber stamp.
 *
 * Pinned, measured dependencies are a NEW field beside this one when they land,
 * never a redefinition of this one.
 *
 * # Why a commit SHA is not the identity
 *
 * The same git commit resolves to different source depending on submodule pins,
 * Git LFS objects and source dependencies. An identity that stopped at the
 * commit would silently merge two builds that are not the same build.
 *
 * # Why the builder is the producer
 *
 * ato-api resolves a ref to a commit and stops; nothing in the Worker expands
 * submodules or LFS. Only the builder checks the tree out, so only the builder
 * can digest the closure — and a row is inserted only once that report arrives,
 * which is why every column is required.
 *
 * # Why a differing receipt is a REFUSAL, not a duplicate
 *
 * Two reports carrying the same six-element identity but different receipts are
 * not a race to be resolved by first-writer-wins. They are contradictory
 * evidence about one identity, and returning the existing row would hide
 * producer non-determinism or tampering while binding THIS build to somebody
 * else's proof. The refusal is explicit: {@link SourceRevisionEvidenceConflict}.
 */
import { eq, and } from "drizzle-orm";

import { sourceRevisions, type SourceRevisionRow } from "../../db/schema";
import { blake3DigestLabel } from "../hash";
import type { createDb } from "../../db";

/** Same shape every other service in this repo uses. */
type Db = ReturnType<typeof createDb>;

/** Wire schema of the builder's source receipt. Versioned separately from the
 *  resolver contract: one names the payload shape, the other the projection
 *  RULES that produced the digest inside it. */
export const SOURCE_RECEIPT_SCHEMA_V1 = "ato.source-receipt/v1" as const;

/**
 * Hard ceiling on a stored receipt.
 *
 * A receipt names the source; it is not a place to put a build log or an
 * unbounded file listing. 64 KiB is far above any legitimate receipt observed
 * and far below anything that would make a D1 row a problem — the point is that
 * the bound EXISTS, so a producer cannot make one row arbitrarily large.
 */
export const MAX_SOURCE_RECEIPT_BYTES = 64 * 1024;

export type SourceProvider = "github" | "codeberg" | "local_archive";
export type CommitAlgorithm = "sha1" | "sha256";

export type SourceRevision = {
  id: string;
  provider: SourceProvider;
  canonicalRepository: string;
  commitAlgorithm: CommitAlgorithm;
  resolvedCommitSha: string;
  sourceTreeDigest: string;
  resolverContractVersion: string;
  sourceReceiptDigest: string;
  createdAt: string;
};

/** The builder's receipt, after validation. */
export type SourceReceiptV1 = {
  schema: typeof SOURCE_RECEIPT_SCHEMA_V1;
  provider: SourceProvider;
  canonical_repository: string;
  commit_algorithm: CommitAlgorithm;
  resolved_commit_sha: string;
  source_tree_digest: string;
  resolver_contract_version: string;
};

export type SourceRevisionFailureCode =
  | "SOURCE_RECEIPT_INVALID"
  | "SOURCE_RECEIPT_DIGEST_MISMATCH"
  | "SOURCE_RECEIPT_TOO_LARGE"
  | "SOURCE_REPOSITORY_REJECTED"
  | "SOURCE_REVISION_EVIDENCE_CONFLICT";

export class SourceRevisionError extends Error {
  readonly code: SourceRevisionFailureCode;
  constructor(code: SourceRevisionFailureCode, message: string) {
    super(message);
    this.name = "SourceRevisionError";
    this.code = code;
  }
}

/** Contradictory evidence for one identity. Never a success. */
export class SourceRevisionEvidenceConflict extends SourceRevisionError {
  readonly revisionId: string;
  readonly storedReceiptDigest: string;
  readonly incomingReceiptDigest: string;
  constructor(args: {
    revisionId: string;
    storedReceiptDigest: string;
    incomingReceiptDigest: string;
  }) {
    super(
      "SOURCE_REVISION_EVIDENCE_CONFLICT",
      // Digests and ids only — never receipt bodies, never repository
      // credentials. This message reaches logs.
      `source revision ${args.revisionId} already holds receipt ` +
        `${args.storedReceiptDigest}; this report carries ` +
        `${args.incomingReceiptDigest}`,
    );
    this.name = "SourceRevisionEvidenceConflict";
    this.revisionId = args.revisionId;
    this.storedReceiptDigest = args.storedReceiptDigest;
    this.incomingReceiptDigest = args.incomingReceiptDigest;
  }
}

/**
 * Canonicalize a repository reference, or refuse.
 *
 * Deliberately NOT `parseGitHubUrl` / `githubUrlMatchesOwnerRepo`: neither
 * inspects `URL.username` / `URL.password`, so both accept
 * `https://user:token@github.com/o/r` today. A credential must never reach a
 * stored identity, and the DB CHECK on `@` is a backstop rather than the guard.
 *
 * The canonical form is exactly one shape — `https://<host>/<owner>/<repo>`,
 * lowercased, `.git` stripped — so two spellings of one repository cannot
 * produce two identities.
 */
export function canonicalizeRepository(
  provider: SourceProvider,
  input: string,
): string {
  if (provider === "local_archive") {
    // Content-addressed, not upload-id-addressed: `upl_<ULID>` is uppercase
    // by construction (Crockford base32), which the
    // `canonical_repository = lower(canonical_repository)` DB CHECK
    // (drizzle/0130) always rejected — the failure was masked only because
    // 'local_archive' itself wasn't a valid provider until drizzle/0156.
    // The archive digest is lowercase hex by construction, so keying on it
    // instead sidesteps the case problem rather than special-casing it, and
    // it is already `resolved_commit_sha` for this provider (see
    // source_materialization_job.ts), so this makes canonical_repository
    // derivable from resolved_commit_sha instead of a second, independent
    // fact that has to be kept in sync with it. It also stops the transport
    // upload id (`upl_...` from the browser folder-upload flow, `cbi_...`
    // from the .capsule bundle importer) from leaking into Source Revision
    // identity: two different upload sessions of the same bytes converge on
    // one revision instead of minting two.
    const value = input.trim();
    if (!/^ato-local:\/\/sha256\/[0-9a-f]{64}$/.test(value)) {
      throw new SourceRevisionError(
        "SOURCE_REPOSITORY_REJECTED",
        "local source identity must name a sha256 archive digest",
      );
    }
    return value;
  }
  const host = provider === "github" ? "github.com" : "codeberg.org";
  const trimmed = input.trim();
  const asUrl = trimmed.includes("://") ? trimmed : `https://${trimmed}`;

  let url: URL;
  try {
    url = new URL(asUrl);
  } catch {
    throw new SourceRevisionError(
      "SOURCE_REPOSITORY_REJECTED",
      "repository is not a valid URL",
    );
  }

  // Userinfo first: the value is a credential, so it must never be echoed back
  // in the message either.
  if (url.username !== "" || url.password !== "") {
    throw new SourceRevisionError(
      "SOURCE_REPOSITORY_REJECTED",
      "repository URL must not carry credentials",
    );
  }
  if (url.protocol !== "https:") {
    throw new SourceRevisionError(
      "SOURCE_REPOSITORY_REJECTED",
      "repository URL must use https",
    );
  }
  if (url.search !== "" || url.hash !== "") {
    throw new SourceRevisionError(
      "SOURCE_REPOSITORY_REJECTED",
      "repository URL must not carry a query or fragment",
    );
  }
  if (url.port !== "") {
    throw new SourceRevisionError(
      "SOURCE_REPOSITORY_REJECTED",
      "repository URL must not carry a port",
    );
  }
  const hostname = url.hostname.toLowerCase().replace(/^www\./, "");
  if (hostname !== host) {
    throw new SourceRevisionError(
      "SOURCE_REPOSITORY_REJECTED",
      `repository host must be ${host}`,
    );
  }

  const parts = url.pathname
    .replace(/^\/+|\/+$/g, "")
    .split("/")
    .filter(Boolean);
  if (parts.length !== 2) {
    throw new SourceRevisionError(
      "SOURCE_REPOSITORY_REJECTED",
      "repository path must be exactly <owner>/<repo>",
    );
  }
  const [owner, repoRaw] = parts;
  const repo = repoRaw.replace(/\.git$/i, "");
  // `.` and `..` would traverse; a charset regex alone does not reject them.
  for (const segment of [owner, repo]) {
    if (segment === "." || segment === ".." || segment === "") {
      throw new SourceRevisionError(
        "SOURCE_REPOSITORY_REJECTED",
        "repository owner and name must not be path traversal segments",
      );
    }
    if (!/^[A-Za-z0-9_.-]+$/.test(segment)) {
      throw new SourceRevisionError(
        "SOURCE_REPOSITORY_REJECTED",
        "repository owner and name carry an unsupported character",
      );
    }
  }
  return `https://${host}/${owner.toLowerCase()}/${repo.toLowerCase()}`;
}

/**
 * RFC 8785-style canonical JSON: object keys sorted, no insignificant
 * whitespace. The digest is over THESE bytes, so two receipts that differ only
 * in key order are the same evidence — and two that differ in any value are
 * not.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`)
    .join(",")}}`;
}

const HEX_40 = /^[0-9a-f]{40}$/;
const HEX_64 = /^[0-9a-f]{64}$/;
/** `<algorithm>:<lowercase hex>`. Shared so every receipt reader agrees. */
export const DIGEST_LABEL = /^[a-z0-9-]+:[0-9a-f]{32,128}$/;

/**
 * Validate a receipt body, failing closed on anything unrecognised.
 *
 * Unknown fields are refused rather than ignored: a receipt written by a newer
 * producer may describe a resolution this build cannot reason about, and
 * silently dropping the field it disagreed about is the failure receipts exist
 * to prevent. There is deliberately no field for a token, path or host — a
 * shape that cannot express a credential cannot leak one.
 */
export function parseSourceReceipt(raw: unknown): SourceReceiptV1 {
  const reject = (why: string): never => {
    throw new SourceRevisionError("SOURCE_RECEIPT_INVALID", why);
  };
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return reject("receipt must be a JSON object");
  }
  const allowed = new Set([
    "schema",
    "provider",
    "canonical_repository",
    "commit_algorithm",
    "resolved_commit_sha",
    "source_tree_digest",
    "resolver_contract_version",
  ]);
  for (const key of Object.keys(raw)) {
    if (!allowed.has(key))
      return reject(`receipt carries unknown field ${key}`);
  }
  const r = raw as Record<string, unknown>;
  const str = (k: string): string => {
    const v = r[k];
    if (typeof v !== "string" || v.length === 0) {
      return reject(`receipt field ${k} must be a non-empty string`);
    }
    return v;
  };

  if (str("schema") !== SOURCE_RECEIPT_SCHEMA_V1) {
    return reject("receipt schema is not ato.source-receipt/v1");
  }
  const provider = str("provider");
  if (
    provider !== "github" &&
    provider !== "codeberg" &&
    provider !== "local_archive"
  ) {
    return reject("receipt provider is unsupported");
  }
  const algorithm = str("commit_algorithm");
  if (algorithm !== "sha1" && algorithm !== "sha256") {
    return reject("receipt commit_algorithm is unsupported");
  }
  const sha = str("resolved_commit_sha");
  const shaOk = algorithm === "sha1" ? HEX_40.test(sha) : HEX_64.test(sha);
  if (!shaOk) {
    return reject(
      `receipt resolved_commit_sha is not a full-length lowercase ${algorithm} hex`,
    );
  }
  const closure = str("source_tree_digest");
  if (!DIGEST_LABEL.test(closure)) {
    return reject("receipt source_tree_digest must be <algo>:<hex>");
  }

  return {
    schema: SOURCE_RECEIPT_SCHEMA_V1,
    provider,
    canonical_repository: str("canonical_repository"),
    commit_algorithm: algorithm,
    resolved_commit_sha: sha,
    source_tree_digest: closure,
    resolver_contract_version: str("resolver_contract_version"),
  };
}

/** The digest of a receipt, computed HERE. */
export function computeReceiptDigest(receipt: SourceReceiptV1): {
  digest: string;
  canonical: string;
} {
  const canonical = canonicalJson(receipt);
  return {
    digest: blake3DigestLabel(new TextEncoder().encode(canonical)),
    canonical,
  };
}

export type ReportedSourceRevision = {
  /** The receipt body exactly as the builder sent it. */
  receipt: unknown;
  /** What the builder says the digest is. Verified, never trusted. */
  reportedReceiptDigest: string;
  /** Mints the row id; injected so tests are deterministic. */
  newId: () => string;
};

/**
 * Find or create the revision this report names.
 *
 *   same six-element identity + same canonical receipt  -> converge
 *   same six-element identity + different receipt       -> refuse
 *   different identity                                  -> a new revision
 *
 * The order matters. `INSERT` is attempted before the equality check so two
 * concurrent reports cannot both see "absent" and both insert; the unique index
 * decides the winner, and the loser then compares against what actually landed.
 */
export async function findOrCreateSourceRevision(
  db: Db,
  input: ReportedSourceRevision,
): Promise<{ revision: SourceRevision; created: boolean }> {
  const receipt = parseSourceReceipt(input.receipt);

  // Size is checked on the CANONICAL bytes, which is what gets stored.
  const { digest, canonical } = computeReceiptDigest(receipt);
  if (new TextEncoder().encode(canonical).length > MAX_SOURCE_RECEIPT_BYTES) {
    throw new SourceRevisionError(
      "SOURCE_RECEIPT_TOO_LARGE",
      `receipt exceeds ${MAX_SOURCE_RECEIPT_BYTES} bytes`,
    );
  }

  // The builder's own digest is an assertion, not an input. A mismatch means
  // the bytes and the claim disagree, and neither is then trustworthy.
  if (input.reportedReceiptDigest !== digest) {
    throw new SourceRevisionError(
      "SOURCE_RECEIPT_DIGEST_MISMATCH",
      `builder reported ${input.reportedReceiptDigest}, recomputed ${digest}`,
    );
  }

  // The repository is re-canonicalized rather than taken from the receipt, so a
  // credential or an alternate spelling cannot enter identity through it.
  const canonicalRepository = canonicalizeRepository(
    receipt.provider,
    receipt.canonical_repository,
  );

  const identity = and(
    eq(sourceRevisions.provider, receipt.provider),
    eq(sourceRevisions.canonicalRepository, canonicalRepository),
    eq(sourceRevisions.commitAlgorithm, receipt.commit_algorithm),
    eq(sourceRevisions.resolvedCommitSha, receipt.resolved_commit_sha),
    eq(sourceRevisions.sourceTreeDigest, receipt.source_tree_digest),
    eq(
      sourceRevisions.resolverContractVersion,
      receipt.resolver_contract_version,
    ),
  );

  const row = {
    id: input.newId(),
    provider: receipt.provider,
    canonicalRepository,
    commitAlgorithm: receipt.commit_algorithm,
    resolvedCommitSha: receipt.resolved_commit_sha,
    sourceTreeDigest: receipt.source_tree_digest,
    resolverContractVersion: receipt.resolver_contract_version,
    sourceReceiptDigest: digest,
    sourceReceiptJson: canonical,
  };

  // Targeted at the identity index by name, NOT `INSERT OR IGNORE` and not a
  // bare `ON CONFLICT DO NOTHING`. Both of those swallow every constraint
  // failure — a CHECK violation, a trigger ABORT — and would turn a rejected
  // row into a silent no-op that the read-back then reports as somebody else's
  // revision. Only a collision on THESE six columns may be ignored; everything
  // else must still throw.
  const inserted = await db
    .insert(sourceRevisions)
    .values(row)
    .onConflictDoNothing({
      target: [
        sourceRevisions.provider,
        sourceRevisions.canonicalRepository,
        sourceRevisions.commitAlgorithm,
        sourceRevisions.resolvedCommitSha,
        sourceRevisions.sourceTreeDigest,
        sourceRevisions.resolverContractVersion,
      ],
    })
    .returning({ id: sourceRevisions.id });
  const created = inserted.length === 1;

  const persisted = (
    await db.select().from(sourceRevisions).where(identity).limit(1)
  )[0] as SourceRevisionRow | undefined;

  if (!persisted) {
    // The insert was refused as a duplicate and the duplicate is not there.
    // Nothing sound can be returned from that.
    throw new SourceRevisionError(
      "SOURCE_RECEIPT_INVALID",
      "source revision vanished between insert and read-back",
    );
  }

  // The convergence check. Both halves matter: the digest catches different
  // evidence, and the canonical bytes catch the case where two different
  // receipts were somehow labelled with one digest — which would be an
  // invariant violation rather than an ordinary conflict, and must not pass.
  if (
    persisted.sourceReceiptDigest !== digest ||
    persisted.sourceReceiptJson !== canonical
  ) {
    throw new SourceRevisionEvidenceConflict({
      revisionId: persisted.id,
      storedReceiptDigest: persisted.sourceReceiptDigest,
      incomingReceiptDigest: digest,
    });
  }

  return { revision: toSourceRevision(persisted), created };
}

/** Project a row to the API shape. The receipt BODY is deliberately absent:
 *  callers get its digest, and anything needing the body reads the row. */
export function toSourceRevision(row: SourceRevisionRow): SourceRevision {
  return {
    id: row.id,
    provider: row.provider as SourceProvider,
    canonicalRepository: row.canonicalRepository,
    commitAlgorithm: row.commitAlgorithm as CommitAlgorithm,
    resolvedCommitSha: row.resolvedCommitSha,
    sourceTreeDigest: row.sourceTreeDigest,
    resolverContractVersion: row.resolverContractVersion,
    sourceReceiptDigest: row.sourceReceiptDigest,
    createdAt: row.createdAt,
  };
}
