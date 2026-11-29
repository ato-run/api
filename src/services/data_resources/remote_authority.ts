/**
 * Remote DataResource authority: the hosted side of a Resource whose document
 * and head live only at a self-host Coordinator ("origin") reachable through
 * the outbound relay.
 *
 * Order is not negotiable: the caller has already been authorized against the
 * hosted pointer row (grants, bindings, fences, epochs) before this module runs,
 * and every request is then re-authorized by the origin through the relay-only
 * data capability. Nothing is written locally: no document row, no revision, no
 * receipt. A timeout, an offline origin, a revoked origin or a missing
 * capability fails closed with 502 data_authority_unavailable rather than
 * falling back to a local Resource.
 *
 * Wire contract (ato.relay-envelope/1, as implemented by the Coordinator):
 *   { schema, request_id, origin_epoch, method, path, body, authorization }
 * - path is ORIGIN-local (e.g. GET /v1/data-resources/<remote id>);
 * - body is a JSON STRING ("" when the method has no body) so the relay never
 *   needs to parse it;
 * - authorization is exactly "Bearer <capability>";
 * - the reply is { schema, request_id, status, body } where body is a JSON
 *   string and status is the origin's HTTP status.
 * The origin records a receipt per request_id, so a retried write that derives
 * the same request_id is answered from the receipt instead of being applied
 * twice.
 */

import { canonicalJson, sha256Digest } from "../static_web/contract";
import {
  getRelayReply,
  MAX_ENVELOPE_BYTES,
  submitRelayEnvelope,
} from "../relay/origin_relay";
import { fenceOf, type AuthorizedResource } from "./authorize";
import {
  actorFence,
  DataResourceError,
  encodeDocument,
  type RemoteResourceReceipt,
  type RemoteResourceSnapshot,
  type ResourceContext,
  type ResourceMutation,
} from "./contract";

export const RELAY_ENVELOPE_SCHEMA = "ato.relay-envelope/1";
/** Bounded poll for one reply: an origin that cannot answer in this window is
 * unavailable, not "slow" (the hosted request must not hold a Worker open). */
/**
 * How long a hosted request waits for the origin's reply. A relay round trip
 * crosses the edge twice (submit -> origin poll -> reply -> poll), which
 * measured 2.2s on staging even with a warm Worker: a sub-3s budget loses the
 * race and reports the authority as unavailable although the origin answered.
 * Bounded well below the edge request timeout.
 */
export const REMOTE_REPLY_DEADLINE_MS = 9000;
export const REMOTE_REPLY_INTERVAL_MS = 150;

export type RemoteAuthorityRequest = {
  origin_id: string;
  user_id: string;
  origin_epoch: number;
  /** The relay-only data capability; becomes the envelope's bearer. */
  capability: string;
  request_id: string;
  method: "GET" | "POST";
  /** ORIGIN-local path. */
  path: string;
  /** The mutated request body as a JSON string, or "" for a body-less method. */
  body: string;
};

export type RemoteAuthorityReply = {
  /** The origin's HTTP status. */
  status: number;
  /** The origin's JSON body, already parsed. */
  body: unknown;
};

/**
 * The transport seam. Production uses the relay (submit + bounded reply poll);
 * tests inject a fake origin so no case needs a network or a Coordinator.
 */
export interface RemoteAuthorityTransport {
  /** null means "the authority could not be reached" (timeout/offline). */
  dispatch(request: RemoteAuthorityRequest): Promise<RemoteAuthorityReply | null>;
}

export type RelayTransportOptions = {
  deadlineMs?: number;
  intervalMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
};

const defaultSleep = (ms: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, ms));

/** The exact JSON the origin parses. Exported so a test can pin the contract. */
export function buildRelayEnvelope(request: RemoteAuthorityRequest) {
  return JSON.stringify({
    schema: RELAY_ENVELOPE_SCHEMA,
    request_id: request.request_id,
    origin_epoch: request.origin_epoch,
    method: request.method,
    path: request.path,
    body: request.body,
    authorization: `Bearer ${request.capability}`,
  });
}

/**
 * Parse one relay reply. A reply is coherent only when it names the envelope
 * schema, carries an integer status and a JSON string body; anything else is
 * treated as "no authority" rather than guessed at.
 */
export function parseRelayReply(
  raw: string,
): RemoteAuthorityReply | null {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null) return null;
  const reply = value as Record<string, unknown>;
  if (reply.schema !== RELAY_ENVELOPE_SCHEMA) return null;
  const { status, body } = reply;
  if (
    typeof status !== "number" ||
    !Number.isInteger(status) ||
    status < 100 ||
    status > 599
  )
    return null;
  if (typeof body !== "string") return null;
  let parsed: unknown = null;
  if (body.trim() !== "") {
    try {
      parsed = JSON.parse(body);
    } catch {
      return null;
    }
  }
  return { status, body: parsed };
}

/** Relay failures that mean "the authority is not reachable right now". */
const UNAVAILABLE_RELAY_CODES = new Set([
  "relay_origin_not_found",
  "relay_origin_unauthorized",
  "origin_epoch_mismatch",
  "relay_envelope_too_large",
  "relay_queue_full",
  "relay_reply_pending",
]);

function isUnavailableRelayError(error: unknown) {
  return (
    error instanceof DataResourceError && UNAVAILABLE_RELAY_CODES.has(error.code)
  );
}

export function relayAuthorityTransport(
  db: D1Database,
  options: RelayTransportOptions = {},
): RemoteAuthorityTransport {
  const deadlineMs = options.deadlineMs ?? REMOTE_REPLY_DEADLINE_MS;
  const intervalMs = options.intervalMs ?? REMOTE_REPLY_INTERVAL_MS;
  const now = options.now ?? (() => Date.now());
  const sleep = options.sleep ?? defaultSleep;
  return {
    async dispatch(request) {
      const envelope = buildRelayEnvelope(request);
      if (new TextEncoder().encode(envelope).byteLength > MAX_ENVELOPE_BYTES)
        throw new DataResourceError("relay_envelope_too_large", 413);
      try {
        await submitRelayEnvelope(db, request.user_id, request.origin_id, {
          request_id: request.request_id,
          origin_epoch: request.origin_epoch,
          envelope,
        });
      } catch (error) {
        if (isUnavailableRelayError(error)) return null;
        throw error;
      }
      const deadline = now() + deadlineMs;
      for (;;) {
        try {
          const { reply } = await getRelayReply(
            db,
            request.user_id,
            request.origin_id,
            request.request_id,
          );
          // A malformed reply is not going to improve by waiting.
          return parseRelayReply(reply);
        } catch (error) {
          if (!(error instanceof DataResourceError && error.code === "relay_reply_pending")) {
            if (isUnavailableRelayError(error)) return null;
            throw error;
          }
        }
        if (now() + intervalMs > deadline) return null;
        await sleep(intervalMs);
      }
    },
  };
}

/** Test-only: replace the transport so cases never touch the relay. */
let transportOverride: RemoteAuthorityTransport | null = null;
export function setRemoteAuthorityTransportForTests(
  transport: RemoteAuthorityTransport | null,
) {
  transportOverride = transport;
}
const transportFor = (db: D1Database) =>
  transportOverride ?? relayAuthorityTransport(db);

type RemoteOriginRow = {
  id: string;
  user_id: string;
  origin_epoch: number;
  data_capability: string | null;
  revoked_at: string | null;
};

export type RemoteAuthorityTarget = {
  origin_id: string;
  origin_epoch: number;
  capability: string;
  remote_resource_id: string;
  protocol: string;
};

const originRow = (db: D1Database, originId: string) =>
  db
    .prepare(
      "SELECT id,user_id,origin_epoch,data_capability,revoked_at FROM data_relay_origins WHERE id=?",
    )
    .bind(originId)
    .first<RemoteOriginRow>();

/**
 * The caller's own, live origin. Used when adopting a Resource (create): a bad
 * origin id is the caller's mistake, so it is a 404, not an outage.
 */
export async function ownedRelayOrigin(
  db: D1Database,
  userId: string,
  originId: string,
) {
  const row = await originRow(db, originId);
  if (!row || row.revoked_at || row.user_id !== userId)
    throw new DataResourceError("relay_origin_not_found", 404);
  return row;
}

function targetOf(
  origin: RemoteOriginRow,
  remoteResourceId: string,
  protocol: string,
): RemoteAuthorityTarget {
  // No capability means the origin would refuse every envelope: the authority is
  // unavailable for this pointer, not "the user is unauthorized".
  if (!origin.data_capability)
    throw new DataResourceError("data_authority_unavailable", 502);
  return {
    origin_id: origin.id,
    origin_epoch: origin.origin_epoch,
    capability: origin.data_capability,
    remote_resource_id: remoteResourceId,
    protocol,
  };
}

/** Resolve a pointer row's authority, failing closed if it is gone or revoked. */
export async function remoteAuthorityTargetForResource(
  db: D1Database,
  userId: string,
  row: AuthorizedResource,
): Promise<RemoteAuthorityTarget> {
  if (!row.relay_origin_id || !row.remote_resource_id)
    throw new DataResourceError("data_authority_unavailable", 502);
  const origin = await originRow(db, row.relay_origin_id);
  if (!origin || origin.revoked_at || origin.user_id !== userId)
    throw new DataResourceError("data_authority_unavailable", 502);
  return targetOf(origin, row.remote_resource_id, row.protocol_ref);
}

const originPaths = {
  read: (remoteResourceId: string) =>
    `/v1/data-resources/${encodeURIComponent(remoteResourceId)}`,
  operations: (remoteResourceId: string) =>
    `/v1/data-resources/${encodeURIComponent(remoteResourceId)}/operations`,
};

const randomRequestId = (prefix: string) =>
  `ato-remote-${prefix}-${crypto.randomUUID().replaceAll("-", "")}`;

async function dispatchRemote(
  db: D1Database,
  actorUserId: string,
  target: RemoteAuthorityTarget,
  request: Pick<RemoteAuthorityRequest, "method" | "path" | "body" | "request_id">,
) {
  return transportFor(db).dispatch({
    origin_id: target.origin_id,
    user_id: actorUserId,
    origin_epoch: target.origin_epoch,
    capability: target.capability,
    ...request,
  });
}

/** Origin statuses that are a decision about this request, passed through. */
const PASSTHROUGH_STATUS = new Set([400, 404, 409, 413, 422, 429]);
const ERROR_CODE = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * The origin decided against the request. Its status and code are surfaced when
 * they are about the request (CAS conflict, missing remote Resource, quota); a
 * refused capability or an origin-side failure is the hosted link being
 * unavailable (502), never the caller's 403/500.
 */
function originRejection(reply: RemoteAuthorityReply): DataResourceError {
  const body = reply.body;
  const code =
    typeof body === "object" &&
    body !== null &&
    typeof (body as Record<string, unknown>).error === "string"
      ? ((body as Record<string, unknown>).error as string)
      : null;
  if (code && ERROR_CODE.test(code) && PASSTHROUGH_STATUS.has(reply.status))
    return new DataResourceError(
      code,
      reply.status as 400 | 404 | 409 | 413 | 422 | 429,
    );
  return new DataResourceError("data_authority_unavailable", 502);
}

function unavailable() {
  return new DataResourceError("data_authority_unavailable", 502);
}

/** A coherent 2xx reply, or the matching failure. */
function coherentBody(reply: RemoteAuthorityReply | null): Record<string, unknown> {
  if (!reply) throw unavailable();
  if (reply.status < 200 || reply.status >= 300) throw originRejection(reply);
  if (typeof reply.body !== "object" || reply.body === null) throw unavailable();
  return reply.body as Record<string, unknown>;
}

const isCount = (value: unknown, minimum: number) =>
  typeof value === "number" && Number.isInteger(value) && value >= minimum;

type OriginSnapshot = {
  resource_id: string;
  protocol: string;
  display_name: string | null;
  revision: number;
  generation: number;
  content_digest: string;
  byte_size: number;
  document: unknown;
};

/** The Coordinator's ResourceSnapshot, validated rather than trusted. */
function originSnapshot(body: Record<string, unknown>): OriginSnapshot | null {
  const { resource_id, protocol, display_name, document } = body;
  if (typeof resource_id !== "string" || !resource_id) return null;
  if (typeof protocol !== "string" || !protocol) return null;
  if (!isCount(body.revision, 1) || !isCount(body.generation, 0)) return null;
  if (typeof body.content_digest !== "string" || !body.content_digest) return null;
  if (!isCount(body.byte_size, 0)) return null;
  if (!("document" in body)) return null;
  return {
    resource_id,
    protocol,
    display_name: typeof display_name === "string" ? display_name : null,
    revision: body.revision as number,
    generation: body.generation as number,
    content_digest: body.content_digest,
    byte_size: body.byte_size as number,
    document,
  };
}

/** The reference a relay snapshot reports instead of a local revision row. */
export const originRevisionId = (remoteResourceId: string, revision: number) =>
  `origin:${remoteResourceId}@${revision}`;

/**
 * Read the origin's head. The hosted authorization already ran, so this only
 * reports what the authority says — including that it is unreachable.
 */
export async function readRemoteResourceDocument(
  db: D1Database,
  context: ResourceContext,
  row: AuthorizedResource,
): Promise<RemoteResourceSnapshot> {
  const target = await remoteAuthorityTargetForResource(db, context.userId, row);
  // A read must never be answered from a receipt: request_id is random per call
  // so the origin re-reads instead of replaying an older snapshot.
  const reply = await dispatchRemote(db, context.userId, target, {
    request_id: randomRequestId("read"),
    method: "GET",
    path: originPaths.read(target.remote_resource_id),
    body: "",
  });
  const snapshot = originSnapshot(coherentBody(reply));
  if (!snapshot) throw unavailable();
  // Ports match Resources by protocol equality; an origin that reports another
  // protocol means this pointer no longer describes it.
  if (snapshot.protocol !== target.protocol) throw unavailable();
  return {
    resource_id: row.id,
    authority: "relay",
    relay_origin_id: target.origin_id,
    remote_resource_id: target.remote_resource_id,
    head_source: "origin",
    protocol: row.protocol_ref,
    display_name: row.display_name,
    revision_id: originRevisionId(target.remote_resource_id, snapshot.revision),
    revision: snapshot.revision,
    generation: snapshot.generation,
    content_digest: snapshot.content_digest,
    byte_size: snapshot.byte_size,
    document: snapshot.document,
    actor_fence: await actorFence(context),
    access: fenceOf(row),
  };
}

/** The origin's own body for a commit: revision/generation/digest + receipt. */
function originCommit(body: Record<string, unknown>) {
  if (!isCount(body.revision, 1) || !isCount(body.generation, 0)) return null;
  if (typeof body.content_digest !== "string" || !body.content_digest) return null;
  if (!("receipt" in body)) return null;
  return {
    revision: body.revision as number,
    generation: body.generation as number,
    content_digest: body.content_digest,
    receipt: body.receipt ?? null,
  };
}

/**
 * The write body the origin accepts. The hosted mutation request is NOT sent
 * verbatim: its `access` fence is a hosted-grant fence the origin cannot
 * evaluate, and the origin replaces a whole document. Only the origin's own CAS
 * inputs travel.
 */
export function remoteMutationBody(input: ResourceMutation) {
  return JSON.stringify({
    operation_id: input.operation_id,
    expected_revision: input.expected_revision,
    expected_generation: input.expected_generation,
    document: input.changes.value,
  });
}

/**
 * Relay one mutation. The request_id is derived from the operation and the exact
 * bytes it would apply, so a retry of the SAME operation reuses the origin's
 * receipt (applied once) while a different payload cannot inherit it.
 */
export async function mutateRemoteResource(
  db: D1Database,
  context: ResourceContext,
  input: ResourceMutation,
  row: AuthorizedResource,
): Promise<RemoteResourceReceipt> {
  const target = await remoteAuthorityTargetForResource(db, context.userId, row);
  const encoded = await encodeDocument(input.changes.value);
  const body = remoteMutationBody(input);
  const requestId = `ato-remote-write-${await sha256Digest(
    canonicalJson({
      schema: "ato.remote-authority-request/1",
      origin_id: target.origin_id,
      remote_resource_id: target.remote_resource_id,
      actor_user_id: context.userId,
      operation_id: input.operation_id,
      expected_revision: input.expected_revision,
      expected_generation: input.expected_generation,
      document: input.changes.value,
    }),
  )}`;
  const request: RemoteAuthorityRequest = {
    origin_id: target.origin_id,
    user_id: context.userId,
    origin_epoch: target.origin_epoch,
    capability: target.capability,
    request_id: requestId,
    method: "POST",
    path: originPaths.operations(target.remote_resource_id),
    body,
  };
  // Refuse what the relay cannot carry before queueing it, so the caller gets a
  // size error instead of an indistinguishable 502.
  if (new TextEncoder().encode(buildRelayEnvelope(request)).byteLength > MAX_ENVELOPE_BYTES)
    throw new DataResourceError("relay_envelope_too_large", 413);
  const reply = await dispatchRemote(db, context.userId, target, request);
  const commit = originCommit(coherentBody(reply));
  if (!commit) throw unavailable();
  return {
    resource_id: row.id,
    protocol: row.protocol_ref,
    revision_id: originRevisionId(target.remote_resource_id, commit.revision),
    revision: commit.revision,
    generation: commit.generation,
    content_digest: commit.content_digest,
    // The origin does not echo the stored size; this is the canonical size of
    // the document that was submitted, not a local row.
    byte_size: encoded.bytes,
    actor_fence: input.actor_fence,
    access: fenceOf(row),
    authority: "relay",
    relay_origin_id: target.origin_id,
    remote_resource_id: target.remote_resource_id,
    origin_receipt: commit.receipt,
  };
}

/**
 * Adopt an origin Resource: fetch its current head once so the created pointer
 * carries the origin's revision/generation/digest and its protocol is verified
 * to match. A failed fetch creates nothing.
 */
export async function remoteOriginHead(
  db: D1Database,
  userId: string,
  input: {
    relay_origin_id: string;
    remote_resource_id: string;
    protocol: string;
  },
) {
  const origin = await ownedRelayOrigin(db, userId, input.relay_origin_id);
  const target = targetOf(origin, input.remote_resource_id, input.protocol);
  const reply = await dispatchRemote(db, userId, target, {
    request_id: randomRequestId("adopt"),
    method: "GET",
    path: originPaths.read(target.remote_resource_id),
    body: "",
  });
  const snapshot = originSnapshot(coherentBody(reply));
  if (!snapshot) throw unavailable();
  if (snapshot.protocol !== input.protocol)
    throw new DataResourceError("data_authority_protocol_mismatch", 409);
  return { target, snapshot };
}
