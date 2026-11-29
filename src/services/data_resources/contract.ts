import { z } from "zod";
import { canonicalJson, sha256Digest } from "../static_web/contract";

export const JSON_DOCUMENT_PROTOCOL = "ato.data.json@1";
/**
 * Any `ato.*@N` protocol label may back a document Resource. The document
 * store holds JSON bytes; the protocol says what those bytes mean, and Ports
 * match Resources by equality on it. Gating reads/writes/creation on one
 * well-known value would make every future protocol a product outage rather
 * than a label nobody has declared a Port for yet.
 */
export const dataProtocol = z
  .string()
  .regex(/^ato\.[A-Za-z0-9_.-]+@[1-9][0-9]*$/);
/**
 * An application-owned protocol reference: `<publisher>.<name>@<version>`.
 * The publisher is a lowercase DNS-ish label and the version is mandatory, so
 * a protocol title can evolve without reinterpreting documents written under
 * an earlier version. `ato.*@N` keeps matching `dataProtocol` first; both
 * forms are stored verbatim and compared by equality.
 */
export const appProtocol = z
  .string()
  .regex(/^[a-z][a-z0-9-]{0,62}(?:\.[A-Za-z0-9_-]+)+@[1-9][0-9]*$/);
/** Common syntax check for the protocol identity stored on a Resource. */
export const protocolRef = z.union([dataProtocol, appProtocol]);
/** A Protocol operation name. The meaning is owned by the protocol, not here. */
export const operationName = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/);
export const MAX_DOCUMENT_BYTES = 1024 * 1024;
export const RESOURCE_RECEIPT_DAYS = 30;
export class DataResourceError extends Error {
  constructor(
    readonly code: string,
    readonly status:
      | 400
      | 401
      | 403
      | 404
      | 409
      | 413
      | 422
      | 429
      | 502
      | 503 = 400,
  ) {
    super(code);
  }
}
export const slotName = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_.-]{0,127}$/);
export const resourceFence = z
  .object({
    resource_epoch: z.number().int().nonnegative(),
    grant_id: z.string().nullable(),
    grant_epoch: z.number().int().nonnegative(),
    binding_id: z.string().nullable(),
    binding_epoch: z.number().int().nonnegative(),
    instance_epoch: z.number().int().nonnegative(),
    schema_id: z.string().nullable(),
  })
  .strict();
export type ResourceFence = z.infer<typeof resourceFence>;
export const mutationRequest = z
  .object({
    operation_id: z
      .string()
      .min(1)
      .max(128)
      .regex(/^[\x21-\x7e]+$/),
    actor_fence: z.string().min(1).max(128),
    expected_revision: z.number().int().positive(),
    expected_generation: z.number().int().nonnegative(),
    access: resourceFence,
    changes: z
      .object({ kind: z.literal("replace"), value: z.unknown() })
      .strict(),
  })
  .strict();
export type ResourceMutation = z.infer<typeof mutationRequest>;
export interface ResourceActor {
  userId: string;
  sessionId?: string;
  /** Only trusted MCP middleware supplies this; never taken from a request body. */
  connectionId?: string;
}
export interface ResourceContext extends ResourceActor {
  resourceId: string;
  kind: "resource" | "personal" | "binding";
  instanceId?: string;
  schemaId?: string;
  bindingId?: string;
  personalSlot?: string;
}
export type ResourceOperation = "read" | "write" | "connect" | "manage";
export interface ResourceSnapshot {
  resource_id: string;
  /**
   * Absent on a hosted Resource, so the existing wire shape does not change.
   * 'relay' marks a pointer whose head lives at an origin (see
   * RemoteResourceSnapshot); the extra relay fields only appear at runtime.
   */
  authority?: "hosted" | "relay";
  protocol: string;
  display_name: string | null;
  revision_id: string;
  revision: number;
  generation: number;
  content_digest: string;
  byte_size: number;
  document: unknown;
  actor_fence: string;
  access: ResourceFence;
}
export type ResourceReceipt = Omit<
  ResourceSnapshot,
  "document" | "display_name"
>;
/**
 * A Resource whose authority is a relay origin (a self-host Coordinator reachable
 * only through the outbound relay). The hosted row is a pointer: the document and
 * its head exist only at the origin, so these values are a snapshot of THAT
 * authority at the moment of the reply, never a second local copy. `revision_id`
 * is an origin-derived reference (`origin:<remote id>@<revision>`): there is no
 * local revision row, and no API accepts it as one.
 */
export interface RemoteResourceSnapshot {
  resource_id: string;
  authority: "relay";
  relay_origin_id: string;
  remote_resource_id: string;
  head_source: "origin";
  protocol: string;
  display_name: string | null;
  revision_id: string;
  revision: number;
  generation: number;
  content_digest: string;
  byte_size: number;
  document: unknown;
  actor_fence: string;
  access: ResourceFence;
}
/**
 * The origin's decision for a relayed mutation. No receipt row is written
 * locally (D-3), so the origin's own receipt travels back instead; a retry of
 * the same operation is deduplicated by the origin's relay receipt table.
 */
export interface RemoteResourceReceipt
  extends Omit<ResourceReceipt, "authority"> {
  authority: "relay";
  relay_origin_id: string;
  remote_resource_id: string;
  origin_receipt: unknown;
}
export const resourceId = () =>
  `dres_${crypto.randomUUID().replaceAll("-", "")}`;
export const recordId = (prefix: string) =>
  `${prefix}_${crypto.randomUUID().replaceAll("-", "")}`;
export const actorFence = (actor: ResourceActor) =>
  sha256Digest(`ato.data.actor/v1:${actor.userId}`);

/** Validate before canonicalization: bounded depth/work and no prototype keys. */
export async function encodeDocument(value: unknown) {
  const pending: Array<[unknown, number]> = [[value, 0]];
  let nodes = 0;
  while (pending.length) {
    const [item, depth] = pending.pop()!;
    if (++nodes > 100_000 || depth > 64)
      throw new DataResourceError("document_too_complex", 413);
    if (item === null || typeof item === "string" || typeof item === "boolean")
      continue;
    if (typeof item === "number" && Number.isFinite(item)) continue;
    if (typeof item !== "object" || !item)
      throw new DataResourceError("invalid_json_value", 422);
    if (
      !Array.isArray(item) &&
      Object.getPrototypeOf(item) !== Object.prototype &&
      Object.getPrototypeOf(item) !== null
    )
      throw new DataResourceError("invalid_json_value", 422);
    for (const [key, child] of Object.entries(item)) {
      if (["__proto__", "prototype", "constructor"].includes(key))
        throw new DataResourceError("unsafe_document_key", 422);
      pending.push([child, depth + 1]);
    }
  }
  const canonical = canonicalJson(value);
  const bytes = new TextEncoder().encode(canonical).length;
  if (bytes > MAX_DOCUMENT_BYTES)
    throw new DataResourceError("document_too_large", 413);
  return { canonical, bytes, digest: await sha256Digest(canonical) };
}

export async function boundedJson(request: Request): Promise<unknown> {
  if (
    !request.headers
      .get("content-type")
      ?.toLowerCase()
      .startsWith("application/json")
  )
    throw new DataResourceError("json_content_type_required", 400);
  // The document limit is checked on canonical bytes; leave room for its envelope.
  const limit = MAX_DOCUMENT_BYTES + 16 * 1024;
  if (Number(request.headers.get("content-length") ?? 0) > limit)
    throw new DataResourceError("request_too_large", 413);
  const reader = request.body?.getReader();
  if (!reader) throw new DataResourceError("invalid_json", 400);
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) {
        await reader.cancel();
        throw new DataResourceError("request_too_large", 413);
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }
    return JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes),
    );
  } catch (e) {
    if (e instanceof DataResourceError) throw e;
    throw new DataResourceError("invalid_json", 400);
  } finally {
    reader.releaseLock();
  }
}
