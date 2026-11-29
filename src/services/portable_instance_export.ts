import type { Bindings } from "../bindings";
import { createDb } from "../db";
import { and, eq } from "drizzle-orm";
import { instanceStateSlots } from "../db/schema";
import {
  encodeBrowserState,
  type BrowserStateV1,
} from "./compute_instances/browser_state";
import { readInstanceState } from "./compute_instances/instances";
import { requireInstanceAssets } from "./instance_assets/service";
import { stateArtifactR2Key } from "./dynamic_state/artifact_store";
import { stopInstanceRuntime } from "./runtime_routes/sleep";
import { canonicalJson } from "./static_web/contract";

export const PORTABLE_INSTANCE_CAPTURE_SCHEMA =
  "ato.portable-instance-capture/1";
export const PORTABLE_BROWSER_STATE_PROTOCOL = "ato.browser-instance-state@1";
export const PORTABLE_DATA_JSON_PROTOCOL = "ato.data.json@1";
export const PORTABLE_FILESYSTEM_STATE_PROTOCOL = "ato.state.filesystem@1";
export const PORTABLE_ASSET_URI_PREFIX = "ato-asset://";
export const PORTABLE_ASSET_ALIAS_URI_PREFIX = "ato-asset-alias://";

export type PortableExportProfile = "thin" | "cached" | "offline";

export type PortableInstanceCapture = {
  schema: typeof PORTABLE_INSTANCE_CAPTURE_SCHEMA;
  resources: Array<{
    object_id: string;
    slot: string;
    protocol: string;
    size: number;
  }>;
  assets: Array<{
    object_id: string;
    alias: string;
    filename: string;
    content_type: string;
    size: number;
  }>;
  asset_bindings: PortableAssetBinding[];
};

export type PortableAssetBinding = {
  alias: string;
  resource_slot: string;
  location:
    | { kind: "data_json"; pointer: string }
    | {
        kind: "browser_local_storage";
        key: string;
        pointer: string;
        json_encoded: boolean;
      };
};

type CapturedDocument = {
  id: string;
  document_json: string;
  content_digest: string;
  revision: number;
  generation: number;
};

type CapturedAsset = {
  id: string;
  object_key: string;
  filename: string;
  content_type: string;
  byte_size: number;
  checksum_sha256: string;
};

type CapturedFilesystemState = {
  slot_id: string;
  state_key: string;
  protocol: string;
  head_revision_id: string | null;
  writer_epoch: number;
  active_writer_run_id: string | null;
  artifact_ref: string | null;
  content_digest: string | null;
  byte_size: number | null;
};

export class PortableInstanceExportError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

export function resolvePortableCaptureFence(input: {
  requested?: { revision: number; generation: number };
  current: {
    revision: number;
    generation: number;
    localStorageEntries: number;
  };
  filesystemState?: {
    stateKey: string;
    protocol: typeof PORTABLE_FILESYSTEM_STATE_PROTOCOL;
  };
}): { revision: number; generation: number } {
  if (input.requested) return input.requested;
  if (!input.filesystemState || input.current.localStorageEntries > 0) {
    throw new PortableInstanceExportError(
      "portable_export_state_flush_required",
    );
  }
  return {
    revision: input.current.revision,
    generation: input.current.generation,
  };
}

export async function quiescePortableFilesystemState(
  env: Bindings,
  input: { instanceId: string; stateKey: string },
  deps: {
    sleep?: (milliseconds: number) => Promise<void>;
    now?: () => number;
    timeoutMs?: number;
    stopRuntime?: () => ReturnType<typeof stopInstanceRuntime>;
  } = {},
): Promise<void> {
  const db = createDb(env.DB);
  const stopRuntime = async () => {
    let stopped: Awaited<ReturnType<typeof stopInstanceRuntime>>;
    try {
      stopped = await (deps.stopRuntime?.() ??
        stopInstanceRuntime(db, input.instanceId, env));
    } catch {
      throw new PortableInstanceExportError(
        "portable_export_state_quiesce_failed",
      );
    }
    if (
      stopped &&
      !stopped.slept &&
      stopped.reason !== "route_not_ready" &&
      stopped.reason !== "run_not_found"
    ) {
      throw new PortableInstanceExportError(
        "portable_export_state_quiesce_failed",
      );
    }
    return stopped;
  };
  const initialStop = await stopRuntime();
  let stoppedRunId = initialStop?.slept ? initialStop.runId : undefined;

  const now = deps.now ?? (() => Date.now());
  const sleep =
    deps.sleep ??
    ((milliseconds: number) =>
      new Promise<void>((resolve) => setTimeout(resolve, milliseconds)));
  const deadline = now() + (deps.timeoutMs ?? 60_000);
  for (;;) {
    const [slot] = await db
      .select({ activeWriterRunId: instanceStateSlots.activeWriterRunId })
      .from(instanceStateSlots)
      .where(
        and(
          eq(instanceStateSlots.computeInstanceId, input.instanceId),
          eq(instanceStateSlots.stateKey, input.stateKey),
        ),
      )
      .limit(1);
    if (!slot?.activeWriterRunId) return;
    // The Run can acquire its writer before its route is installed. If it was
    // still starting at the initial lookup, stop it once the route appears.
    // Never repeatedly stop the same Run while its graceful stop is pending.
    if (slot.activeWriterRunId !== stoppedRunId) {
      const stopped = await stopRuntime();
      if (stopped?.slept) stoppedRunId = stopped.runId;
    }
    if (now() >= deadline) {
      throw new PortableInstanceExportError(
        "portable_export_state_quiesce_timeout",
      );
    }
    await sleep(250);
  }
}

export function portableExportCaptureKey(
  exportId: string,
  objectId: string,
): string {
  return `portable-application-exports/${exportId}/capture/${objectId}`;
}

export function portableExportOutputKey(exportId: string): string {
  return `portable-application-exports/${exportId}/output.capsule`;
}

export async function deletePortableExportCapture(
  env: Bindings,
  exportId: string,
  captureManifestJson: string | null,
): Promise<void> {
  if (!captureManifestJson) return;
  const capture = JSON.parse(captureManifestJson) as PortableInstanceCapture;
  const objectIds = [...capture.resources, ...capture.assets].map(
    (item) => item.object_id,
  );
  if (objectIds.length > 0) {
    await env.ARTIFACT_BUCKET.delete(
      objectIds.map((objectId) => portableExportCaptureKey(exportId, objectId)),
    );
  }
}

async function instanceDocuments(
  env: Bindings,
  instanceId: string,
): Promise<CapturedDocument[]> {
  const rows = await env.DB.prepare(
    `SELECT r.id, v.document_json, v.content_digest, v.revision, v.generation
       FROM data_resources r
       JOIN data_document_heads h ON h.resource_id = r.id
       JOIN data_document_revisions v ON v.id = h.head_revision_id
      WHERE r.lifecycle_instance_id = ?1 AND r.backend_kind = 'document'
        AND r.status = 'active'
      ORDER BY r.id`,
  )
    .bind(instanceId)
    .all<CapturedDocument>();
  return rows.results;
}

async function instanceAssets(
  env: Bindings,
  ownerUserId: string,
  instanceId: string,
): Promise<CapturedAsset[]> {
  if (!env.INSTANCE_ASSETS_BUCKET) return [];
  const rows = await env.DB.prepare(
    `SELECT id, object_key, filename, content_type, byte_size, checksum_sha256
       FROM instance_assets
      WHERE owner_user_id = ?1 AND instance_id = ?2 AND status = 'available'
      ORDER BY id`,
  )
    .bind(ownerUserId, instanceId)
    .all<CapturedAsset & { checksum_sha256: string | null }>();
  if (rows.results.some((asset) => !asset.checksum_sha256)) {
    throw new PortableInstanceExportError("portable_export_asset_unverified");
  }
  return rows.results as CapturedAsset[];
}

function documentFence(rows: readonly CapturedDocument[]): string {
  return JSON.stringify(
    rows.map((row) => [
      row.id,
      row.content_digest,
      row.revision,
      row.generation,
    ]),
  );
}

function assetFence(rows: readonly CapturedAsset[]): string {
  return JSON.stringify(
    rows.map((row) => [row.id, row.checksum_sha256, row.byte_size]),
  );
}

function filesystemStateFence(row: CapturedFilesystemState | null): string {
  return JSON.stringify(
    row
      ? [
          row.slot_id,
          row.state_key,
          row.protocol,
          row.head_revision_id,
          row.writer_epoch,
          row.active_writer_run_id,
          row.artifact_ref,
          row.content_digest,
          row.byte_size,
        ]
      : null,
  );
}

async function filesystemStateHead(
  env: Bindings,
  instanceId: string,
  stateKey: string,
): Promise<CapturedFilesystemState | null> {
  const row = await env.DB.prepare(
    `SELECT s.id AS slot_id, s.state_key, s.protocol, s.head_revision_id,
            s.storage_mode,
            (SELECT v.checkpoint_revision_id FROM instance_state_volumes v
              WHERE v.state_slot_id = s.id) AS checkpoint_revision_id,
            (SELECT v.checkpoint_writer_epoch FROM instance_state_volumes v
              WHERE v.state_slot_id = s.id) AS checkpoint_writer_epoch,
            s.writer_epoch, s.active_writer_run_id, r.artifact_ref,
            r.content_digest, r.byte_size
       FROM instance_state_slots s
       LEFT JOIN instance_state_revisions r ON r.id = s.head_revision_id
      WHERE s.compute_instance_id = ?1 AND s.state_key = ?2
      LIMIT 1`,
  )
    .bind(instanceId, stateKey)
    .first<
      CapturedFilesystemState & {
        storage_mode?: string;
        checkpoint_revision_id?: string | null;
        checkpoint_writer_epoch?: number | null;
      }
    >();
  if (!row) return null;
  if (
    row.storage_mode === "runner_volume" &&
    (row.head_revision_id === null ||
      row.checkpoint_revision_id !== row.head_revision_id ||
      row.checkpoint_writer_epoch !== row.writer_epoch)
  ) {
    // The live state is the Runner-local volume. Its head is exportable only
    // when it is a checkpoint taken after the last writer — from a
    // confirmed-stopped volume, with nothing written since.
    throw new PortableInstanceExportError("state_volume_checkpoint_required");
  }
  if (row.protocol !== PORTABLE_FILESYSTEM_STATE_PROTOCOL) {
    throw new PortableInstanceExportError(
      "portable_export_state_protocol_mismatch",
    );
  }
  if (row.active_writer_run_id) {
    throw new PortableInstanceExportError("portable_export_state_not_quiesced");
  }
  if (row.head_revision_id === null) {
    if (
      row.artifact_ref !== null ||
      row.content_digest !== null ||
      row.byte_size !== null
    ) {
      throw new PortableInstanceExportError(
        "portable_export_state_head_invalid",
      );
    }
    return row;
  }
  if (
    !/^sha256:[0-9a-f]{64}$/.test(row.artifact_ref ?? "") ||
    row.content_digest !== row.artifact_ref ||
    !Number.isSafeInteger(row.byte_size) ||
    (row.byte_size ?? -1) < 1 ||
    (row.byte_size ?? 0) > 64 * 1024 * 1024
  ) {
    throw new PortableInstanceExportError("portable_export_state_head_invalid");
  }
  return row;
}

async function putCaptureObject(
  env: Bindings,
  exportId: string,
  objectId: string,
  body: string | ReadableStream,
): Promise<void> {
  await env.ARTIFACT_BUCKET.put(
    portableExportCaptureKey(exportId, objectId),
    body,
    {
      httpMetadata: { contentType: "application/octet-stream" },
      customMetadata: { export_id: exportId, object_id: objectId },
    },
  );
}

async function sha256OfStream(
  body: ReadableStream<Uint8Array>,
): Promise<string> {
  const digestStream = new crypto.DigestStream("SHA-256");
  await body.pipeTo(digestStream);
  const digest = new Uint8Array(await digestStream.digest);
  return (
    "sha256:" +
    Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("")
  );
}

function pointerToken(value: string): string {
  return value.replaceAll("~", "~0").replaceAll("/", "~1");
}

function normalizeAssetReferences(
  value: unknown,
  aliases: ReadonlyMap<string, string>,
  binding: (pointer: string, alias: string) => PortableAssetBinding,
  pointer = "",
  bindings: PortableAssetBinding[] = [],
): { value: unknown; bindings: PortableAssetBinding[] } {
  if (typeof value === "string") {
    const alias = aliases.get(value);
    if (alias) {
      bindings.push(binding(pointer, alias));
      return {
        value: `${PORTABLE_ASSET_ALIAS_URI_PREFIX}${alias}`,
        bindings,
      };
    }
    if (value.includes(PORTABLE_ASSET_URI_PREFIX)) {
      throw new PortableInstanceExportError(
        "portable_export_unsupported_asset_reference",
      );
    }
    return { value, bindings };
  }
  if (Array.isArray(value)) {
    return {
      value: value.map(
        (item, index) =>
          normalizeAssetReferences(
            item,
            aliases,
            binding,
            `${pointer}/${index}`,
            bindings,
          ).value,
      ),
      bindings,
    };
  }
  if (value && typeof value === "object") {
    const output: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      output[key] = normalizeAssetReferences(
        item,
        aliases,
        binding,
        `${pointer}/${pointerToken(key)}`,
        bindings,
      ).value;
    }
    return { value: output, bindings };
  }
  return { value, bindings };
}

function assetBindingOrder(binding: PortableAssetBinding): string {
  const location = binding.location;
  return [
    binding.alias,
    binding.resource_slot,
    location.kind === "data_json" ? "0" : "1",
    location.kind === "browser_local_storage" ? location.key : "",
    location.pointer,
    location.kind === "browser_local_storage" && location.json_encoded
      ? "1"
      : "0",
  ].join("\u0000");
}

function compareUtf8(left: string, right: string): number {
  const encoder = new TextEncoder();
  const leftBytes = encoder.encode(left);
  const rightBytes = encoder.encode(right);
  const length = Math.min(leftBytes.length, rightBytes.length);
  for (let index = 0; index < length; index += 1) {
    if (leftBytes[index] !== rightBytes[index]) {
      return leftBytes[index] - rightBytes[index];
    }
  }
  return leftBytes.length - rightBytes.length;
}

/**
 * Freeze the currently persisted v0 lanes. The browser revision acknowledged by
 * the iframe bridge is an input fence: exporting a newer or older state is an
 * explicit conflict, never a silent substitution.
 */
export async function capturePortableInstance(
  env: Bindings,
  input: {
    exportId: string;
    ownerUserId: string;
    instanceId: string;
    expectedStateRevision: number;
    expectedStateGeneration: number;
    filesystemState?: {
      stateKey: string;
      protocol: typeof PORTABLE_FILESYSTEM_STATE_PROTOCOL;
    };
  },
): Promise<PortableInstanceCapture> {
  const db = createDb(env.DB);
  const state = await readInstanceState(db, input.instanceId, env.ARTIFACT_BUCKET);
  if (
    state.revision !== input.expectedStateRevision ||
    state.generation !== input.expectedStateGeneration
  ) {
    throw new PortableInstanceExportError("snapshot_changed_during_export");
  }
  const documents = await instanceDocuments(env, input.instanceId);
  const assets = await instanceAssets(env, input.ownerUserId, input.instanceId);
  if (
    input.filesystemState &&
    input.filesystemState.protocol !== PORTABLE_FILESYSTEM_STATE_PROTOCOL
  ) {
    throw new PortableInstanceExportError(
      "portable_export_state_protocol_mismatch",
    );
  }
  const filesystemState = input.filesystemState
    ? await filesystemStateHead(
        env,
        input.instanceId,
        input.filesystemState.stateKey,
      )
    : null;

  const created: string[] = [];
  const resources: PortableInstanceCapture["resources"] = [];
  const capturedAssets: PortableInstanceCapture["assets"] = [];
  const assetBindings: PortableAssetBinding[] = [];
  const assetAliases = new Map(
    assets.map((asset, index) => [
      `${PORTABLE_ASSET_URI_PREFIX}${asset.id}`,
      `asset-${String(index + 1).padStart(4, "0")}`,
    ]),
  );
  let ordinal = 0;
  const nextObjectId = () => `object-${String(++ordinal).padStart(6, "0")}`;
  try {
    if (state.state.local_storage.length > 0) {
      const normalizedState: BrowserStateV1 = {
        version: 1,
        local_storage: state.state.local_storage.map((entry) => {
          const directAlias = assetAliases.get(entry.value);
          if (directAlias) {
            assetBindings.push({
              alias: directAlias,
              resource_slot: "browser",
              location: {
                kind: "browser_local_storage",
                key: entry.key,
                pointer: "",
                json_encoded: false,
              },
            });
            return {
              ...entry,
              value: `${PORTABLE_ASSET_ALIAS_URI_PREFIX}${directAlias}`,
            };
          }
          let value: unknown;
          try {
            value = JSON.parse(entry.value) as unknown;
          } catch {
            if (entry.value.includes(PORTABLE_ASSET_URI_PREFIX)) {
              throw new PortableInstanceExportError(
                "portable_export_unsupported_asset_reference",
              );
            }
            return entry;
          }
          const normalized = normalizeAssetReferences(
            value,
            assetAliases,
            (pointer, alias) => ({
              alias,
              resource_slot: "browser",
              location: {
                kind: "browser_local_storage",
                key: entry.key,
                pointer,
                json_encoded: true,
              },
            }),
          );
          assetBindings.push(...normalized.bindings);
          return { ...entry, value: canonicalJson(normalized.value) };
        }),
      };
      const canonicalState = encodeBrowserState(normalizedState);
      const objectId = nextObjectId();
      await putCaptureObject(env, input.exportId, objectId, canonicalState);
      created.push(portableExportCaptureKey(input.exportId, objectId));
      resources.push({
        object_id: objectId,
        slot: "browser",
        protocol: PORTABLE_BROWSER_STATE_PROTOCOL,
        size: new TextEncoder().encode(canonicalState).byteLength,
      });
    }
    for (const [index, document] of documents.entries()) {
      const slot = `data-${String(index + 1).padStart(4, "0")}`;
      const normalized = normalizeAssetReferences(
        JSON.parse(document.document_json) as unknown,
        assetAliases,
        (pointer, alias) => ({
          alias,
          resource_slot: slot,
          location: { kind: "data_json", pointer },
        }),
      );
      assetBindings.push(...normalized.bindings);
      const canonicalDocument = canonicalJson(normalized.value);
      const objectId = nextObjectId();
      await putCaptureObject(env, input.exportId, objectId, canonicalDocument);
      created.push(portableExportCaptureKey(input.exportId, objectId));
      resources.push({
        object_id: objectId,
        slot,
        protocol: PORTABLE_DATA_JSON_PROTOCOL,
        size: new TextEncoder().encode(canonicalDocument).byteLength,
      });
    }
    if (filesystemState?.head_revision_id) {
      const object = await env.ARTIFACT_BUCKET.get(
        stateArtifactR2Key(filesystemState.artifact_ref!),
      );
      if (
        !object ||
        object.size !== filesystemState.byte_size ||
        object.customMetadata?.schema !== "ato.state-artifact/v1" ||
        object.customMetadata?.sha256 !== filesystemState.artifact_ref
      ) {
        if (object) await object.body.cancel();
        throw new PortableInstanceExportError("snapshot_changed_during_export");
      }
      const objectId = nextObjectId();
      created.push(portableExportCaptureKey(input.exportId, objectId));
      const [captureBody, digestBody] = object.body.tee();
      const [, checksum] = await Promise.all([
        putCaptureObject(env, input.exportId, objectId, captureBody),
        sha256OfStream(digestBody),
      ]);
      if (
        checksum !== filesystemState.artifact_ref ||
        checksum !== filesystemState.content_digest
      ) {
        throw new PortableInstanceExportError("snapshot_changed_during_export");
      }
      resources.push({
        object_id: objectId,
        slot: filesystemState.state_key,
        protocol: PORTABLE_FILESYSTEM_STATE_PROTOCOL,
        size: filesystemState.byte_size!,
      });
    }
    if (assets.length > 0) {
      const bucket = requireInstanceAssets(env);
      for (const [index, asset] of assets.entries()) {
        const object = await bucket.get(asset.object_key);
        if (!object || object.size !== asset.byte_size) {
          if (object) await object.body.cancel();
          throw new PortableInstanceExportError(
            "snapshot_changed_during_export",
          );
        }
        const objectId = nextObjectId();
        created.push(portableExportCaptureKey(input.exportId, objectId));
        const [captureBody, digestBody] = object.body.tee();
        const [, checksum] = await Promise.all([
          putCaptureObject(env, input.exportId, objectId, captureBody),
          sha256OfStream(digestBody),
        ]);
        if (checksum !== asset.checksum_sha256) {
          throw new PortableInstanceExportError(
            "snapshot_changed_during_export",
          );
        }
        capturedAssets.push({
          object_id: objectId,
          alias: `asset-${String(index + 1).padStart(4, "0")}`,
          filename: asset.filename,
          content_type: asset.content_type,
          size: asset.byte_size,
        });
      }
    }

    const [stateAfter, documentsAfter, assetsAfter, filesystemStateAfter] =
      await Promise.all([
        readInstanceState(db, input.instanceId, env.ARTIFACT_BUCKET),
        instanceDocuments(env, input.instanceId),
        instanceAssets(env, input.ownerUserId, input.instanceId),
        input.filesystemState
          ? filesystemStateHead(
              env,
              input.instanceId,
              input.filesystemState.stateKey,
            )
          : Promise.resolve(null),
      ]);
    if (
      stateAfter.revision !== state.revision ||
      stateAfter.generation !== state.generation ||
      documentFence(documentsAfter) !== documentFence(documents) ||
      assetFence(assetsAfter) !== assetFence(assets) ||
      filesystemStateFence(filesystemStateAfter) !==
        filesystemStateFence(filesystemState)
    ) {
      throw new PortableInstanceExportError("snapshot_changed_during_export");
    }
    if (resources.length === 0 && capturedAssets.length === 0) {
      throw new PortableInstanceExportError("portable_export_snapshot_empty");
    }
    return {
      schema: PORTABLE_INSTANCE_CAPTURE_SCHEMA,
      resources: resources.sort((left, right) =>
        compareUtf8(left.slot, right.slot),
      ),
      assets: capturedAssets,
      asset_bindings: assetBindings.sort((left, right) =>
        compareUtf8(assetBindingOrder(left), assetBindingOrder(right)),
      ),
    };
  } catch (error) {
    if (created.length > 0) await env.ARTIFACT_BUCKET.delete(created);
    throw error;
  }
}
