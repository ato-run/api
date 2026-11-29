import type { Bindings } from "../bindings";
import { createDb } from "../db";
import type { PortableBundleVerificationReport } from "./capsule_bundle";
import {
  encodeBrowserState,
  parseBrowserState,
  type BrowserStateV1,
} from "./compute_instances/browser_state";
import { writeInstanceStateDelta } from "./compute_instances/instances";
import { createResource } from "./data_resources/repository";
import { restorePortableInstanceAsset } from "./instance_assets/service";
import { INSTANCE_STATE_MAX_BYTES } from "./instance_limits";
import { R2StateArtifactStore } from "./dynamic_state/artifact_store";
import {
  acquireWriter,
  commitRevision,
  releaseWriter,
} from "./dynamic_state/writer";
import { accountStorageQuotaBytes } from "./storage_quota";
import { canonicalJson } from "./static_web/contract";

export const PORTABLE_SNAPSHOT_BLOB_SCHEMA = "ato.portable-snapshot-blob/v1";
export const PORTABLE_INSTANCE_RESTORE_SCHEMA =
  "ato.portable-instance-restore/1";
const PORTABLE_ASSET_ALIAS_URI_PREFIX = "ato-asset-alias://";

export function portableSnapshotBlobR2Key(
  bundleId: string,
  digest: string,
): string {
  return `portable-snapshot-blobs/${bundleId}/sha256/${digest.slice("sha256:".length)}`;
}

type SnapshotReport = NonNullable<
  Extract<
    PortableBundleVerificationReport,
    { format_version: 4 }
  >["instance_snapshot"]
>;

export type PortableSnapshotBindings = {
  schema: typeof PORTABLE_INSTANCE_RESTORE_SCHEMA;
  snapshot_ref: string;
  resources: Array<{
    slot: string;
    protocol: string;
    resource_id?: string;
    state_slot_id?: string;
  }>;
  assets: Array<{
    alias: string;
    asset_id: string;
    content_ref: string;
  }>;
};

async function snapshotObject(
  env: Bindings,
  bundleId: string,
  contentRef: string,
  size: number,
): Promise<R2ObjectBody> {
  const object = await env.STATIC_ARTIFACTS.get(
    portableSnapshotBlobR2Key(bundleId, contentRef),
  );
  if (
    !object ||
    object.size !== size ||
    object.customMetadata?.schema !== PORTABLE_SNAPSHOT_BLOB_SCHEMA ||
    object.customMetadata?.sha256 !== contentRef ||
    object.customMetadata?.bundle_id !== bundleId
  ) {
    if (object) await object.body.cancel();
    throw new Error("portable_snapshot_blob_unavailable");
  }
  return object;
}

function decodeJson(bytes: ArrayBuffer): { text: string; value: unknown } {
  const text = new TextDecoder("utf-8", {
    fatal: true,
    ignoreBOM: false,
  }).decode(bytes);
  return { text, value: JSON.parse(text) as unknown };
}

function pointerTokens(pointer: string): string[] {
  if (pointer === "") return [];
  if (!pointer.startsWith("/"))
    throw new Error("portable_snapshot_asset_binding_pointer_invalid");
  return pointer
    .slice(1)
    .split("/")
    .map((token) => token.replaceAll("~1", "/").replaceAll("~0", "~"));
}

function replaceJsonPointer(
  value: unknown,
  pointer: string,
  expected: string,
  replacement: string,
): unknown {
  const tokens = pointerTokens(pointer);
  if (tokens.length === 0) {
    if (value !== expected)
      throw new Error("portable_snapshot_asset_binding_mismatch");
    return replacement;
  }
  let current = value;
  for (const token of tokens.slice(0, -1)) {
    if (Array.isArray(current)) {
      const index = /^(0|[1-9][0-9]*)$/.test(token) ? Number(token) : -1;
      if (index < 0 || index >= current.length)
        throw new Error("portable_snapshot_asset_binding_mismatch");
      current = current[index];
    } else if (current && typeof current === "object") {
      if (!Object.prototype.hasOwnProperty.call(current, token))
        throw new Error("portable_snapshot_asset_binding_mismatch");
      current = (current as Record<string, unknown>)[token];
    } else {
      throw new Error("portable_snapshot_asset_binding_mismatch");
    }
  }
  const last = tokens.at(-1)!;
  if (Array.isArray(current)) {
    const index = /^(0|[1-9][0-9]*)$/.test(last) ? Number(last) : -1;
    if (index < 0 || current[index] !== expected)
      throw new Error("portable_snapshot_asset_binding_mismatch");
    current[index] = replacement;
  } else if (current && typeof current === "object") {
    const record = current as Record<string, unknown>;
    if (record[last] !== expected)
      throw new Error("portable_snapshot_asset_binding_mismatch");
    record[last] = replacement;
  } else {
    throw new Error("portable_snapshot_asset_binding_mismatch");
  }
  return value;
}

function containsAssetAlias(value: unknown): boolean {
  if (typeof value === "string")
    return value.includes(PORTABLE_ASSET_ALIAS_URI_PREFIX);
  if (Array.isArray(value)) return value.some(containsAssetAlias);
  if (value && typeof value === "object")
    return Object.values(value).some(containsAssetAlias);
  return false;
}

/** Restore authenticated portable state into a newly created Instance. */
export async function restorePortableInstanceSnapshot(
  env: Bindings,
  input: {
    bundleId: string;
    ownerUserId: string;
    instanceId: string;
    schemaId: string;
    snapshot: SnapshotReport;
    filesystemState?: {
      state_key: string;
      protocol: "ato.state.filesystem@1";
    };
  },
): Promise<PortableSnapshotBindings> {
  const db = createDb(env.DB);
  const resources: PortableSnapshotBindings["resources"] = [];
  const assets: PortableSnapshotBindings["assets"] = [];
  for (const asset of input.snapshot.assets) {
    const object = await snapshotObject(
      env,
      input.bundleId,
      asset.content_ref,
      asset.size,
    );
    const restored = await restorePortableInstanceAsset(
      env,
      {
        instanceId: input.instanceId,
        ownerUserId: input.ownerUserId,
        actorId: input.ownerUserId,
        canWrite: true,
      },
      {
        filename: asset.filename,
        content_type: asset.content_type,
        byte_size: asset.size,
        checksum_sha256: asset.content_ref,
      },
      object.body,
    );
    assets.push({
      alias: asset.alias,
      asset_id: restored.asset.asset_id,
      content_ref: asset.content_ref,
    });
  }

  const assetUris = new Map(
    assets.map((asset) => [asset.alias, `ato-asset://${asset.asset_id}`]),
  );
  let browserStateSeen = false;
  for (const resource of input.snapshot.resources) {
    const object = await snapshotObject(
      env,
      input.bundleId,
      resource.content_ref,
      resource.size,
    );
    const resourceBindings = input.snapshot.asset_bindings.filter(
      (binding) => binding.resource_slot === resource.slot,
    );
    if (resource.protocol === "ato.state.filesystem@1") {
      if (
        resourceBindings.length > 0 ||
        input.filesystemState?.protocol !== resource.protocol ||
        input.filesystemState.state_key !== resource.slot
      ) {
        await object.body.cancel();
        throw new Error("portable_snapshot_filesystem_state_mismatch");
      }
      const bytes = new Uint8Array(await object.arrayBuffer());
      const stored = await new R2StateArtifactStore(env.ARTIFACT_BUCKET).put(
        bytes,
      );
      if (
        stored.ref !== resource.content_ref ||
        stored.byteSize !== resource.size
      ) {
        throw new Error("portable_snapshot_filesystem_state_digest_mismatch");
      }
      const restoreRunId = `portable_restore_${input.snapshot.snapshot_ref.slice(7)}_${resource.slot}`;
      const acquired = await acquireWriter(db, {
        computeInstanceId: input.instanceId,
        stateKey: resource.slot,
        runId: restoreRunId,
      });
      if (!acquired.ok) throw new Error(acquired.code);
      const committed = await commitRevision(db, {
        slotId: acquired.value.slotId,
        runId: restoreRunId,
        writerFence: acquired.value.writerFence,
        expectedHeadRevisionId: null,
        artifactRef: stored.ref,
        contentDigest: stored.ref,
        byteSize: stored.byteSize,
        computeSchemaId: input.schemaId,
        commitRequestId: `portable-restore:${input.snapshot.snapshot_ref}:${resource.slot}`,
        quotaBytes: accountStorageQuotaBytes(env),
        telemetryEnv: env,
      });
      await releaseWriter(db, {
        slotId: acquired.value.slotId,
        runId: restoreRunId,
        writerFence: acquired.value.writerFence,
      });
      if (!committed.ok) throw new Error(committed.code);
      resources.push({
        slot: resource.slot,
        protocol: resource.protocol,
        state_slot_id: acquired.value.slotId,
      });
      continue;
    }
    const decoded = decodeJson(await object.arrayBuffer());
    if (resource.protocol === "ato.browser-instance-state@1") {
      if (browserStateSeen)
        throw new Error("portable_snapshot_browser_state_duplicate");
      browserStateSeen = true;
      const parsed = parseBrowserState(decoded.text);
      if (!parsed.ok || encodeBrowserState(parsed.value) !== decoded.text)
        throw new Error("portable_snapshot_browser_state_invalid");
      const state: BrowserStateV1 = structuredClone(parsed.value);
      for (const binding of resourceBindings) {
        if (binding.location.kind !== "browser_local_storage")
          throw new Error("portable_snapshot_asset_binding_protocol");
        const location = binding.location;
        const entry = state.local_storage.find(
          ({ key }) => key === location.key,
        );
        const assetUri = assetUris.get(binding.alias);
        if (!entry || !assetUri)
          throw new Error("portable_snapshot_asset_binding_mismatch");
        const expected = `${PORTABLE_ASSET_ALIAS_URI_PREFIX}${binding.alias}`;
        if (!location.json_encoded) {
          if (entry.value !== expected)
            throw new Error("portable_snapshot_asset_binding_mismatch");
          entry.value = assetUri;
        } else {
          const nested = JSON.parse(entry.value) as unknown;
          entry.value = canonicalJson(
            replaceJsonPointer(nested, location.pointer, expected, assetUri),
          );
        }
      }
      if (
        state.local_storage.some(({ value }) => {
          if (value.includes(PORTABLE_ASSET_ALIAS_URI_PREFIX)) return true;
          try {
            return containsAssetAlias(JSON.parse(value) as unknown);
          } catch {
            return false;
          }
        })
      ) {
        throw new Error("portable_snapshot_asset_binding_unresolved");
      }
      const restored = await writeInstanceStateDelta(db, {
        instanceId: input.instanceId,
        operations: [
          { kind: "clear" },
          ...state.local_storage.map(({ key, value }) => ({
            kind: "set" as const,
            key,
            value,
          })),
        ],
        operationId: `portable-${input.snapshot.snapshot_ref.slice(7)}`,
        sourceClientId: "portable-instance-restore",
        generation: 0,
        schemaId: input.schemaId,
        reset: true,
        quotaBytes: INSTANCE_STATE_MAX_BYTES,
        bodyStore: env.ARTIFACT_BUCKET,
        telemetryEnv: env,
      });
      if (!restored.ok) throw new Error(restored.code);
      const stateRow = await env.DB.prepare(
        "SELECT resource_id FROM instance_states WHERE instance_id=?",
      )
        .bind(input.instanceId)
        .first<{ resource_id: string }>();
      if (!stateRow?.resource_id)
        throw new Error("portable_snapshot_browser_resource_missing");
      resources.push({
        slot: resource.slot,
        protocol: resource.protocol,
        resource_id: stateRow.resource_id,
      });
      continue;
    }

    if (canonicalJson(decoded.value) !== decoded.text)
      throw new Error("portable_snapshot_data_json_not_canonical");
    let document = structuredClone(decoded.value);
    for (const binding of resourceBindings) {
      if (binding.location.kind !== "data_json")
        throw new Error("portable_snapshot_asset_binding_protocol");
      const assetUri = assetUris.get(binding.alias);
      if (!assetUri)
        throw new Error("portable_snapshot_asset_binding_mismatch");
      document = replaceJsonPointer(
        document,
        binding.location.pointer,
        `${PORTABLE_ASSET_ALIAS_URI_PREFIX}${binding.alias}`,
        assetUri,
      );
    }
    if (containsAssetAlias(document))
      throw new Error("portable_snapshot_asset_binding_unresolved");
    const created = await createResource(
      env.DB,
      { userId: input.ownerUserId },
      {
        displayName: resource.slot,
        document,
        protocol: resource.protocol,
        instanceId: input.instanceId,
      },
    );
    resources.push({
      slot: resource.slot,
      protocol: resource.protocol,
      resource_id: created.resource_id,
    });
  }

  return {
    schema: PORTABLE_INSTANCE_RESTORE_SCHEMA,
    snapshot_ref: input.snapshot.snapshot_ref,
    resources,
    assets,
  };
}
