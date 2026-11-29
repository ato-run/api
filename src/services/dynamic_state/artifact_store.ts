/**
 * Where Dynamic Compute state bytes live.
 *
 * D1 holds metadata — head, digest, size, and a reference. The bytes live in
 * object storage. That split is not an optimization: a filesystem snapshot in
 * a database row would make every head read pay for the whole state, and would
 * put a host's file contents inside the control plane.
 *
 * References are content-addressed, so the same bytes committed twice name the
 * same artifact and a reference can never point at something that has since
 * changed underneath it.
 */

/** `sha256:<64 lowercase hex>` — the only form a reference may take. */
export type StateArtifactRef = string;

const ARTIFACT_REF = /^sha256:[0-9a-f]{64}$/;

export function isStateArtifactRef(value: string): value is StateArtifactRef {
  return ARTIFACT_REF.test(value);
}

export interface StoredStateArtifact {
  ref: StateArtifactRef;
  byteSize: number;
}

/**
 * The store contract. P2 defines it and exercises it through an in-memory
 * implementation; P3 supplies the R2-backed one that the Runner uploads to.
 *
 * `put` is idempotent by construction: the reference is derived from the
 * bytes, so re-uploading the same state is a no-op rather than a second copy.
 */
export interface StateArtifactStore {
  put(bytes: Uint8Array): Promise<StoredStateArtifact>;
  get(ref: StateArtifactRef): Promise<Uint8Array | null>;
  exists(ref: StateArtifactRef): Promise<boolean>;
  /** Only ever called for an artifact no revision references. */
  delete(ref: StateArtifactRef): Promise<void>;
}

export async function stateArtifactRef(
  bytes: Uint8Array,
): Promise<StateArtifactRef> {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return `sha256:${Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

/** R2-backed key for an artifact. Content-addressed, so never a host path. */
export function stateArtifactR2Key(ref: StateArtifactRef): string {
  if (!isStateArtifactRef(ref)) throw new Error("state_artifact_ref_invalid");
  return `state/v1/artifacts/sha256/${ref.slice("sha256:".length)}`;
}

/** An R2 implementation of the store. */
export class R2StateArtifactStore implements StateArtifactStore {
  constructor(private readonly bucket: R2Bucket) {}

  async put(bytes: Uint8Array): Promise<StoredStateArtifact> {
    const ref = await stateArtifactRef(bytes);
    const key = stateArtifactR2Key(ref);
    // Content-addressed: identical bytes are already the same object, so a
    // re-upload is wasted work rather than a conflict.
    if (!(await this.bucket.head(key))) {
      await this.bucket.put(key, bytes, {
        customMetadata: { schema: "ato.state-artifact/v1", sha256: ref },
      });
    }
    return { ref, byteSize: bytes.byteLength };
  }

  async get(ref: StateArtifactRef): Promise<Uint8Array | null> {
    const object = await this.bucket.get(stateArtifactR2Key(ref));
    if (!object) return null;
    return new Uint8Array(await object.arrayBuffer());
  }

  async exists(ref: StateArtifactRef): Promise<boolean> {
    return Boolean(await this.bucket.head(stateArtifactR2Key(ref)));
  }

  async delete(ref: StateArtifactRef): Promise<void> {
    await this.bucket.delete(stateArtifactR2Key(ref));
  }
}

/** In-memory store for tests and local development. */
export class MemoryStateArtifactStore implements StateArtifactStore {
  private readonly objects = new Map<string, Uint8Array>();

  async put(bytes: Uint8Array): Promise<StoredStateArtifact> {
    const ref = await stateArtifactRef(bytes);
    this.objects.set(ref, bytes);
    return { ref, byteSize: bytes.byteLength };
  }

  async get(ref: StateArtifactRef): Promise<Uint8Array | null> {
    return this.objects.get(ref) ?? null;
  }

  async exists(ref: StateArtifactRef): Promise<boolean> {
    return this.objects.has(ref);
  }

  async delete(ref: StateArtifactRef): Promise<void> {
    this.objects.delete(ref);
  }

  get size(): number {
    return this.objects.size;
  }
}
