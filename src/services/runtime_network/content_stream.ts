/** Bounded immutable transport primitives; callers own namespace and grants. */
import { sha256 } from "@noble/hashes/sha2.js";
export async function verifyContentStream(
  body: ReadableStream<Uint8Array>,
  expected: string,
  bytes: number,
): Promise<boolean> {
  const reader = body.getReader();
  const hash = sha256.create();
  let size = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > bytes) return false;
      hash.update(chunk.value);
    }
  } finally {
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
  const actual = `sha256:${Array.from(hash.digest(), (b) => b.toString(16).padStart(2, "0")).join("")}`;
  return size === bytes && actual === expected;
}
export async function writeContentStream(
  bucket: R2Bucket,
  key: string,
  expected: string,
  bytes: number,
  body: ReadableStream<Uint8Array>,
  expiresAt: string,
  contentType = "application/x-tar",
) {
  const fixed = new FixedLengthStream(bytes);
  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort("upload expired"),
    Math.max(0, Math.min(15 * 60_000, Date.parse(expiresAt) - Date.now())),
  );
  const pumping = body
    .pipeTo(fixed.writable, { signal: controller.signal })
    .then(
      () => null,
      (error) => error,
    );
  try {
    const object = await bucket.put(key, fixed.readable, {
      sha256: expected.slice(7),
      onlyIf: { etagDoesNotMatch: "*" },
      httpMetadata: { contentType },
    });
    if (!object) await fixed.readable.cancel().catch(() => undefined);
    const pipeError = await pumping;
    if (object && (pipeError || object.size !== bytes))
      throw new Error("content size/checksum mismatch");
  } finally {
    clearTimeout(timeout);
    controller.abort();
    await fixed.readable.cancel().catch(() => undefined);
  }
}
