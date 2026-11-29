import { PhotonImage } from "@cf-wasm/photon/workerd";
import { binaryDimensions } from "../submission_wizard/authoring_image";
import { inspectNormalizedIcon, NormalizedIconError } from "../normalized_icon";

/** Shared source-upload validator for HTTP and MCP, including actual decoding.
 * Check dimensions/bytes first to bound decoded memory; never resize or rewrite.
 */
export async function inspectSourceIcon(bytes: Uint8Array) {
  const icon = await inspectNormalizedIcon(bytes.slice().buffer);
  await assertDecodableIcon(bytes, icon);
  return icon;
}

export async function assertDecodableIcon(
  bytes: Uint8Array,
  icon: { mediaType: string; width: number; height: number },
) {
  if (icon.mediaType === "image/webp") {
    // VP8X canvas dimensions alone do not bound the embedded VP8/VP8L frame.
    // Validate each chunk before allocating pixels, and refuse animations.
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const invalid = () =>
      new NormalizedIconError("icon_not_normalized", "Invalid static WebP.");
    if (view.getUint32(4, true) + 8 !== bytes.length) throw invalid();
    let frames = 0;
    for (let at = 12; at < bytes.length; ) {
      if (at + 8 > bytes.length) throw invalid();
      const kind = String.fromCharCode(...bytes.subarray(at, at + 4));
      const size = view.getUint32(at + 4, true);
      const end = at + 8 + size + (size % 2);
      if (end > bytes.length || kind === "ANIM" || kind === "ANMF")
        throw invalid();
      if (kind === "VP8 " || kind === "VP8L") {
        const frame = new Uint8Array(12 + end - at);
        frame.set(bytes.subarray(0, 12));
        frame.set(bytes.subarray(at, end), 12);
        const dimensions = binaryDimensions(frame);
        if (
          ++frames !== 1 ||
          dimensions?.width !== icon.width ||
          dimensions.height !== icon.height
        )
          throw invalid();
      }
      at = end;
    }
    if (frames !== 1) throw invalid();
  }
  let decoded: PhotonImage | undefined;
  try {
    decoded = PhotonImage.new_from_byteslice(bytes);
    if (
      decoded.get_width() !== icon.width ||
      decoded.get_height() !== icon.height
    )
      throw new Error();
  } catch {
    throw new NormalizedIconError(
      "icon_not_normalized",
      "Icon cannot be decoded.",
    );
  } finally {
    decoded?.free();
  }
}
