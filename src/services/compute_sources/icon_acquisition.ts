import { PhotonImage, resize, SamplingFilter } from "@cf-wasm/photon/workerd";
import {
  inspectPublicIcon,
  PublicIconError,
  type PublicIconStorage,
} from "../public_icon";
import { inspectSourceIcon } from "./icon";
import type { SourceFile } from "./input";
import { parse } from "smol-toml";

/** Search the captured repository, never a running app or its private state. */
export function sourceIconCandidates(files: SourceFile[]): SourceFile[] {
  const paths: string[] = [];
  const image = /\.(?:png|jpe?g|webp|svg)$/i;
  const addRelative = (value: string, owner = "") => {
    try {
      const url = new URL(value, `https://source.invalid/${owner}`);
      if (url.origin === "https://source.invalid" && image.test(url.pathname))
        paths.push(decodeURIComponent(url.pathname.slice(1)));
    } catch {
      /* An invalid README/manifest link is not an image candidate. */
    }
  };
  const toml = files.find((file) => file.path === "capsule.toml");
  if (toml && toml.bytes.length < 256 * 1024) {
    try {
      const metadata = parse(new TextDecoder().decode(toml.bytes));
      const record = (value: unknown): Record<string, unknown> | null =>
        value && typeof value === "object" && !Array.isArray(value)
          ? (value as Record<string, unknown>)
          : null;
      const application = record(metadata.application);
      const assets = record(record(metadata.metadata)?.assets);
      const icon =
        assets?.icon ??
        record(application?.metadata)?.icon ??
        application?.icon;
      if (typeof icon === "string") addRelative(icon);
      else {
        const path = record(icon)?.path;
        if (typeof path === "string") addRelative(path);
      }
    } catch {
      /* Formation validates the manifest; image discovery is optional. */
    }
  }
  for (const file of files)
    if (/(?:^|\/)(?:app[-_])?icon\.(png|jpe?g|webp|svg)$/i.test(file.path))
      paths.push(file.path);
  for (const file of files)
    if (/(?:^|\/)favicon\.(png|jpe?g|webp|svg)$/i.test(file.path))
      paths.push(file.path);
  for (const file of files)
    if (
      /(?:manifest\.json|\.webmanifest)$/i.test(file.path) &&
      file.bytes.length < 256 * 1024
    ) {
      try {
        const manifest = JSON.parse(new TextDecoder().decode(file.bytes));
        for (const icon of Array.isArray(manifest.icons) ? manifest.icons : [])
          if (typeof icon.src === "string") addRelative(icon.src, file.path);
      } catch {
        /* A source file is not required to be a Web App manifest. */
      }
    }
  for (const file of files)
    if (
      /(?:^|\/)readme(?:\.md)?$/i.test(file.path) &&
      file.bytes.length < 256 * 1024
    ) {
      const readme = new TextDecoder().decode(file.bytes);
      for (const match of readme.matchAll(
        /!\[[^\]]*\]\([^\s)]+[^)]*\)|<img\b[^>]*>/gi,
      )) {
        const locator = /!\[[^\]]*\]\(([^\s)]+)|\bsrc=["']([^"']+)["']/i.exec(
          match[0],
        );
        if (locator && /(?:icon|logo|brand)/i.test(match[0]))
          addRelative(locator[1] ?? locator[2], file.path);
      }
    }
  for (const file of files)
    if (/(?:^|\/)logo\.(png|jpe?g|webp|svg)$/i.test(file.path))
      paths.push(file.path);
  return [...new Set(paths)].flatMap((path) => {
    const file = files.find((file) => file.path === path);
    return file ? [file] : [];
  });
}

/** Optional acquisition before Formation. Missing artwork leaves a valid draft;
 * the public boundary later asks for a manual/generated image. Never fabricates
 * title initials or changes source bytes. Output reuses NormalizedIconV1.
 */
export async function acquireSourceIcon(
  files: SourceFile[],
  env: PublicIconStorage,
) {
  for (const file of sourceIconCandidates(files)) {
    const mediaType = /\.svg$/i.test(file.path)
      ? "image/svg+xml"
      : /\.png$/i.test(file.path)
        ? "image/png"
        : /\.webp$/i.test(file.path)
          ? "image/webp"
          : "image/jpeg";
    try {
      await inspectPublicIcon(file.bytes.slice().buffer, mediaType, env);
      let bytes = file.bytes;
      if (mediaType === "image/svg+xml") {
        const { Resvg } = await import("@cf-wasm/resvg/workerd");
        const renderer = await Resvg.async(new TextDecoder().decode(bytes), {
          fitTo: { mode: "width", value: 512 },
        });
        try {
          bytes = renderer.render().asPng();
        } finally {
          renderer.free();
        }
      }
      const original = PhotonImage.new_from_byteslice(bytes);
      try {
        for (const size of [512, 384]) {
          const resized = resize(original, size, size, SamplingFilter.Lanczos3);
          try {
            const output = resized.get_bytes_webp();
            if (output.length <= 256 * 1024)
              return { bytes: output, icon: await inspectSourceIcon(output) };
          } finally {
            resized.free();
          }
        }
      } finally {
        original.free();
      }
    } catch (error) {
      if (!(error instanceof PublicIconError)) throw error;
    }
  }
  return null;
}
