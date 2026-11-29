import { Inflate } from "fflate";
import { Decompress } from "fzstd";
import {
  normalizeSourceFiles,
  normalizeSourcePath,
  SourceInputError,
  SOURCE_LIMITS as L,
  type SourceFile,
} from "./input";
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const fail = (): never => {
  throw new SourceInputError("source_archive_invalid");
};
const limit = (): never => {
  throw new SourceInputError("source_size_limit");
};
function crc32(bytes: Uint8Array): number {
  let crc = -1;
  for (const byte of bytes) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (crc ^ -1) >>> 0;
}
/** ZIP32 only. Validate central AND local records before inflating bounded chunks. */
export function decodeZip(bytes: Uint8Array): SourceFile[] {
  try {
    if (bytes.length > L.zipBytes) limit();
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let end = bytes.length - 22;
    while (
      end >= Math.max(0, bytes.length - 65557) &&
      v.getUint32(end, true) !== 0x06054b50
    )
      end--;
    if (
      end < 0 ||
      v.getUint32(end, true) !== 0x06054b50 ||
      end + 22 + v.getUint16(end + 20, true) !== bytes.length
    )
      fail();
    const count = v.getUint16(end + 10, true),
      central = v.getUint32(end + 16, true);
    if (
      v.getUint16(end + 4, true) ||
      v.getUint16(end + 6, true) ||
      v.getUint16(end + 8, true) !== count ||
      central + v.getUint32(end + 12, true) !== end
    )
      fail();
    if (!count || count > L.files) limit();
    const files: SourceFile[] = [],
      names = new Set<string>();
    let at = central,
      localEnd = 0,
      total = 0;
    for (let i = 0; i < count; i++) {
      if (v.getUint32(at, true) !== 0x02014b50) fail();
      const flags = v.getUint16(at + 8, true),
        method = v.getUint16(at + 10, true);
      const crc = v.getUint32(at + 16, true),
        compressed = v.getUint32(at + 20, true),
        size = v.getUint32(at + 24, true);
      const nl = v.getUint16(at + 28, true),
        xl = v.getUint16(at + 30, true),
        cl = v.getUint16(at + 32, true);
      const local = v.getUint32(at + 42, true),
        mode = v.getUint32(at + 38, true) >>> 16;
      if (
        flags & ~0x808 ||
        ![0, 8].includes(method) ||
        v.getUint16(at + 34, true) ||
        ![0, 0x8000, 0x4000].includes(mode & 0xf000)
      )
        fail();
      if (at + 46 + nl + xl + cl > end) fail();
      const rawName = dec.decode(bytes.subarray(at + 46, at + 46 + nl));
      const path = normalizeSourcePath(rawName);
      if (names.has(path)) throw new SourceInputError("source_duplicate_path");
      names.add(path);
      total += size;
      if (
        size > L.fileBytes ||
        total > L.totalBytes ||
        size > Math.max(1, compressed) * L.expansionRatio
      )
        limit();
      if (
        local !== localEnd ||
        v.getUint32(local, true) !== 0x04034b50 ||
        v.getUint16(local + 6, true) !== flags ||
        v.getUint16(local + 8, true) !== method
      )
        fail();
      const ln = v.getUint16(local + 26, true),
        lx = v.getUint16(local + 28, true),
        start = local + 30 + ln + lx;
      if (
        start + compressed > central ||
        dec.decode(bytes.subarray(local + 30, local + 30 + ln)) !== rawName
      )
        fail();
      if (
        !(flags & 8) &&
        (v.getUint32(local + 14, true) !== crc ||
          v.getUint32(local + 18, true) !== compressed ||
          v.getUint32(local + 22, true) !== size)
      )
        fail();
      localEnd = start + compressed;
      if (flags & 8) {
        if (v.getUint32(localEnd, true) === 0x08074b50) localEnd += 4;
        if (
          v.getUint32(localEnd, true) !== crc ||
          v.getUint32(localEnd + 4, true) !== compressed ||
          v.getUint32(localEnd + 8, true) !== size
        )
          fail();
        localEnd += 12;
      }
      let output: Uint8Array;
      if (method === 0) output = bytes.slice(start, start + compressed);
      else {
        output = new Uint8Array(size);
        let written = 0;
        const inflate = new Inflate((chunk) => {
          if (written + chunk.length > size) limit();
          output.set(chunk, written);
          written += chunk.length;
        });
        for (let p = start; p < start + compressed; p += 1024)
          inflate.push(
            bytes.subarray(p, Math.min(p + 1024, start + compressed)),
            p + 1024 >= start + compressed,
          );
        if (written !== size) fail();
      }
      if (output.length !== size || crc32(output) !== crc) fail();
      if (rawName.endsWith("/")) {
        if (size || (mode & 0xf000) === 0x8000) fail();
      } else {
        if ((mode & 0xf000) === 0x4000) fail();
        files.push({ path, bytes: output });
      }
      at += 46 + nl + xl + cl;
    }
    if (at !== end || localEnd !== central) fail();
    return normalizeSourceFiles(files);
  } catch (error) {
    if (error instanceof SourceInputError) throw error;
    return fail();
  }
}
/** Deterministic ustar in a standard Zstd frame of raw blocks (no WASM runtime). */
export function encodeSourceArchive(files: SourceFile[]): Uint8Array {
  const tar = new Uint8Array(
    files.reduce(
      (n, f) => n + 512 + Math.ceil(f.bytes.length / 512) * 512,
      1024,
    ),
  );
  let at = 0;
  for (const file of files) {
    const h = tar.subarray(at, at + 512);
    const put = (offset: number, max: number, value: string) => {
      const b = enc.encode(value);
      if (b.length > max)
        throw new SourceInputError("source_path_too_long_for_archive");
      h.set(b, offset);
    };
    let name = file.path,
      prefix = "";
    if (enc.encode(name).length > 100) {
      const split = name.lastIndexOf("/");
      if (split < 1) fail();
      prefix = name.slice(0, split);
      name = name.slice(split + 1);
    }
    put(0, 100, name);
    put(345, 155, prefix);
    put(100, 8, "0000644\0");
    put(108, 8, "0000000\0");
    put(116, 8, "0000000\0");
    put(124, 12, file.bytes.length.toString(8).padStart(11, "0") + "\0");
    put(136, 12, "00000000000\0");
    put(148, 8, "        ");
    h[156] = 48;
    put(257, 8, "ustar\0" + "00");
    put(
      148,
      8,
      h
        .reduce((n, b) => n + b, 0)
        .toString(8)
        .padStart(6, "0") + "\0 ",
    );
    at += 512;
    tar.set(file.bytes, at);
    at += Math.ceil(file.bytes.length / 512) * 512;
  }
  const block = 128 * 1024,
    out = new Uint8Array(9 + tar.length + Math.ceil(tar.length / block) * 3);
  out.set([0x28, 0xb5, 0x2f, 0xfd, 0xa0]);
  new DataView(out.buffer).setUint32(5, tar.length, true);
  let p = 9;
  for (let i = 0; i < tar.length; i += block) {
    const n = Math.min(block, tar.length - i),
      header = n * 8 + (i + n === tar.length ? 1 : 0);
    out.set([header & 255, (header >>> 8) & 255, header >>> 16], p);
    p += 3;
    out.set(tar.subarray(i, i + n), p);
    p += n;
  }
  return out;
}
/** Inspect one Zstd frame before allocation; reject concatenated/skippable frames. */
export function decodeSourceArchive(bytes: Uint8Array): SourceFile[] {
  try {
    if (bytes.length > L.totalBytes + L.files * 1024 + 4096) limit();
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength),
      f = bytes[4];
    // Bit2 is the standard informative content-checksum flag, not a
    // dictionary/reserved flag (RFC8878§3). fzstd supports it, and the frame
    // boundary below consumes its four bytes. Callers verify the immutable
    // archive's SHA-256/BLAKE3 before disclosure; XXH64 is not that authority.
    if (v.getUint32(0, true) !== 0xfd2fb528 || f & 0x1b) fail();
    const single = !!(f & 32),
      fs = f >>> 6,
      sizeBytes = fs ? 1 << fs : single ? 1 : 0;
    let p = single ? 5 : 6,
      size = 0;
    for (let i = 0; i < sizeBytes; i++) size += bytes[p + i] * 2 ** (8 * i);
    if (fs === 1) size += 256;
    const base = 2 ** (10 + (bytes[5] >>> 3));
    const window = single ? size : base + (base / 8) * (bytes[5] & 7);
    const max = L.totalBytes + L.files * 1024 + 1024;
    if (size > max || window > max || !Number.isSafeInteger(size)) limit();
    p += sizeBytes;
    let last = false;
    while (!last) {
      if (p + 3 > bytes.length) fail();
      const h = bytes[p] + bytes[p + 1] * 256 + bytes[p + 2] * 65536;
      last = !!(h & 1);
      const type = (h >>> 1) & 3,
        n = h >>> 3;
      if (type === 3 || n > 131072) fail();
      p += 3 + (type === 1 ? 1 : n);
      if (p > bytes.length) fail();
    }
    if (p + (f & 4 ? 4 : 0) !== bytes.length) fail();
    const chunks: Uint8Array[] = [];
    let total = 0;
    const stream = new Decompress((chunk) => {
      total += chunk.length;
      if (total > max || total > bytes.length * L.expansionRatio) limit();
      chunks.push(chunk.slice());
    });
    stream.push(bytes, true);
    if (sizeBytes && total !== size) fail();
    const tar = new Uint8Array(total);
    p = 0;
    for (const chunk of chunks) {
      tar.set(chunk, p);
      p += chunk.length;
    }
    const files: SourceFile[] = [];
    const seen = new Set<string>();
    let entries = 0;
    p = 0;
    const text = (start: number, length: number) =>
      dec.decode(tar.subarray(start, start + length)).split("\0")[0];
    while (p + 512 <= tar.length && tar[p] !== 0) {
      if (++entries > L.files) limit();
      const header = tar.subarray(p, p + 512),
        checksum = parseInt(text(p + 148, 8).trim(), 8);
      if (
        header.reduce((n, b, i) => n + (i >= 148 && i < 156 ? 32 : b), 0) !==
        checksum
      )
        fail();
      const sizeText = text(p + 124, 12).trim();
      if (!/^[0-7]+$/.test(sizeText)) fail();
      const n = parseInt(sizeText, 8),
        prefix = text(p + 345, 155),
        path = normalizeSourcePath((prefix ? prefix + "/" : "") + text(p, 100));
      if (seen.has(path)) throw new SourceInputError("source_duplicate_path");
      seen.add(path);
      if (![0, 48, 53].includes(header[156]) || p + 512 + n > tar.length)
        fail();
      if (header[156] === 53) {
        if (n) fail();
      } else files.push({ path, bytes: tar.slice(p + 512, p + 512 + n) });
      p += 512 + Math.ceil(n / 512) * 512;
    }
    if (p + 1024 > tar.length || tar.subarray(p).some((b) => b !== 0)) fail();
    return normalizeSourceFiles(files);
  } catch (error) {
    if (error instanceof SourceInputError) throw error;
    return fail();
  }
}
