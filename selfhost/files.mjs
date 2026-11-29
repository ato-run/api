import { createHash, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { link, open, rename, unlink } from "node:fs/promises";
import { join } from "node:path";
import { Readable } from "node:stream";

// One immutable inode contains [header length][JSON metadata][payload][MD5][SHA-256].
// Rename publishes metadata and payload together; an open reader retains its version.
const trailerSize = 16 + 32;
const headerMax = 64 * 1024;
const httpFields = {
  contentType: "content-type", contentLanguage: "content-language",
  contentDisposition: "content-disposition", contentEncoding: "content-encoding",
  cacheControl: "cache-control", cacheExpiry: "expires",
};

function checkOptions(options, allowed) {
  for (const field of Object.keys(options)) {
    if (!allowed.includes(field)) throw new Error("Unsupported local storage option: " + field);
  }
}

function blobPath(directory, key) {
  if (typeof key !== "string" || !key || Buffer.byteLength(key) > 1024) throw new Error("Invalid object key");
  return join(directory, createHash("sha256").update(key).digest("hex"));
}

async function readAt(file, length, position) {
  const data = Buffer.alloc(length);
  let done = 0;
  while (done < length) {
    const { bytesRead } = await file.read(data, done, length - done, position + done);
    if (!bytesRead) throw new Error("Truncated local object");
    done += bytesRead;
  }
  return data;
}

function publicInfo(meta, size, hashes) {
  const etag = hashes.subarray(0, 16).toString("hex");
  const sha256 = hashes.subarray(16);
  const httpMetadata = { ...meta.httpMetadata };
  if (httpMetadata.cacheExpiry) httpMetadata.cacheExpiry = new Date(httpMetadata.cacheExpiry);
  return {
    key: meta.key, version: meta.version, uploaded: new Date(meta.uploaded), size,
    storageClass: "Standard", customMetadata: meta.customMetadata,
    etag, httpEtag: '"' + etag + '"', httpMetadata,
    checksums: {
      md5: Uint8Array.from(hashes.subarray(0, 16)).buffer,
      sha256: Uint8Array.from(sha256).buffer,
      toJSON: () => ({ md5: etag, sha256: sha256.toString("hex") }),
    },
    writeHttpMetadata(headers) {
      for (const [field, header] of Object.entries(httpFields)) {
        const value = httpMetadata[field];
        if (value != null) headers.set(header, field === "cacheExpiry" ? value.toUTCString() : value);
      }
    },
  };
}

async function syncDirectory(directory) {
  const dir = await open(directory, "r");
  try { await dir.sync(); } finally { await dir.close(); }
}

function readRange(size, range) {
  if (!range) return { offset: 0, length: size };
  if (range instanceof Headers) throw new Error("Unsupported local storage range headers");
  checkOptions(range, ["offset", "length", "suffix"]);
  if (Object.values(range).some(n => !Number.isSafeInteger(n) || n < 0)) throw new Error("Invalid object range");
  if (range.suffix != null) {
    if (range.offset != null || range.length != null || !range.suffix) throw new Error("Invalid object suffix");
    const length = Math.min(size, range.suffix);
    return { offset: size - length, length };
  }
  const offset = range.offset ?? 0;
  if (offset >= size || range.length === 0) throw new Error("Unsatisfiable object range");
  return { offset, length: Math.min(size - offset, range.length ?? size) };
}

export function fileBucket(directory) {
  mkdirSync(directory, { recursive: true, mode: 0o700 });

  async function read(key, includeBody, options = {}) {
    checkOptions(options, ["range"]);
    const file = await open(blobPath(directory, key), "r").catch(error => {
      if (error.code !== "ENOENT") throw error;
      return null;
    });
    if (!file) return null;
    let leaveOpen = false;
    try {
      const { size: fileSize } = await file.stat();
      const headerSize = (await readAt(file, 4, 0)).readUInt32BE(0);
      const start = 4 + headerSize;
      const size = fileSize - start - trailerSize;
      if (headerSize > headerMax || size < 0) throw new Error("Invalid local object layout");
      const meta = JSON.parse((await readAt(file, headerSize, 4)).toString());
      if (meta.key !== key) throw new Error("Local object key mismatch");
      const item = publicInfo(meta, size, await readAt(file, trailerSize, start + size));
      if (!includeBody) return item;
      const { offset, length } = readRange(size, options.range);
      if (options.range) item.range = { offset, length };
      const input = length ? Readable.toWeb(file.createReadStream({
        start: start + offset, end: start + offset + length - 1,
      })) : new Uint8Array();
      leaveOpen = length > 0;
      const body = new Response(input);
      Object.assign(item, {
        body: body.body, arrayBuffer: () => body.arrayBuffer(), bytes: () => body.bytes(),
        text: () => body.text(), json: () => body.json(), blob: () => body.blob(),
      });
      return Object.defineProperty(item, "bodyUsed", { get: () => body.bodyUsed });
    } finally {
      if (!leaveOpen) await file.close();
    }
  }

  return {
    head: key => read(key, false),
    get: (key, options) => read(key, true, options),
    async put(key, value, options = {}) {
      checkOptions(options, ["httpMetadata", "customMetadata", "md5", "sha256", "onlyIf"]);
      // R2's create-once precondition: `{ etagDoesNotMatch: "*" }` stores the
      // object only when none exists and answers null otherwise. It is the one
      // conditional write the API uses (static artifacts, content-addressed
      // blobs); any other condition is refused rather than ignored.
      const createOnly = options.onlyIf !== undefined;
      if (createOnly) {
        const condition = options.onlyIf;
        if (!condition || typeof condition !== "object" || condition instanceof Headers ||
            Object.keys(condition).length !== 1 || condition.etagDoesNotMatch !== "*")
          throw new Error("Unsupported local storage condition");
      }
      const path = blobPath(directory, key);
      let httpMetadata = options.httpMetadata ?? {};
      if (httpMetadata instanceof Headers) {
        httpMetadata = Object.fromEntries(Object.entries(httpFields)
          .filter(([, name]) => httpMetadata.has(name)).map(([key, name]) => [key, httpMetadata.get(name)]));
      }
      const meta = { key, version: randomUUID(), uploaded: new Date().toISOString(),
        httpMetadata, customMetadata: options.customMetadata ?? {} };
      const header = Buffer.from(JSON.stringify(meta));
      if (header.length > headerMax) throw new Error("Object metadata too large");
      const prefix = Buffer.alloc(4);
      prefix.writeUInt32BE(header.length);
      const temp = join(directory, ".pending-" + meta.version);
      const file = await open(temp, "wx", 0o600);
      let size = 0;
      let hashes;
      try {
        try {
          await file.writeFile(prefix);
          await file.writeFile(header);
          const md5 = createHash("md5"), sha256 = createHash("sha256");
          const body = new Response(value).body;
          if (body) {
            await file.writeFile((async function* () {
              for await (const chunk of body) {
                md5.update(chunk);
                sha256.update(chunk);
                size += chunk.byteLength;
                yield chunk;
              }
            })());
          }
          const digests = { md5: md5.digest(), sha256: sha256.digest() };
          for (const [name, actual] of Object.entries(digests)) {
            const expected = options[name];
            if (expected == null) continue;
            const bytes = ArrayBuffer.isView(expected)
              ? Buffer.from(expected.buffer, expected.byteOffset, expected.byteLength)
              : typeof expected === "string" ? Buffer.from(expected, "hex") : Buffer.from(expected);
            if (!actual.equals(bytes) || (typeof expected === "string" && expected.length !== actual.length * 2))
              throw new Error("Object checksum mismatch");
          }
          hashes = Buffer.concat(Object.values(digests));
          await file.writeFile(hashes);
          await file.sync();
        } finally {
          await file.close();
        }
        if (createOnly) {
          // link() fails when the name exists, so two writers cannot both win.
          try {
            await link(temp, path);
          } catch (error) {
            if (error.code !== "EEXIST") throw error;
            await unlink(temp);
            return null;
          }
          await unlink(temp);
        } else {
          await rename(temp, path);
        }
        await syncDirectory(directory);
      } catch (error) {
        await unlink(temp).catch(e => { if (e.code !== "ENOENT") throw e; });
        throw error;
      }
      return publicInfo(meta, size, hashes);
    },
    async delete(keys) {
      for (const key of Array.isArray(keys) ? keys : [keys]) {
        await unlink(blobPath(directory, key)).catch(e => { if (e.code !== "ENOENT") throw e; });
      }
      await syncDirectory(directory);
    },
  };
}
