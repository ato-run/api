import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readdir, rm } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileBucket } from "./files.mjs";

test("local payload and metadata stay together across restart, failed upload, overwrite and delete", async t => {
  await mkdir(".tmp", { recursive: true });
  const root = await mkdtemp(".tmp/file-bucket-");
  t.after(() => rm(root, { recursive: true }));
  const bucket = fileBucket(join(root, "objects"));
  const key = "../../sample/./日本語";
  assert.equal(await bucket.head(key), null);
  const content = Buffer.from("checkpoint contents");
  const checksum = createHash("sha256").update(content).digest("hex");
  await bucket.put(key, new Blob([content]).stream(), {
    sha256: checksum, customMetadata: { schema: "ato.state-artifact/v1" },
    httpMetadata: new Headers({ "Content-Type": "application/octet-stream" }),
  });
  const restarted = fileBucket(join(root, "objects"));
  const first = await restarted.get(key);
  assert.equal(first.customMetadata.schema, "ato.state-artifact/v1");
  assert.equal(first.checksums.toJSON().sha256, checksum);
  const headers = new Headers();
  first.writeHttpMetadata(headers);
  assert.equal(headers.get("content-type"), "application/octet-stream");
  await assert.rejects(restarted.put(key, "invalid", { sha256: checksum }), /checksum mismatch/);
  await assert.rejects(restarted.put(key, "invalid", { onlyIf: {} }), /Unsupported/);
  const part = await restarted.get(key, { range: { suffix: 8 } });
  assert.equal(await part.text(), "contents");
  await restarted.put(key, "new");
  const current = await restarted.get(key);
  await restarted.delete([key, "unknown"]);
  assert.equal(await restarted.get(key), null);
  assert.deepEqual(await first.bytes(), new Uint8Array(content));
  assert.equal(first.bodyUsed, true);
  assert.equal(await current.text(), "new");
  assert.deepEqual(await readdir(join(root, "objects")), []);
  await restarted.put(key, null);
  assert.equal((await (await restarted.get(key)).arrayBuffer()).byteLength, 0);
});

test("a create-once put stores a new object and answers null when one exists", async t => {
  await mkdir(".tmp", { recursive: true });
  const root = await mkdtemp(".tmp/file-bucket-once-");
  t.after(() => rm(root, { recursive: true }));
  const directory = join(root, "objects");
  const bucket = fileBucket(directory);
  const first = await bucket.put("blob/a", "first", { onlyIf: { etagDoesNotMatch: "*" } });
  assert.ok(first, "the first create-once write stores the object");
  assert.equal(await (await bucket.get("blob/a")).text(), "first");
  const second = await bucket.put("blob/a", "second", { onlyIf: { etagDoesNotMatch: "*" } });
  assert.equal(second, null, "an existing object is never replaced by a create-once write");
  assert.equal(await (await bucket.get("blob/a")).text(), "first");
  assert.deepEqual((await readdir(directory)).filter(name => name.startsWith(".pending-")), []);
  await assert.rejects(bucket.put("blob/b", "x", { onlyIf: { etagMatches: "abc" } }), /Unsupported local storage condition/);
  await assert.rejects(bucket.put("blob/b", "x", { onlyIf: { etagDoesNotMatch: "*", uploadedBefore: new Date() } }), /Unsupported local storage condition/);
});
