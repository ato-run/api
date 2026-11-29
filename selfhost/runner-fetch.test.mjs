import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { Readable } from "node:stream";
import test from "node:test";
import { brotliCompressSync, gzipSync } from "node:zlib";
import { fetchRunnerResponse } from "./runner-fetch.ts";

test("the signed ingress hop honors identity and correctly forwards an unsolicited compressed page", async (t) => {
  async function listen(handler) {
    const server = createServer(handler).listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => new Promise(done => server.close(done)));
    return "http://127.0.0.1:" + server.address().port;
  }
  const html = "<html><title>Mail login</title></html>";
  const upstream = await listen((request, response) => {
    assert.equal(request.headers["accept-encoding"], "identity");
    const compressed = request.url !== "/identity";
    const bytes = compressed ? brotliCompressSync(gzipSync(html)) : Buffer.from(html);
    response.writeHead(request.url === "/range" ? 206 : 200, {
      "content-type": "text/html",
      "content-length": bytes.length,
      ...(compressed ? { "content-encoding": "gzip, br", etag: '"encoded"' } : {}),
    });
    response.end(bytes);
  });
  const downstream = await listen(async (req, res) => {
    const response = await fetchRunnerResponse(new Request(upstream + req.url, { headers: req.headers }));
    res.writeHead(response.status, Object.fromEntries(response.headers));
    if (!response.body) return res.end();
    Readable.fromWeb(response.body).pipe(res);
  });
  for (const path of ["/identity", "/login"]) {
    const response = await fetch(downstream + path);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("content-encoding"), null);
    if (path === "/login") {
      assert.equal(response.headers.get("etag"), null);
      assert.equal(response.headers.get("content-length"), null);
    }
    assert.equal(await response.text(), html);
  }
  assert.equal((await fetch(downstream + "/range")).status, 502);
});
