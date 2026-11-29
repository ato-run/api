/**
 * A person's account picture on a self-hosted Coordinator.
 *
 * The hosted API already has PUT/DELETE /v1/account/image and the GET that
 * serves the stored bytes (src/routes/account_profile.ts). The self-hosted
 * entry mounts those same routers (selfhost/app.ts), so this suite drives the
 * REAL Coordinator and checks the parts that could only differ on self-host:
 * the file-backed asset bucket stores the bytes, Better Auth's `user.image`
 * (and therefore /api/auth/get-session) points at the served path, and the
 * served response is the hosted one (stored content type + nosniff).
 */
import assert from "node:assert/strict";
import test from "node:test";
import { randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";

import { installation } from "./auth-harness.mjs";

// A real 512×512 8-bit grayscale PNG (the NormalizedIconV1 contract): the
// server sniffs the format and dimensions from the bytes, so this is a real
// image, not a header-only fixture. 334 bytes.
const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAAAAADRE4smAAABFUlEQVR42u3BMQEAAADCoPVP7WkJoAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA4AYCPAAByZWgVQAAAABJRU5ErkJggg==",
  "base64",
);

/** One HTTP request with a RAW body; the harness' `call` JSON-encodes. */
function raw(site, method, path, body, headers = {}) {
  return new Promise((accept, reject) => {
    const request = httpRequest(
      {
        host: "127.0.0.1",
        port: site.port,
        path,
        method,
        headers: {
          host: site.origin.replace(/^https?:\/\//, ""),
          ...(method === "GET"
            ? {}
            : { origin: site.origin }),
          ...headers,
        },
      },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () =>
          accept({
            status: response.statusCode,
            headers: response.headers,
            body: Buffer.concat(chunks),
          }),
        );
      },
    );
    request.on("error", reject);
    request.end(body === undefined ? undefined : body);
  });
}

async function createUser(site, email) {
  const password = randomBytes(24).toString("hex");
  site.secrets.add(password);
  const created = await site.cli(["create-user", email], password + "\n");
  assert.equal(created.status, 0, created.stderr);
  return { email, password };
}

async function signIn(site, { email, password }) {
  // Better Auth limits password sign-ins per window; signing several people in
  // one after another waits that window out instead of failing the suite.
  let response;
  for (let attempt = 0; attempt < 6; attempt++) {
    response = await site.call(
      "POST",
      "/api/auth/sign-in/email",
      { email, password },
      { origin: site.origin },
    );
    if (response.status !== 429) break;
    await new Promise((done) => setTimeout(done, 4000));
  }
  assert.equal(response.status, 200, response.text);
  const pair = response.headers["set-cookie"]
    .map((line) => line.split(";")[0])
    .find((line) => line.startsWith(site.cookiePrefix + ".session_token="));
  assert.ok(pair, "a session cookie was issued");
  site.secrets.add(pair.slice(pair.indexOf("=") + 1).split(".")[0]);
  return { cookie: pair };
}

test(
  "a person sets their account picture on a self-hosted Coordinator",
  { timeout: 240000 },
  async (t) => {
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    // Accounts are created by the CLI before the listener starts; the HTTP
    // surface then signs them in like a browser would.
    const partnerUser = await createUser(site, "partner@example.invalid");
    await site.start();
    const owner = await signIn(site, { email: site.email, password: site.password });
    const partner = await signIn(site, partnerUser);

    // Signed out: no picture can be set.
    const anonymous = await raw(site, "PUT", "/v1/account/image", PNG, {
      "content-type": "image/png",
    });
    assert.equal(anonymous.status, 401, anonymous.body.toString());

    // Uploading a normalized PNG stores it and points user.image at it.
    const uploaded = await raw(site, "PUT", "/v1/account/image", PNG, {
      cookie: owner.cookie,
      "content-type": "image/png",
    });
    assert.equal(uploaded.status, 200, uploaded.body.toString());
    const { image } = JSON.parse(uploaded.body.toString());
    assert.match(
      image,
      /^https:\/\/control\.example\.invalid\/v1\/account-images\/[^/]+\/[a-f0-9-]{36}$/,
    );
    const path = new URL(image).pathname;

    // The session shows it: Better Auth reads user.image, not a side table.
    const session = await site.call(
      "GET",
      "/api/auth/get-session",
      undefined,
      { cookie: owner.cookie },
    );
    assert.equal(session.status, 200);
    assert.equal(session.json.user.image, image);

    // The URL the self-hosted web puts in an <img> serves the stored bytes
    // with the stored content type and nosniff.
    const served = await raw(site, "GET", path);
    assert.equal(served.status, 200);
    assert.deepEqual(served.body, PNG);
    assert.equal(served.headers["content-type"], "image/png");
    assert.equal(served.headers["x-content-type-options"], "nosniff");

    // Somebody else shown this person's picture loads the same path (the
    // hosted GET grants by the owner-bound unguessable path, not by session).
    const shownToPartner = await raw(site, "GET", path, undefined, {
      cookie: partner.cookie,
    });
    assert.equal(shownToPartner.status, 200);
    assert.deepEqual(shownToPartner.body, PNG);

    // SVG is refused by the hosted validation, and the old picture survives.
    const svg = await raw(
      site,
      "PUT",
      "/v1/account/image",
      Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>'),
      { cookie: owner.cookie, "content-type": "image/svg+xml" },
    );
    assert.equal(svg.status, 400, svg.body.toString());
    const stillServed = await raw(site, "GET", path);
    assert.equal(stillServed.status, 200);
    assert.deepEqual(stillServed.body, PNG);

    // DELETE clears user.image and the store; the old path stops resolving.
    const removed = await site.call("DELETE", "/v1/account/image", undefined, {
      cookie: owner.cookie,
    });
    assert.equal(removed.status, 200, removed.text);
    assert.deepEqual(removed.json, { image: null });
    const sessionAfter = await site.call(
      "GET",
      "/api/auth/get-session",
      undefined,
      { cookie: owner.cookie },
    );
    assert.equal(sessionAfter.json.user.image, null);
    const gone = await raw(site, "GET", path);
    assert.equal(gone.status, 404);

    // Signed-out DELETE is refused too.
    const anonymousDelete = await raw(
      site,
      "DELETE",
      "/v1/account/image",
      undefined,
    );
    assert.equal(anonymousDelete.status, 401, anonymousDelete.body.toString());
  },
);
