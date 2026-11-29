/**
 * WebSocket upgrades through the self-hosted App gateway.
 *
 * Everything here runs in this process through the real parts of the path:
 * the Coordinator's own listener (Host classification, the headers only this
 * server may set, the upgrade hand-off and the recheck timer), the real
 * gateway admission (app-view cookie, grant/session join, owner/member
 * admission), the shared proxy's outbound Request builder and the real
 * WebSocket dial to an upstream. The upstream is a local HTTP server this
 * test starts: the Coordinator dials the plain-TCP origin, sends the
 * handshake, and the gateway is expected to carry the 101 and then the bytes
 * in both directions unchanged.
 */
import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { buildSelfhost } from "./build.mjs";
import { installation } from "./auth-harness.mjs";

const root = resolve(".");
const BASE_HOST = "apps.control.example.invalid";
const INSTANCE_ID = "inst-ws";
const HOST_SLUG = "cinst-ws";
const MEMBER_EMAIL = "member-ws@example.invalid";
const PATH = "/grist/ws";

/** The gateway source, bundled so a test can drive the real listener. */
async function gatewayBundle() {
  await mkdir(join(root, ".tmp"), { recursive: true });
  const directory = await mkdtemp(join(root, ".tmp/websocket-"));
  const entry = join(directory, "websocket-entry.mjs");
  await writeFile(
    entry,
    [
      "export { selfhostSurfaces } from " +
        JSON.stringify(join(root, "selfhost/surfaces.ts")) + ";",
      "export { createCoordinatorListener } from " +
        JSON.stringify(join(root, "selfhost/listener.mjs")) + ";",
      "export { openStorage, localDatabase } from " +
        JSON.stringify(join(root, "selfhost/sqlite.mjs")) + ";",
      "export { APP_VIEW_COOKIE } from " +
        JSON.stringify(join(root, "src/services/guest_app_view.ts")) + ";",
    ].join("\n"),
  );
  const output = join(directory, "bundle");
  await buildSelfhost({ entryPoint: entry, outputDir: output, metafilePath: undefined });
  const bundle = await import(pathToFileURL(join(output, "websocket-entry.mjs")).href);
  return { bundle, directory };
}

/**
 * The App behind the Runner ingress: an HTTP server that accepts the
 * handshake and echoes bytes. It records what reached it, so the test can see
 * the headers the gateway forwarded and that the handshake key arrived.
 */
async function startEchoApp(t) {
  const received = [];
  const sockets = new Set();
  const server = createHttpServer((request, response) => {
    received.push({ url: request.url, headers: request.headers });
    response.writeHead(404, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: "not_found" }));
  });
  server.on("upgrade", (request, socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    received.push({ url: request.url, headers: request.headers });
    if (request.url === "/refused") {
      socket.end(
        "HTTP/1.1 403 Forbidden\r\n" +
          "content-type: text/plain\r\n" +
          "content-length: 2\r\n" +
          "\r\nno",
      );
      return;
    }
    const key = request.headers["sec-websocket-key"];
    const accept = createHash("sha1")
      .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        "Sec-WebSocket-Accept: " + accept + "\r\n" +
        // The gateway must drop a Domain cookie and Ato's own cookie, and keep
        // the App's host-only one.
        "Set-Cookie: domain-cookie=1; Domain=example.invalid; Path=/\r\n" +
        "Set-Cookie: app-cookie=1; Path=/\r\n" +
        "Set-Cookie: __Host-ato.session_token=forged; Path=/\r\n" +
        "\r\n" +
        // Bytes the upstream sent after its response head: the listener has to
        // forward them before piping.
        "HELLO",
    );
    socket.on("data", (chunk) => socket.write(chunk));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(
    () =>
      new Promise((done) => {
        for (const socket of sockets) socket.destroy();
        server.close(done);
      }),
  );
  return { origin: "http://127.0.0.1:" + server.address().port, received };
}

function seedInstance(db, ownerId, ingress) {
  db.prepare("INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload','Board')")
    .run("compute-ws", ownerId);
  db.prepare("INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)")
    .run("schema-ws", "compute-ws", "revision-ws", "materialization-ws");
  db.prepare("INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)")
    .run(INSTANCE_ID, ownerId, "compute-ws", "schema-ws", HOST_SLUG);
  db.prepare("INSERT INTO instance_endpoints(id,compute_instance_id,export_name) VALUES(?,?,?)")
    .run("endpoint-ws", INSTANCE_ID, "http");
  db.prepare("INSERT INTO runtime_routes(id,instance_endpoint_id,run_id,runner_id,lease_id,local_endpoint,generation,status) VALUES(?,?,?,?,?,?,?,?)")
    .run("route-ws", "endpoint-ws", "run-ws", "runner-ws", "lease-ws", ingress, 1, "ready");
}

test(
  "WebSocket upgrades carry the App gateway's admission and socket",
  { timeout: 300000 },
  async (t) => {
    const echo = await startEchoApp(t);
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    const { bundle, directory } = await gatewayBundle();
    t.after(() => rm(directory, { recursive: true, force: true }));
    const memberPassword = randomBytes(24).toString("hex");
    site.secrets.add(memberPassword);
    const created = await site.cli(["create-user", MEMBER_EMAIL], memberPassword + "\n");
    assert.equal(created.status, 0, created.stderr);

    const { db, authSecret, controlSecret } = bundle.openStorage(site.env.ATO_DATA_DIR);
    t.after(() => db.close());
    const owner = site.sql("SELECT id, email FROM user WHERE email=?", site.email)[0];
    const member = site.sql("SELECT id, email FROM user WHERE email=?", MEMBER_EMAIL)[0];
    assert.ok(owner && member);
    const now = Date.now();
    seedInstance(db, owner.id, echo.origin);
    db.prepare("INSERT INTO compute_instance_members(instance_id,user_id,role) VALUES(?,?,'editor')")
      .run(INSTANCE_ID, member.id);

    /** A real Better Auth session and the cookie a browser would carry. */
    function seedSession(userId, id) {
      const token = randomBytes(32).toString("base64url");
      db.prepare("INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES(?,?,?,?,?,?)")
        .run(id, now + 3_600_000, token, now, now, userId);
      const signature = createHmac("sha256", authSecret).update(token).digest("base64");
      const value = encodeURIComponent(token + "." + signature);
      return site.cookiePrefix + ".session_token=" + value +
        "; __Secure-" + site.cookiePrefix + ".session_token=" + value;
    }
    const session = { id: "session-member-ws", cookie: seedSession(member.id, "session-member-ws") };
    const ownerSession = { id: "session-owner-ws", cookie: seedSession(owner.id, "session-owner-ws") };
    /** The short-lived app-view grant the Open exchange would issue. */
    function seedGrant(sessionId, cookie) {
      db.prepare("INSERT INTO selfhost_surface_grants(ticket_hash,cookie_hash,instance_id,session_id,ticket_expires,expires) VALUES(?,?,?,?,?,?)")
        .run(
          "ticket-" + randomBytes(8).toString("hex"),
          createHash("sha256").update(cookie).digest("hex"),
          INSTANCE_ID,
          sessionId,
          now - 1,
          now + 3_600_000,
        );
    }
    const memberView = randomBytes(32).toString("base64url");
    const ownerView = randomBytes(32).toString("base64url");
    seedGrant(session.id, memberView);
    seedGrant(ownerSession.id, ownerView);
    const { APP_VIEW_COOKIE } = bundle;

    const env = {
      APP_ENV: "selfhost",
      DB: bundle.localDatabase(db),
      PUBLIC_API_ORIGIN: site.origin,
      PUBLIC_APP_ORIGIN: site.origin,
      AUTH_COOKIE_PREFIX: site.cookiePrefix,
      ALLOWED_ORIGINS: site.origin,
      TRUSTED_APP_ORIGINS: site.origin,
      BETTER_AUTH_SECRET: authSecret,
      RUN_CONTROL_SESSION_ROOT_SECRET: controlSecret,
      APP_PROXY_BASE_HOST: BASE_HOST,
      RUNNER_OWNER_CONTROLS_ENABLED: "true",
    };
    const httpDials = [];
    const surfaces = bundle.selfhostSurfaces(
      env,
      BASE_HOST,
      [echo.origin],
      async (outbound) => {
        httpDials.push(outbound);
        return new Response("<html><title>Board</title></html>", {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      },
    );
    const appHost = HOST_SLUG + "." + BASE_HOST;
    const appOrigin = "https://" + appHost;
    const listener = bundle.createCoordinatorListener({
      app: {
        fetch: async () => new Response("management", { status: 200 }),
      },
      bindings: env,
      surfaces,
      proxySocket: false,
      env,
      origin: new URL(site.origin),
      proxy: { peers: [], clientAddressHeader: undefined, identity: undefined },
      proxyHeaders: [],
      wsRecheckMs: 100,
    });
    listener.listen(0, "127.0.0.1");
    await once(listener, "listening");
    t.after(
      () =>
        new Promise((done) => {
          for (const socket of clientSockets) socket.destroy();
          listener.close(done);
        }),
    );
    const port = listener.address().port;
    // Upgrade sockets are owned by the test; a failed assertion must not leave
    // one open (listener.close() would wait for it forever).
    const clientSockets = new Set();

    /** One raw WebSocket handshake to the Coordinator's loopback listener. */
    function handshake({ path = PATH, view, host = appHost, headers = {} } = {}) {
      const key = randomBytes(16).toString("base64");
      return new Promise((accept, reject) => {
        const request = httpRequest(
          {
            host: "127.0.0.1",
            port,
            path,
            method: "GET",
            // A fresh connection each time: a pooled socket the server has
            // since closed would turn an assertion into a network flake.
            agent: false,
            headers: {
              host,
              origin: "https://" + host,
              connection: "Upgrade",
              upgrade: "websocket",
              "sec-websocket-key": key,
              "sec-websocket-version": "13",
              ...(view ? { cookie: APP_VIEW_COOKIE + "=" + view } : {}),
              ...headers,
            },
          },
          (response) => {
            let body = "";
            response.setEncoding("utf8");
            response.on("data", (chunk) => (body += chunk));
            response.on("end", () =>
              accept({ kind: "response", status: response.statusCode, headers: response.headers, body }),
            );
          },
        );
        request.on("upgrade", (response, socket, head) => {
          clientSockets.add(socket);
          socket.once("close", () => clientSockets.delete(socket));
          accept({ kind: "upgrade", status: response.statusCode, headers: response.headers, socket, head, key });
        });
        request.on("error", reject);
        request.end();
      });
    }

    /** One ordinary HTTP request to the same listener. */
    function httpGet(path, { view, host = appHost } = {}) {
      return new Promise((accept, reject) => {
        const request = httpRequest(
          {
            host: "127.0.0.1",
            port,
            path,
            method: "GET",
            agent: false,
            headers: {
              host,
              ...(view ? { cookie: APP_VIEW_COOKIE + "=" + view } : {}),
            },
          },
          (response) => {
            let body = "";
            response.setEncoding("utf8");
            response.on("data", (chunk) => (body += chunk));
            response.on("end", () =>
              accept({ status: response.statusCode, headers: response.headers, body }),
            );
          },
        );
        request.on("error", reject);
        request.end();
      });
    }

    function waitFor(promise, label, ms = 5000) {
      return Promise.race([
        promise,
        new Promise((_, reject) => setTimeout(() => reject(new Error(label)), ms)),
      ]);
    }

    await t.test("an upgrade without an app session gets the gateway's refusal and closes", async () => {
      const answer = await handshake();
      assert.equal(answer.kind, "response");
      assert.equal(answer.status, 403, answer.body);
      assert.equal(JSON.parse(answer.body).error, "app_session_required");
      assert.equal(echo.received.length, 0, "the App must not be dialled");
    });

    await t.test("an admitted member's upgrade reaches the App and echoes frames", async () => {
      const answer = await handshake({
        view: memberView,
        // Headers only this server may set: the client's copies must not reach
        // the App, and the client address is the real peer's.
        headers: {
          "x-ato-client-ip": "203.0.113.9",
          "x-ato-trusted-peer": "1",
        },
      });
      assert.equal(answer.kind, "upgrade");
      assert.equal(answer.status, 101);
      assert.equal(answer.headers.upgrade?.toLowerCase(), "websocket");
      assert.equal(answer.headers.connection?.toLowerCase(), "upgrade");
      const expected = createHash("sha1")
        .update(answer.key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
        .digest("base64");
      assert.equal(answer.headers["sec-websocket-accept"], expected);
      // GET /grist/ws, carrying the gateway's own forwarding headers and the
      // per-request run assertion the Runner gate checks.
      const reached = echo.received.at(-1);
      assert.equal(reached.url, PATH);
      assert.equal(reached.headers["x-forwarded-host"], appHost);
      // The App is handed the public host as Host by the Runner's site, so a
      // same-origin handshake keeps the public Origin (not the ingress's).
      assert.equal(reached.headers.origin, "https://" + appHost);
      assert.match(reached.headers["x-ato-run-assertion"], /^[A-Za-z0-9._=+/-]+$/);
      assert.equal(reached.headers["x-ato-client-ip"], "127.0.0.1");
      assert.equal(reached.headers["x-ato-trusted-peer"], undefined);
      // The 101's cookies follow the HTTP path's rule.
      assert.deepEqual(answer.headers["set-cookie"], [
        "app-cookie=1; Path=/",
      ]);
      // Bytes that arrived after the upstream's response head are forwarded
      // before the tunnel is piped.
      answer.socket.on("error", () => undefined);
      const greeting = answer.head?.length
        ? answer.head.toString()
        : await waitFor(
            new Promise((accept) => answer.socket.once("data", accept)),
            "the buffered bytes never came back",
          ).then((chunk) => chunk.toString());
      assert.equal(greeting, "HELLO");
      // Frames cross the gateway unchanged in both directions.
      const echoed = new Promise((accept) => answer.socket.once("data", accept));
      answer.socket.write("ping-through-the-gateway");
      const received = await waitFor(echoed, "the frame never came back");
      assert.equal(received.toString(), "ping-through-the-gateway");
      answer.socket.destroy();
    });

    await t.test("a non-101 answer from the App is the gateway's normal response", async () => {
      const answer = await handshake({ path: "/refused", view: memberView });
      assert.equal(answer.kind, "response");
      assert.equal(answer.status, 403);
      assert.equal(answer.body, "no");
    });

    await t.test("ordinary HTTP requests behave as before", async () => {
      httpDials.length = 0;
      const answer = await httpGet("/inbox", { view: memberView });
      assert.equal(answer.status, 200, answer.body);
      assert.match(answer.headers["content-type"], /^text\/html/);
      // The fixed-URL presentation rewrites an App document (its own script is
      // prepended), which is the ordinary HTTP path doing its job.
      assert.match(answer.body, /^<script data-ato-process-application-auth>/);
      assert.match(answer.body, /<html><\/html>$/);
      assert.equal(answer.headers["x-ato-app-proxy"], "routed");
      assert.equal(httpDials.length, 1);
      assert.equal(httpDials[0].headers.get("upgrade"), null);
      assert.equal(httpDials[0].method, "GET");
    });

    await t.test("a management-origin upgrade is closed, as before", async () => {
      await assert.rejects(handshake({ host: new URL(site.origin).host }));
      assert.equal(echo.received.length > 0, true, "only the earlier handshakes reached the App");
      const before = echo.received.length;
      await assert.rejects(handshake({ host: new URL(site.origin).host }));
      assert.equal(echo.received.length, before, "the management origin dialled the App");
    });

    await t.test("removing the member closes the open socket within the recheck interval", async () => {
      const answer = await handshake({ view: memberView });
      assert.equal(answer.kind, "upgrade");
      answer.socket.on("error", () => undefined);
      const closed = new Promise((accept) => answer.socket.once("close", accept));
      db.prepare("DELETE FROM compute_instance_members WHERE instance_id=? AND user_id=?")
        .run(INSTANCE_ID, member.id);
      await waitFor(closed, "the revoked socket stayed open");
    });

    await t.test("the recheck interval is read from the environment and validated", async () => {
      // The Coordinator process wires ATO_SELFHOST_WS_RECHECK_MS into the
      // listener; a value below the floor is refused at startup.
      await site.start({ ATO_SELFHOST_WS_RECHECK_MS: "100" });
      await site.stop();
      await assert.rejects(
        site.start({ ATO_SELFHOST_WS_RECHECK_MS: "0" }),
        /Invalid ATO_SELFHOST_WS_RECHECK_MS/,
      );
    });
  },
);
