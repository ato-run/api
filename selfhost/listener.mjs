/**
 * The self-hosted Coordinator's HTTP listeners, and the WebSocket upgrades
 * that reach an App host through them.
 *
 * The HTTP half is the same request builder the Coordinator has always used:
 * the Host decides whether a request belongs to the management origin or to an
 * App host, this server alone sets the peer/trust headers, and the Hono app or
 * the App surfaces answer. The upgrade half builds the same Request — the same
 * URL validation, the same stripping of headers only this server may set, the
 * same trusted-peer/client-address handling — so an upgrade passes the gateway's
 * admission exactly as an HTTP request does: the app session cookie, the
 * grant/membership read, the blocked-account check, the identity headers and
 * the run assertion are the HTTP path's, not a second copy.
 *
 * The management origin accepts no upgrade, here or before this handler
 * existed (Node closes an upgrade when nobody listens for it). Only a host the
 * surfaces object matches is dialled, and only through the gateway.
 */
import { STATUS_CODES, createServer } from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { isLoopbackAddress } from "./auth-config.mjs";
import { parseClientAddress } from "./trusted-proxy.mjs";
import {
  WS_RECHECK_REQUEST_HEADER,
  WS_UPGRADE_REQUEST_HEADER,
} from "./websocket-upstream.ts";

/** Headers the HTTP/1.1 hand-off never relays: they describe the upstream hop. */
const NOT_A_HANDSHAKE = [
  "connection",
  "upgrade",
  "sec-websocket-key",
  "sec-websocket-version",
  "sec-websocket-protocol",
  "sec-websocket-extensions",
  "sec-fetch-mode",
  "sec-fetch-dest",
  "sec-fetch-site",
  "accept",
];

/** One HTTP response head for a raw socket: a gateway Response or a hand-off. */
function writeResponseHead(socket, response) {
  const status = response.status ?? response.statusCode;
  const text = response.statusText ?? "";
  const lines = [
    `HTTP/1.1 ${status} ${text || STATUS_CODES[status] || ""}`,
  ];
  for (const [name, value] of response.headers) {
    if (name === "set-cookie") continue;
    lines.push(`${name}: ${value}`);
  }
  for (const value of response.headers.getSetCookie()) {
    lines.push(`set-cookie: ${value}`);
  }
  socket.write(lines.join("\r\n") + "\r\n\r\n");
}

/**
 * Create one Coordinator listener.
 *
 * `bindings === env` is what makes a listener public: the validator listener and
 * every other internal one pass different bindings and never classify a Host as
 * an App host. `wsRecheckMs` bounds how long a revoked viewer keeps an open
 * socket: HTTP requests are refused at their next request, sockets within this
 * interval.
 */
export function createCoordinatorListener({
  app,
  bindings,
  surfaces,
  proxySocket = false,
  env,
  origin,
  proxy,
  proxyHeaders,
  wsRecheckMs = 30_000,
}) {
  const defaultPort = origin.protocol === "https:" ? ":443" : ":80";

  /**
   * What the HTTP and upgrade paths share: one IncomingMessage into the URL,
   * headers and Host classification this server has always applied.
   */
  function prepare(incoming) {
    if (!incoming.url?.startsWith("/") || incoming.url.startsWith("//"))
      return { ok: false, refuse: 400 };
    const headers = new Headers();
    for (let index = 0; index < incoming.rawHeaders.length; index += 2)
      headers.append(incoming.rawHeaders[index], incoming.rawHeaders[index + 1]);
    // Set by this server below; never accepted from a client. The WebSocket
    // markers belong to the same rule: the upgrade listener sets the handshake
    // marker on the Request it builds, and its recheck probe is built in
    // process, so neither can be forged.
    for (const name of [
      "x-ato-trusted-peer",
      "x-ato-issue",
      "x-ato-local-peer",
      WS_UPGRADE_REQUEST_HEADER,
      WS_RECHECK_REQUEST_HEADER,
    ])
      headers.delete(name);
    const peer = (incoming.socket.remoteAddress ?? "").replace(/^::ffff:/, "");
    const host = (incoming.headers.host ?? "").toLowerCase();
    const publicRequest = bindings === env;
    const health = incoming.method === "GET" && incoming.url === "/health";
    const localHealth =
      health &&
      ["127.0.0.1", "localhost", "[::1]"].includes(host.replace(/:\d+$/, ""));
    let requestOrigin = origin.origin;
    let surface = false;
    if (
      publicRequest &&
      !localHealth &&
      host !== origin.host &&
      !(origin.port === "" && host === origin.host + defaultPort)
    ) {
      if (!/^[a-z0-9.-]+(?::[0-9]+)?$/.test(host))
        return { ok: false, refuse: 421 };
      const candidate = new URL(origin.protocol + "//" + host);
      if (
        candidate.port !== origin.port ||
        !surfaces?.matches(candidate.hostname)
      )
        return { ok: false, refuse: 421 };
      surface = true;
      requestOrigin = candidate.origin;
    }
    let clientAddress = peer || "127.0.0.1";
    const trusted =
      publicRequest && !surface && (proxySocket || proxy.peers.includes(peer));
    for (const name of proxyHeaders) {
      const sent = incoming.rawHeaders.filter(
        (item, index) => index % 2 === 0 && item.toLowerCase() === name,
      ).length;
      // A repeated header means someone other than the proxy also set it.
      if (!trusted || sent > 1) headers.delete(name);
    }
    if (trusted) {
      headers.set("x-ato-trusted-peer", "1");
      const reported = proxy.clientAddressHeader
        ? parseClientAddress(headers.get(proxy.clientAddressHeader))
        : null;
      if (reported) clientAddress = reported.ip;
    }
    headers.set("x-ato-client-ip", clientAddress);
    if (publicRequest && !surface && isLoopbackAddress(peer))
      headers.set("x-ato-local-peer", "1");
    if (publicRequest && !surface && headers.has("cookie")) {
      // Ignore legacy shared-domain session names, including device-cookie
      // aliases. A sibling application host cannot set a __Host- cookie here.
      const cookies = headers
        .get("cookie")
        .split(";")
        .map((item) => item.trim())
        .filter((item) => item.startsWith(env.AUTH_COOKIE_PREFIX + "."));
      if (cookies.length) headers.set("cookie", cookies.join("; "));
      else headers.delete("cookie");
    }
    const url = new URL(requestOrigin + incoming.url);
    if (url.origin !== requestOrigin) return { ok: false, refuse: 400 };
    return { ok: true, headers, url, surface, peer, publicRequest };
  }

  function context() {
    return {
      waitUntil(promise) {
        promise.catch(() =>
          console.error("Coordinator background task failed"),
        );
      },
    };
  }

  const server = createServer(async (incoming, outgoing) => {
    try {
      const prepared = prepare(incoming);
      if (!prepared.ok) {
        outgoing.writeHead(prepared.refuse).end();
        return;
      }
      // A client that went away must not be answered: a lease long-poll
      // checks this before it claims on behalf of a Runner that has exited.
      const disconnected = new AbortController();
      outgoing.once("close", () => {
        if (!outgoing.writableFinished) disconnected.abort();
      });
      const request = new Request(prepared.url, {
        method: incoming.method,
        headers: prepared.headers,
        signal: disconnected.signal,
        ...(["GET", "HEAD"].includes(incoming.method)
          ? {}
          : { body: Readable.toWeb(incoming), duplex: "half" }),
      });
      const result = prepared.surface
        ? await surfaces.fetch(request, context())
        : await app.fetch(request, bindings, context());
      if (!(result instanceof Response)) {
        // Only an upgrade request can be answered with a hand-off, and this is
        // the ordinary HTTP path: release it rather than leak the socket.
        result?.upgrade?.socket?.destroy();
        outgoing.writeHead(502).end();
        return;
      }
      outgoing.statusCode = result.status;
      for (const [name, value] of result.headers) {
        if (name !== "set-cookie") outgoing.setHeader(name, value);
      }
      const cookies = result.headers.getSetCookie();
      if (cookies.length) outgoing.setHeader("set-cookie", cookies);
      if (result.body)
        await pipeline(Readable.fromWeb(result.body), outgoing);
      else outgoing.end();
    } catch {
      if (!outgoing.headersSent) outgoing.writeHead(500);
      outgoing.end();
    }
  });

  /**
   * The WebSocket half.
   *
   * The gateway answers one of two ways. A Response is its ordinary refusal or
   * presentation (401/403/404/502…): it is written to the bare client socket
   * and the connection is closed. A hand-off is a 101 the upstream agreed to:
   * its status line and headers are written with the same cookie rule the HTTP
   * path applies, then the two sockets are piped in both directions.
   */
  server.on("upgrade", (incoming, clientSocket, clientHead) => {
    clientSocket.on("error", () => undefined);
    handleUpgrade(incoming, clientSocket, clientHead).catch(() => {
      clientSocket.destroy();
    });
  });

  async function handleUpgrade(incoming, clientSocket, clientHead) {
    let clientClosed = false;
    clientSocket.once("close", () => {
      clientClosed = true;
    });
    const prepared = prepare(incoming);
    // No App host here, and never a management origin: this is exactly what
    // happened before an upgrade listener existed (the connection was closed).
    if (!prepared.ok || !prepared.surface || !surfaces) {
      clientSocket.destroy();
      return;
    }
    const headers = prepared.headers;
    headers.set(WS_UPGRADE_REQUEST_HEADER, "1");
    const request = new Request(prepared.url, { method: "GET", headers });
    // The recheck probe is the original request stripped of everything that
    // made it an upgrade. Cookies and the client address stay, so the gateway
    // answers for the same viewer and the same App.
    const recheckHeaders = new Headers(headers);
    recheckHeaders.delete(WS_UPGRADE_REQUEST_HEADER);
    for (const name of NOT_A_HANDSHAKE) recheckHeaders.delete(name);
    recheckHeaders.set(WS_RECHECK_REQUEST_HEADER, "1");
    let result;
    try {
      result = await surfaces.fetch(request, context());
    } catch {
      clientSocket.end("HTTP/1.1 500 Internal Server Error\r\n\r\n");
      return;
    }
    if (result instanceof Response) {
      await writeRefusal(clientSocket, result);
      return;
    }
    const handoff = result?.upgrade;
    if (!handoff) {
      clientSocket.destroy();
      return;
    }
    // The browser may have gone away while admission was running; the accepted
    // upstream socket is ours to close.
    if (clientClosed) {
      handoff.socket.destroy();
      return;
    }
    pipeUpgrade(clientSocket, clientHead, handoff, prepared.url, recheckHeaders);
  }

  /** Write one gateway Response to the bare client socket, then close it. */
  async function writeRefusal(socket, response) {
    writeResponseHead(socket, response);
    if (!response.body) {
      socket.end();
      return;
    }
    try {
      await pipeline(Readable.fromWeb(response.body), socket);
    } catch {
      socket.destroy();
    }
  }

  function pipeUpgrade(
    clientSocket,
    clientHead,
    handoff,
    recheckUrl,
    recheckHeaders,
  ) {
    const upstream = handoff.socket;
    let timer;
    let closed = false;
    function stop() {
      if (closed) return;
      closed = true;
      if (timer) clearInterval(timer);
      clientSocket.destroy();
      upstream.destroy();
    }
    clientSocket.on("error", () => upstream.destroy());
    upstream.on("error", () => clientSocket.destroy());
    clientSocket.on("close", () => upstream.destroy());
    upstream.on("close", () => {
      if (timer) clearInterval(timer);
      clientSocket.destroy();
    });
    writeResponseHead(clientSocket, handoff);
    if (handoff.head?.length) clientSocket.write(handoff.head);
    if (clientHead?.length) upstream.write(clientHead);
    clientSocket.pipe(upstream);
    upstream.pipe(clientSocket);
    // Revocation for a long-lived socket. HTTP requests are refused at their
    // next request because the gateway re-reads the grant every time; a socket
    // has no next request, so this probe re-runs the SAME gateway admission
    // (app session cookie, grant/membership join, blocked account) every
    // ATO_SELFHOST_WS_RECHECK_MS (default 30s) and closes both sockets once the
    // answer is no longer admitted. The probe is answered 204 by the handler
    // itself, before any dial to the App.
    let checking = false;
    timer = setInterval(async () => {
      if (checking || closed) return;
      checking = true;
      try {
        const answer = await surfaces.fetch(
          new Request(recheckUrl, {
            method: "GET",
            headers: new Headers(recheckHeaders),
          }),
          context(),
        );
        if (answer instanceof Response && answer.status === 204) return;
        if (answer instanceof Response && answer.body) {
          try {
            await answer.body.cancel();
          } catch {
            // The body is discarded either way.
          }
        }
        stop();
      } catch {
        // A transient storage failure is not a revocation; the next check asks
        // again. Access that is gone never answers 204 again.
      } finally {
        checking = false;
      }
    }, wsRecheckMs);
    timer.unref?.();
  }

  return server;
}
