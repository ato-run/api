/**
 * The self-hosted App gateway's WebSocket upgrade transport.
 *
 * The shared proxy in src/app_proxy.ts passes an upgrade through when the
 * runtime's fetch answers with a `webSocket` handle. Node has no such handle:
 * its fetch refuses an Upgrade request before it leaves the process, which the
 * gateway reports as `instance_upstream_unreachable` (502). This module is the
 * missing half for the self-hosted Coordinator only. It dials the same origin
 * `dialUpstream` would reach — the Runner ingress the route names, TLS for the
 * HTTPS origins an installation admits, plain TCP for a loopback origin a test
 * configures — sends the HTTP/1.1 upgrade request with the outbound headers the
 * gateway built, and reads the upstream's response head.
 *
 * A non-101 answer becomes an ordinary Response, so the gateway's usual
 * presentation and refusal handling applies unchanged. A 101 hands the
 * connected socket (plus any bytes already read after the head) to the
 * Coordinator's upgrade listener through an in-process map keyed by a token the
 * listener alone can consume; nothing about the hand-off crosses the wire, so a
 * client cannot forge one.
 */
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest, type RequestOptions } from "node:https";
import type { Socket } from "node:net";
import { Readable } from "node:stream";

/**
 * The internal request header the upgrade listener sets on the Request it
 * builds. It is stripped from every client request before a Request is built,
 * exactly like the other headers only this server may set, so a client cannot
 * make the gateway treat a plain HTTP request as an upgrade.
 */
export const WS_UPGRADE_REQUEST_HEADER = "x-ato-selfhost-websocket-upgrade";

/**
 * The internal request header the upgrade listener adds to its periodic
 * admission probe. It reaches the app-host handler, which answers 204 once the
 * same admission the original handshake passed still holds. Also stripped from
 * every client request.
 */
export const WS_RECHECK_REQUEST_HEADER = "x-ato-selfhost-websocket-recheck";

/**
 * The internal response header carrying the hand-off token from the gateway
 * back to the listener. The 101 itself cannot be a Response object in Node —
 * the constructor accepts only 200..599 — so the token, not the socket, is what
 * the Response carries; the socket lives in the in-process map the surfaces
 * object owns.
 */
export const WS_HANDOFF_RESPONSE_HEADER = "x-ato-selfhost-websocket-handoff";

/** One accepted upgrade: the Runner ingress socket and the 101 the app sent. */
export interface WebSocketUpstreamHandoff {
  /** The connected upstream socket, positioned after the response head. */
  socket: Socket;
  /** Bytes the upstream sent after its response head. */
  head: Buffer;
  statusCode: number;
  statusText: string;
  /** The upstream's response headers, raw; the gateway filters cookies. */
  headers: Headers;
}

/** The result of one upgrade dial: either the 101 or a normal HTTP answer. */
export type WebSocketUpstreamDial =
  | { kind: "upgrade"; handoff: WebSocketUpstreamHandoff }
  | { kind: "response"; response: Response };

/**
 * Is this request a WebSocket handshake?
 *
 * Deliberately strict: an Upgrade header alone is not enough. A handshake is a
 * GET whose Connection header lists the "upgrade" token and whose Upgrade
 * header is "websocket". The gateway copies the client's headers onto the
 * outbound Request, so this is exactly the answer the browser made.
 */
export function isWebSocketUpgrade(
  method: string,
  headers: Headers,
): boolean {
  if (method.toUpperCase() !== "GET") return false;
  if ((headers.get("upgrade") ?? "").trim().toLowerCase() !== "websocket")
    return false;
  return (headers.get("connection") ?? "")
    .toLowerCase()
    .split(",")
    .some((token) => token.trim() === "upgrade");
}

/** Every header line of one HTTP message, duplicates preserved. */
function headersOf(source: IncomingMessage): Headers {
  const headers = new Headers();
  for (let index = 0; index < source.rawHeaders.length; index += 2)
    headers.append(source.rawHeaders[index], source.rawHeaders[index + 1]);
  return headers;
}

/**
 * One non-101 answer as a Response the gateway can handle as usual.
 *
 * The hop-by-hop headers of the upstream connection belong to that connection,
 * not to the Response: the gateway copies Response headers onto its own client
 * response, and a relayed Connection/Transfer-Encoding would describe the wrong
 * hop. Node has already decoded a chunked body, so the bytes are the entity.
 */
function responseOf(source: IncomingMessage, method: string): Response {
  const headers = headersOf(source);
  for (const name of [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
  ])
    headers.delete(name);
  const status = source.statusCode ?? 502;
  const hasBody =
    method.toUpperCase() !== "HEAD" && status !== 204 && status !== 304;
  return new Response(
    hasBody
      ? (Readable.toWeb(source) as unknown as ReadableStream<Uint8Array>)
      : null,
    {
      status,
      statusText: source.statusMessage,
      headers,
    },
  );
}

/**
 * Dial one WebSocket handshake at the upstream the outbound Request names.
 *
 * The outbound Request is the one the shared proxy built for the Runner
 * ingress: its URL is the route's local endpoint, its headers carry the
 * per-request run assertion and the app's own handshake headers (key, version,
 * protocol). TLS is verified: the ingress origins an installation admits are
 * bare HTTPS origins, and a self-signed certificate must not be trusted just
 * because an App asks for a socket.
 */
export function dialWebSocketUpstream(
  request: Request,
): Promise<WebSocketUpstreamDial> {
  const url = new URL(request.url);
  const secure = url.protocol === "https:";
  if (!secure && url.protocol !== "http:")
    return Promise.reject(new Error("unsupported WebSocket upstream scheme"));
  const headers: Record<string, string> = {};
  request.headers.forEach((value, name) => {
    headers[name] = value;
  });
  // The handshake itself, spelled out: the client's own copies are what the
  // gateway forwarded, and Node's client only emits "upgrade" when it sent
  // them. Host is derived from the URL the gateway dialled, never from a
  // client-supplied value.
  headers.connection = "Upgrade";
  headers.upgrade = "websocket";
  headers.host = url.host;
  // The shared proxy rebases a same-origin handshake's Origin to the dialled
  // ingress (right on hosted, where the App sees the ingress as its Host). The
  // self-hosted Runner's Caddy site instead hands the App the public host from
  // X-Forwarded-Host as Host, so the Origin goes back to that public origin;
  // otherwise the App's own same-origin check refuses the socket (2026-11-23,
  // Grist: 403 "forbidden"). Only the rebased value is restored: a foreign or
  // opaque Origin still reaches the App unchanged.
  const forwardedHost = headers["x-forwarded-host"];
  if (
    forwardedHost &&
    /^[a-z0-9.-]+(?::[0-9]+)?$/i.test(forwardedHost) &&
    headers.origin === url.origin
  )
    headers.origin = "https://" + forwardedHost;
  // The non-101 answer is relayed as bytes; an encoded entity would reach the
  // gateway without the fetch normalization the ordinary HTTP hop applies.
  headers["accept-encoding"] = "identity";
  const options: RequestOptions = {
    protocol: url.protocol,
    hostname: url.hostname,
    port: url.port || (secure ? "443" : "80"),
    method: "GET",
    path: url.pathname + url.search,
    headers,
    // An upgraded connection never returns to a pool.
    agent: false,
    ...(secure ? { servername: url.hostname } : {}),
  };
  return new Promise((accept, reject) => {
    const send = secure ? httpsRequest : httpRequest;
    const dialled = send(options, (response) => {
      accept({ kind: "response", response: responseOf(response, "GET") });
    });
    dialled.once("error", reject);
    dialled.once(
      "upgrade",
      (response, socket, head) => {
        accept({
          kind: "upgrade",
          handoff: {
            socket,
            head,
            statusCode: response.statusCode ?? 101,
            statusText:
              response.statusMessage ?? "Switching Protocols",
            headers: headersOf(response),
          },
        });
      },
    );
    dialled.end();
  });
}
