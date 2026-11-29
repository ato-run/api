import { request } from "node:http";
import { isIP } from "node:net";
import { createLocalJWKSet, jwtVerify } from "jose";

// A subject is an opaque name issued by the network side: a login name, an
// email address or a token subject. It is compared exactly, never normalized.
export function validSubject(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 320 &&
    value.trim() === value &&
    !/[\0-\x1f\x7f]/.test(value)
  );
}

/** `ip`, `ip:port` or `[ipv6]:port` as the proxy reports it. */
export function parseClientAddress(value) {
  if (typeof value !== "string" || value.length > 64) return null;
  const match =
    /^\[([0-9a-f:.]+)\]:(\d{1,5})$/i.exec(value) ??
    /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(value);
  const ip = match ? match[1] : value;
  const port = match ? Number(match[2]) : undefined;
  if (!isIP(ip) || (port !== undefined && (port < 1 || port > 65535))) return null;
  return { ip, port };
}

const WHOIS_TIMEOUT = 2000;
const WHOIS_LIMIT = 1024 * 1024;

/**
 * Ask the local Tailscale daemon who is behind a connection. Only an answer
 * that names a person counts: a tagged node has no user and is refused, and
 * every failure (no such peer, daemon stopped, slow answer) is "nobody".
 */
export function tailscaleWhois(socketPath, address) {
  const target = address.port
    ? (isIP(address.ip) === 6 ? `[${address.ip}]` : address.ip) + ":" + address.port
    : address.ip;
  return new Promise((accept) => {
    const req = request(
      {
        socketPath,
        path: "/localapi/v0/whois?addr=" + encodeURIComponent(target),
        method: "GET",
        headers: { host: "local-tailscaled.sock" },
        timeout: WHOIS_TIMEOUT,
      },
      (res) => {
        const chunks = [];
        let size = 0;
        res.on("data", (chunk) => {
          size += chunk.length;
          if (size > WHOIS_LIMIT) req.destroy();
          else chunks.push(chunk);
        });
        res.on("error", () => accept(null));
        res.on("end", () => {
          if (res.statusCode !== 200) return accept(null);
          try {
            const answer = JSON.parse(Buffer.concat(chunks).toString("utf8"));
            const tags = answer?.Node?.Tags;
            const login = answer?.UserProfile?.LoginName;
            if ((tags !== undefined && tags !== null && !(Array.isArray(tags) && !tags.length)) || !validSubject(login))
              return accept(null);
            accept({ login, tags: [] });
          } catch {
            accept(null);
          }
        });
      },
    );
    req.on("timeout", () => req.destroy());
    req.on("error", () => accept(null));
    req.end();
  });
}

/**
 * Returns `verify(headers)`: the subject the trusted proxy vouches for on this
 * request, or null. The caller has already established that the request came
 * from the trusted proxy; nothing here is safe to call for other requests.
 */
export function identityVerifier(identity, clientAddressHeader) {
  if (identity.verify === "header")
    return async (headers) => {
      const subject = headers.get(identity.header);
      return validSubject(subject) ? subject : null;
    };
  if (identity.verify === "jwt") {
    const keys = createLocalJWKSet({ keys: identity.keys });
    return async (headers) => {
      const token = headers.get(identity.header);
      if (!token || token.length > 16 * 1024) return null;
      try {
        const { payload } = await jwtVerify(token.replace(/^Bearer /i, ""), keys, {
          issuer: identity.issuer,
          audience: identity.audience,
          algorithms: identity.algorithms,
          clockTolerance: 60,
          requiredClaims: ["exp"],
        });
        const subject = payload[identity.claim];
        return validSubject(subject) ? subject : null;
      } catch {
        return null;
      }
    };
  }
  return async (headers) => {
    const address = parseClientAddress(headers.get(clientAddressHeader));
    if (!address) return null;
    const answer = await tailscaleWhois(identity.tailscaleSocket, address);
    return answer ? answer.login : null;
  };
}
