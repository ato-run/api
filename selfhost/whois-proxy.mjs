// A separate, tiny process that holds the Tailscale daemon's socket so the
// Coordinator does not. It answers one question - who is behind this tailnet
// address - and returns only the login name and tags. Nothing else of the
// daemon's local API (status, preferences, serve configuration, certificates)
// is reachable through it.
import { createServer } from "node:http";
import { lstatSync, unlinkSync } from "node:fs";
import { resolve } from "node:path";
import { parseClientAddress, tailscaleWhois } from "./trusted-proxy.mjs";

// The socket is for the Coordinator, which shares this process's group.
process.umask(0o007);
function path(name) {
  const value = process.env[name];
  if (!value || resolve(value) !== value)
    throw new Error(name + " must be an absolute path");
  return value;
}
const listen = path("ATO_WHOIS_LISTEN_SOCKET");
const daemon = path("ATO_WHOIS_TAILSCALE_SOCKET");

const server = createServer(async (incoming, outgoing) => {
  const answer = (status, body) => {
    outgoing.writeHead(status, { "content-type": "application/json" });
    outgoing.end(JSON.stringify(body));
  };
  try {
    const url = new URL(incoming.url ?? "", "http://whois");
    const address = parseClientAddress(url.searchParams.get("addr"));
    if (
      incoming.method !== "GET" ||
      url.pathname !== "/localapi/v0/whois" ||
      [...url.searchParams.keys()].join() !== "addr" ||
      !address
    )
      return answer(404, { error: "not_found" });
    const who = await tailscaleWhois(daemon, address);
    if (!who) return answer(404, { error: "not_found" });
    answer(200, { UserProfile: { LoginName: who.login }, Node: { Tags: [] } });
  } catch {
    answer(500, { error: "failed" });
  }
});
try {
  if (lstatSync(listen).isSocket()) unlinkSync(listen);
} catch {}
server.listen(listen, () => console.log("Tailscale WhoIs relay listening"));
for (const signal of ["SIGTERM", "SIGINT"])
  process.once(signal, () => server.close());
