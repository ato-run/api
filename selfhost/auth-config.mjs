import { readFileSync } from "node:fs";
import { createPublicKey } from "node:crypto";
import { isIP } from "node:net";
import { resolve } from "node:path";

// Every method the design names. A method is an independent provider that ends
// in the same Better Auth session; its routes are registered in app.ts.
const implemented = [
  "passkey",
  "password",
  "email_otp",
  "trusted_proxy",
  "local_pairing",
  "no_auth",
];
// Methods that can complete without the person typing anything.
const automatic = ["trusted_proxy", "no_auth"];
const smtpKeys = [
  "ATO_MAIL_SMTP_HOST",
  "ATO_MAIL_SMTP_PORT",
  "ATO_MAIL_SMTP_TLS",
  "ATO_MAIL_SMTP_USERNAME",
  "ATO_MAIL_SMTP_PASSWORD_FILE",
  "ATO_MAIL_SMTP_CA_FILE",
  "ATO_MAIL_FROM",
];

export const mailAddress = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]+$/i;

function list(value) {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function secretFile(name, path) {
  if (!path || resolve(path) !== path)
    throw new Error(name + " must be an absolute path");
  let content;
  try {
    content = readFileSync(path, "utf8");
  } catch {
    throw new Error(name + " could not be read");
  }
  return content;
}

/** Mail settings owned by the host operator. `null` means mail is not used. */
export function mailSettings(env) {
  const kind = env.ATO_MAIL ?? "none";
  if (!["none", "smtp", "ato_mail"].includes(kind))
    throw new Error("ATO_MAIL must be none, smtp or ato_mail");
  if (kind === "none") {
    const set = smtpKeys.filter((key) => env[key] !== undefined);
    if (set.length)
      throw new Error(`${set.join(", ")} set while ATO_MAIL is none`);
    return null;
  }
  const host = env.ATO_MAIL_SMTP_HOST ?? "";
  if (!/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*[a-z0-9-]+$/i.test(host))
    throw new Error("ATO_MAIL_SMTP_HOST must be a hostname");
  const tls = env.ATO_MAIL_SMTP_TLS ?? "";
  if (!["implicit", "starttls"].includes(tls))
    throw new Error("ATO_MAIL_SMTP_TLS must be implicit or starttls");
  const port = Number(
    env.ATO_MAIL_SMTP_PORT ?? (tls === "implicit" ? "465" : "587"),
  );
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw new Error("Invalid ATO_MAIL_SMTP_PORT");
  const username = env.ATO_MAIL_SMTP_USERNAME ?? "";
  if (!username || /[\0\r\n]/.test(username) || username.length > 255)
    throw new Error("ATO_MAIL_SMTP_USERNAME is required");
  const password = secretFile(
    "ATO_MAIL_SMTP_PASSWORD_FILE",
    env.ATO_MAIL_SMTP_PASSWORD_FILE,
  ).replace(/\r?\n$/, "");
  if (!password || /[\0\r\n]/.test(password) || password.length > 1024)
    throw new Error("ATO_MAIL_SMTP_PASSWORD_FILE must hold one line");
  const from = env.ATO_MAIL_FROM ?? "";
  if (!mailAddress.test(from) || from.length > 254)
    throw new Error("ATO_MAIL_FROM must be an email address");
  const ca =
    env.ATO_MAIL_SMTP_CA_FILE === undefined
      ? undefined
      : secretFile("ATO_MAIL_SMTP_CA_FILE", env.ATO_MAIL_SMTP_CA_FILE);
  if (ca !== undefined && !ca.includes("-----BEGIN CERTIFICATE-----"))
    throw new Error("ATO_MAIL_SMTP_CA_FILE must hold PEM certificates");
  return { kind, host, port, tls, username, password, from, ca };
}

const proxyPrefix = "ATO_TRUSTED_PROXY_";
// Where the reverse proxy connects from. Usable without the sign-in method:
// the client address it reports also keys the per-address rate limits.
const sourceKeys = ["SOCKET", "PEERS", "CLIENT_ADDRESS_HEADER"];
const verifyKeys = {
  header: ["IDENTITY_HEADER"],
  jwt: ["JWT_HEADER", "JWT_ISSUER", "JWT_AUDIENCE", "JWT_KEYS_FILE", "JWT_SUBJECT_CLAIM"],
  tailscale_whois: ["TAILSCALE_SOCKET"],
};
// Set by this server for its own routes; a proxy header may not shadow them.
const reservedHeaders = [
  "x-ato-client-ip",
  "x-ato-trusted-peer",
  "x-ato-local-peer",
  "x-ato-issue",
  "cookie",
  "authorization",
  "host",
  "origin",
];
export const providerName = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const signatureAlgorithms = {
  RSA: ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"],
  EC: ["ES256", "ES384", "ES512"],
  OKP: ["EdDSA"],
};

function headerName(name, value) {
  const header = (value ?? "").toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(header) || reservedHeaders.includes(header))
    throw new Error(name + " must be a request header name");
  return header;
}

function absolutePath(name, value) {
  if (!value || resolve(value) !== value)
    throw new Error(name + " must be an absolute path");
  return value;
}

/** Public verification keys from a local JWKS or PEM file; never fetched. */
function verificationKeys(name, path) {
  const content = secretFile(name, absolutePath(name, path));
  let keys;
  if (content.includes("-----BEGIN")) {
    const blocks = content.match(
      /-----BEGIN PUBLIC KEY-----[\s\S]+?-----END PUBLIC KEY-----/g,
    );
    if (!blocks || /PRIVATE KEY/.test(content))
      throw new Error(name + " must hold public keys only");
    try {
      keys = blocks.map((pem) => createPublicKey(pem).export({ format: "jwk" }));
    } catch {
      throw new Error(name + " holds an unreadable public key");
    }
  } else {
    try {
      keys = JSON.parse(content).keys;
    } catch {
      throw new Error(name + " must be a JWKS document or PEM public keys");
    }
  }
  if (!Array.isArray(keys) || !keys.length)
    throw new Error(name + " holds no verification key");
  for (const key of keys) {
    if (!key || typeof key !== "object" || !signatureAlgorithms[key.kty])
      throw new Error(name + " must hold RSA, EC or OKP public keys");
    if ("d" in key || "p" in key || "k" in key)
      throw new Error(name + " must hold public keys only");
  }
  return {
    keys,
    algorithms: [...new Set(keys.flatMap((key) => signatureAlgorithms[key.kty]))],
  };
}

/**
 * The reverse proxy this installation trusts, and how it proves who the
 * person is. Requests that did not arrive from `socket` or one of `peers`
 * never carry an identity or a client address.
 */
export function proxySettings(env, enabled) {
  // An empty value is an unset one: a compose file cannot omit a variable.
  const value = (key) => env[proxyPrefix + key] || undefined;
  const socket =
    value("SOCKET") === undefined
      ? undefined
      : absolutePath(proxyPrefix + "SOCKET", value("SOCKET"));
  const peers = list(value("PEERS") ?? "");
  for (const peer of peers) {
    if (!isIP(peer)) throw new Error(proxyPrefix + "PEERS must list exact IP addresses");
    // Every local process shares a loopback address; a proxy on this host
    // connects through the Unix socket instead.
    if (/^127\.|^::1$|^0\.0\.0\.0$|^::$/.test(peer))
      throw new Error(
        proxyPrefix + "PEERS cannot trust a loopback address; use " + proxyPrefix + "SOCKET",
      );
  }
  const trustedSource = socket !== undefined || peers.length > 0;
  const clientAddressHeader =
    value("CLIENT_ADDRESS_HEADER") === undefined
      ? undefined
      : headerName(proxyPrefix + "CLIENT_ADDRESS_HEADER", value("CLIENT_ADDRESS_HEADER"));
  if (clientAddressHeader && !trustedSource)
    throw new Error(
      proxyPrefix + "CLIENT_ADDRESS_HEADER requires " + proxyPrefix + "SOCKET or " + proxyPrefix + "PEERS",
    );
  const identityKeys = ["PROVIDER", "VERIFY", ...Object.values(verifyKeys).flat()];
  if (!enabled) {
    const set = identityKeys.filter((key) => value(key) !== undefined);
    if (set.length)
      throw new Error(
        `${set.map((key) => proxyPrefix + key).join(", ")} set while trusted_proxy is not enabled`,
      );
    return { socket, peers, clientAddressHeader, identity: null };
  }
  // A connection that bypasses the proxy must have no way to present an
  // identity, so the method needs a source that only the proxy can use.
  if (!trustedSource)
    throw new Error(
      "trusted_proxy requires " + proxyPrefix + "SOCKET or " + proxyPrefix + "PEERS",
    );
  const provider = value("PROVIDER") ?? "";
  if (!providerName.test(provider))
    throw new Error(proxyPrefix + "PROVIDER must be a short lowercase name");
  const verify = value("VERIFY") ?? "";
  if (!verifyKeys[verify])
    throw new Error(proxyPrefix + "VERIFY must be header, jwt or tailscale_whois");
  const foreign = Object.entries(verifyKeys)
    .filter(([kind]) => kind !== verify)
    .flatMap(([, keys]) => keys)
    .filter((key) => value(key) !== undefined);
  if (foreign.length)
    throw new Error(
      `${foreign.map((key) => proxyPrefix + key).join(", ")} set while ${proxyPrefix}VERIFY is ${verify}`,
    );
  const identity = { provider, verify };
  if (verify === "header") {
    identity.header = headerName(proxyPrefix + "IDENTITY_HEADER", value("IDENTITY_HEADER"));
  } else if (verify === "jwt") {
    identity.header = headerName(proxyPrefix + "JWT_HEADER", value("JWT_HEADER"));
    for (const key of ["JWT_ISSUER", "JWT_AUDIENCE"]) {
      const text = value(key) ?? "";
      if (!text || text.length > 512 || /[\0-\x1f\x7f]/.test(text))
        throw new Error(proxyPrefix + key + " is required");
    }
    identity.issuer = value("JWT_ISSUER");
    identity.audience = value("JWT_AUDIENCE");
    identity.claim = value("JWT_SUBJECT_CLAIM") ?? "sub";
    if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(identity.claim))
      throw new Error(proxyPrefix + "JWT_SUBJECT_CLAIM must be a claim name");
    Object.assign(identity, verificationKeys(proxyPrefix + "JWT_KEYS_FILE", value("JWT_KEYS_FILE")));
  } else {
    identity.tailscaleSocket = absolutePath(
      proxyPrefix + "TAILSCALE_SOCKET",
      value("TAILSCALE_SOCKET"),
    );
    if (!clientAddressHeader)
      throw new Error("tailscale_whois requires " + proxyPrefix + "CLIENT_ADDRESS_HEADER");
  }
  if (identity.header && identity.header === clientAddressHeader)
    throw new Error("The identity and client address headers must differ");
  return { socket, peers, clientAddressHeader, identity };
}

/** Sign-in methods and mail, validated together. Throws on any inconsistency. */
export function authConfig(env) {
  const methods = list(env.ATO_AUTH_METHODS ?? "password");
  const auto = list(env.ATO_AUTH_AUTO_METHODS ?? "");
  for (const [name, values] of [
    ["ATO_AUTH_METHODS", methods],
    ["ATO_AUTH_AUTO_METHODS", auto],
  ]) {
    for (const method of values) {
      if (!implemented.includes(method))
        throw new Error(`${name}: unknown sign-in method ${JSON.stringify(method)}`);
    }
    if (new Set(values).size !== values.length)
      throw new Error(name + " lists a sign-in method twice");
  }
  if (!methods.length)
    throw new Error("ATO_AUTH_METHODS must enable at least one sign-in method");
  if (methods.includes("no_auth") && methods.length > 1)
    throw new Error("no_auth cannot be combined with another sign-in method");
  for (const method of auto) {
    if (!methods.includes(method))
      throw new Error(
        `ATO_AUTH_AUTO_METHODS: ${method} is not enabled in ATO_AUTH_METHODS`,
      );
  }
  for (const method of auto) {
    if (!automatic.includes(method))
      throw new Error(
        `ATO_AUTH_AUTO_METHODS: ${method} cannot be tried automatically`,
      );
  }
  const mail = mailSettings(env);
  if (methods.includes("email_otp") && !mail)
    throw new Error("email_otp requires ATO_MAIL to be smtp or ato_mail");
  const proxy = proxySettings(env, methods.includes("trusted_proxy"));
  // Without a sign-in step there is nothing to ask the person for.
  if (methods.includes("no_auth") && !auto.includes("no_auth"))
    auto.push("no_auth");
  return { methods, auto, mail, proxy };
}

const loopbackAddress = /^(?:127(?:\.\d{1,3}){3}|::1)$/;
export const isLoopbackAddress = (address) => loopbackAddress.test(address);

/**
 * `no_auth` gives whoever reaches the API the owner's authority, so the API
 * must be reachable from this machine only. Throws unless every listener and
 * the public origin are local.
 */
export function assertLocalOnly({ listenHost, originHost, proxy }) {
  if (!isLoopbackAddress(listenHost))
    throw new Error(
      "no_auth requires HOST to be a loopback address (127.0.0.1 or ::1)",
    );
  if (!["localhost", "127.0.0.1", "[::1]"].includes(originHost))
    throw new Error("no_auth requires ATO_PUBLIC_ORIGIN to name localhost");
  if (proxy.socket || proxy.peers.length)
    throw new Error("no_auth cannot be combined with a trusted reverse proxy");
}
