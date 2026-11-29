/**
 * Identity headers for apps that accept a verified account from their host.
 *
 * A self-hosted administrator may let Ato's app gateway tell an app who is
 * using it, in the HTTP headers a reverse-proxy-auth app already reads
 * (Gitea's X-WEBAUTH-USER, Grafana's auth.proxy, ...). The mechanism is the
 * host's, not any app's: the administrator chooses the header names, and these
 * helpers own the rules that make applying them safe.
 *
 * Pure: no database, no request, no self-hosted import. The app gateway and
 * the host CLI share exactly this code.
 */

/** The names identity is delivered under unless the administrator picks others. */
export const DEFAULT_ACCOUNT_HEADER = "X-Ato-Account";
export const DEFAULT_EMAIL_HEADER = "X-Ato-Email";

/**
 * Headers an app may treat as "the account the host verified". A browser must
 * never be able to choose any of them for itself, so every one is removed from
 * the client's request before it reaches an app — whether or not this Instance
 * has identity delivery turned on, and whether or not identity is added back.
 */
export const COMMON_IDENTITY_HEADERS: readonly string[] = [
  "x-ato-account",
  "x-ato-email",
  "remote-user",
  "x-remote-user",
  "x-webauth-user",
  "x-webauth-email",
  "x-webauth-fullname",
  "x-forwarded-user",
  "x-forwarded-email",
  "x-forwarded-preferred-username",
  "x-forwarded-groups",
  "x-auth-request-user",
  "x-auth-request-email",
  "x-auth-request-preferred-username",
  "x-auth-request-groups",
];

/**
 * Names an identity header may never take. Each is either message framing the
 * gateway itself depends on (host, content-length, transfer-encoding, ...),
 * a credential the proxy owns (authorization, cookie), or routing metadata an
 * upstream would believe about the connection rather than the account
 * (origin, forwarded, x-forwarded-*, x-real-ip).
 */
const RESERVED_IDENTITY_HEADERS = new Set([
  "host",
  "cookie",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "te",
  "trailer",
  "upgrade",
  "content-length",
  "content-type",
  "content-encoding",
  "expect",
  "origin",
  "referer",
  "forwarded",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
]);

/**
 * The only x-ato- names an identity header may take: the gateway's own
 * defaults. Everything else in that namespace is reserved for Ato, so an
 * administrator cannot configure the mechanism into shadowing a header the
 * gateway or an app treats as an Ato credential.
 */
const ATO_IDENTITY_HEADERS = new Set(["x-ato-account", "x-ato-email"]);

/** RFC 9110 token: the characters an HTTP field name may use. */
const HEADER_TOKEN = /^[!#$%&'*+\-.^_\`|~0-9A-Za-z]+$/;

/**
 * One configured identity header name, or a refusal.
 *
 * The name must be a valid HTTP field name — anything else would be dropped or
 * reinterpreted by an intermediary — and must not collide with framing,
 * credentials, routing metadata or Ato's reserved names.
 */
export function validateIdentityHeaderName(name: unknown): string {
  if (typeof name !== "string" || name.length === 0)
    throw new Error("An identity header name is required");
  if (name.length > 64)
    throw new Error("An identity header name must be at most 64 characters");
  if (!HEADER_TOKEN.test(name))
    throw new Error(
      '"' + name + '" is not a valid HTTP header name; use letters, digits and !#$%&*+-.^_|~',
    );
  const lower = name.toLowerCase();
  if (RESERVED_IDENTITY_HEADERS.has(lower))
    throw new Error(
      '"' + name + '" is reserved by the HTTP message or the app gateway',
    );
  if (lower.startsWith("sec-"))
    throw new Error('"' + name + '" is a browser-controlled Sec- header');
  if (lower.startsWith("x-ato-") && !ATO_IDENTITY_HEADERS.has(lower))
    throw new Error(
      '"' + name + '" is reserved by Ato; use X-Ato-Account or X-Ato-Email',
    );
  return name;
}

/**
 * One app account, or a refusal.
 *
 * Accounts are persisted and then copied into an HTTP header, so the rule is
 * the header's own: printable ASCII, no space, at most 255 characters.
 */
export function validateAppAccount(value: unknown): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 255)
    throw new Error(
      "An app account must be 1–255 printable ASCII characters without spaces",
    );
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code < 0x21 || code > 0x7e)
      throw new Error(
        "An app account must be 1–255 printable ASCII characters without spaces",
      );
  }
  return value;
}

export interface IdentityHeaderNames {
  accountHeader: string;
  emailHeader: string | null;
}

export interface IdentityHeaderValues {
  account: string;
  email: string | null;
}

/**
 * Remove every header that could claim an identity, including the names this
 * Instance configured. Mutates the headers in place; app credentials are not
 * this function's business (the caller has already stripped those).
 */
export function stripIdentityHeaders(
  headers: Headers,
  extraNames: Iterable<string | null | undefined> = [],
): void {
  for (const name of COMMON_IDENTITY_HEADERS) headers.delete(name);
  for (const name of extraNames) if (name) headers.delete(name);
}

/** Printable ASCII with no space: what a header value can carry here. */
function isPrintableWithoutSpace(value: string): boolean {
  if (value.length === 0) return false;
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code < 0x21 || code > 0x7e) return false;
  }
  return true;
}

/**
 * Put the verified account (and, when the administrator configured an email
 * header and the address can travel in one, the email) on the request.
 *
 * Both configured names are deleted first: whatever the client sent under them
 * is a forgery by definition. The email is omitted rather than mangled when it
 * is not plain printable ASCII, because a partly-encoded address would be a
 * different address.
 */
export function applyIdentityHeaders(
  headers: Headers,
  names: IdentityHeaderNames,
  identity: IdentityHeaderValues,
): void {
  headers.delete(names.accountHeader);
  if (names.emailHeader) headers.delete(names.emailHeader);
  headers.set(names.accountHeader, identity.account);
  if (
    names.emailHeader &&
    identity.email !== null &&
    isPrintableWithoutSpace(identity.email)
  )
    headers.set(names.emailHeader, identity.email);
}

export type IdentityAccountPolicy = "email" | "email_local";

/**
 * The account an app sees for one person, derived from their verified address.
 *
 * email keeps the address (lowercased). email_local turns its local part into
 * a conservative account name an app can use as a username: lowercase letters,
 * digits, dot, underscore and hyphen, starting and ending with a letter or
 * digit, at most 40 characters. A taken name gets -2 ... -99; if every one is
 * taken the caller must decide what to do instead of silently reusing
 * somebody's account.
 */
export function deriveAppAccount(
  policy: IdentityAccountPolicy,
  email: string,
  isTaken: (account: string) => boolean,
): string {
  if (policy === "email") {
    const account = email.toLowerCase();
    // An address that cannot travel in a header cannot name an app account.
    validateAppAccount(account);
    return account;
  }
  const at = email.lastIndexOf("@");
  const local = at === -1 ? email : email.slice(0, at);
  const base =
    local
      .toLowerCase()
      .replace(/[^a-z0-9._-]/g, "-")
      .replace(/-+/g, "-")
      .replace(/^[^a-z0-9]+/, "")
      .replace(/[^a-z0-9]+$/, "")
      .slice(0, 40) || "user";
  if (!isTaken(base)) return base;
  for (let suffix = 2; suffix <= 99; suffix++) {
    const candidate = base + "-" + suffix;
    if (!isTaken(candidate)) return candidate;
  }
  throw new Error("No free app account can be derived from that address");
}

/**
 * An app account provisioning path, or a refusal.
 *
 * The path is where the host operator tells the Coordinator to send the
 * "make this person's account" request. It lives under the reserved /__ato/
 * namespace, which the app gateway refuses to forward a client request to, so
 * only the Coordinator itself can call it. A missing value (null) means the
 * Instance's app does not provision accounts.
 *
 * The value is kept as one normalised absolute path: no query, no fragment,
 * no empty segment, no "." or ".." and no trailing slash.
 */
export function validateProvisionPath(value: unknown): string {
  if (typeof value !== "string" || value.length === 0)
    throw new Error("A provisioning path is required");
  if (value.length > 200)
    throw new Error("A provisioning path is at most 200 characters");
  if (!value.startsWith("/__ato/"))
    throw new Error('A provisioning path must start with "/__ato/"');
  if (!/^\/__ato\/[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*$/.test(value))
    throw new Error(
      "A provisioning path may contain only path segments of letters, digits and . _ ~ -",
    );
  const segments = value.split("/").slice(2);
  if (segments.some((segment) => segment === "." || segment === ".."))
    throw new Error('A provisioning path may not contain "." or ".."');
  return value;
}

/**
 * The address domain automatic account mapping is limited to, or a refusal.
 *
 * Stored lowercased as a DNS name. It only narrows an automatic policy: a
 * person whose address is in another domain is left for the administrator to
 * link by hand, exactly as before the option existed.
 */
export function validateAutoDomain(value: unknown): string {
  if (typeof value !== "string")
    throw new Error("An automatic account domain is required");
  const domain = value.trim().toLowerCase();
  if (domain.length === 0 || domain.length > 253)
    throw new Error("An automatic account domain is 1-253 characters");
  if (
    !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(
      domain,
    )
  )
    throw new Error(
      "An automatic account domain must be a DNS name such as mail.example.com",
    );
  return domain;
}

/**
 * Whether an automatic mapping may be derived for this address.
 *
 * No configured domain admits every address the policy can derive from. A
 * configured one admits exactly its own domain (case-insensitively, and only
 * for the domain part after the single final "@"): the rest are people an
 * administrator registers by hand, the behaviour every installation has
 * without the option.
 */
export function emailMatchesAutoDomain(
  email: string,
  autoDomain: string | null,
): boolean {
  if (!autoDomain) return true;
  const at = email.lastIndexOf("@");
  if (at === -1) return false;
  return email.slice(at + 1).toLowerCase() === autoDomain.toLowerCase();
}
