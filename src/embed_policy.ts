/**
 * Embed policy — decides whether a running capsule's app may be embedded in an
 * `<iframe>` inside the PWA (`ato.run`), and how strongly it is sandboxed.
 *
 * Two ORTHOGONAL concerns, deliberately kept separate:
 *   • `frame-ancestors` (a response header on the app-proxy) controls WHO may
 *     frame the app. Both `trusted_unsandboxed` and `sandboxed` allow the PWA;
 *     only `external_only` denies all framing.
 *   • the iframe `sandbox` attribute (a PWA-side rendering decision, NOT a
 *     header) controls what the framed document may do. The PWA reads
 *     `embed_policy` from the run/launch payload to choose it.
 *
 * The trust gate is computed ONCE at binding-creation time and persisted on the
 * binding (point-in-time, matching the immutable verified-artifact philosophy),
 * so the per-request proxy hot path never re-resolves the capsule.
 *
 * v1 verification reuses the existing `capsules.trustBadge` signal — it is a
 * pragmatic proxy, NOT real attestation. Removing `sandbox` for verified apps is
 * gated behind `MANAGED_CLOUD_TRUSTED_EMBED_ENABLED` (default off); with the flag
 * off, verified Ato-controlled sessions DOWNGRADE to `sandboxed` (still
 * embeddable) — only the sandbox-off behavior is gated, not the whole console.
 */

import type { AppEnv } from "./bindings";
import type { createDb } from "./db";
import type { capsules } from "./db/schema";
import { resolveCapsuleRef } from "./services/capsule_ref";
import { isCapsulePubliclyRunnable } from "./services/capsule_visibility";

/** Base host under which app-proxy session subdomains live (mirrors
 *  `APP_PROXY_DEFAULT_BASE_HOST`; redeclared to avoid a circular import). */
const DEFAULT_APP_PROXY_BASE_HOST = "app.ato.run";

export type EmbedPolicy = "trusted_unsandboxed" | "sandboxed" | "external_only";

/** A binding always fronts an Ato-controlled origin, so it is never
 *  `external_only` — only the verified/unverified split applies here. */
export type BindingEmbedPolicy = "trusted_unsandboxed" | "sandboxed";

type CapsuleRow = typeof capsules.$inferSelect;

/**
 * Ato-verified gate (MVP). A capsule is treated as verified-for-embed when it
 * carries an Ato trust badge AND is publicly listed. This is intentionally
 * conservative: anything else (incl. an unresolvable/GitHub-only ref) is not
 * verified and therefore sandboxed.
 */
export function isCapsuleAtoVerified(capsule: CapsuleRow): boolean {
  const badge = (capsule.trustBadge || "").trim();
  const verified = badge === "verified" || badge === "verified_plus_domain";
  return (
    verified &&
    isCapsulePubliclyRunnable({
      visibility: capsule.visibility,
      moderationStatus: capsule.moderationStatus,
    })
  );
}

/** Whether the trusted-unsandboxed path is enabled (default off). */
export function trustedEmbedEnabled(env: AppEnv["Bindings"]): boolean {
  return (
    (env.MANAGED_CLOUD_TRUSTED_EMBED_ENABLED || "").trim().toLowerCase() ===
    "true"
  );
}

/**
 * Compute the embed policy to PERSIST on a new app-proxy binding. The binding
 * always fronts the Ato-controlled proxy origin, so the result is either
 * `trusted_unsandboxed` (verified capsule AND flag on) or `sandboxed`. An
 * unresolvable ref fails closed to `sandboxed`.
 */
export async function computeBindingEmbedPolicy(args: {
  db: ReturnType<typeof createDb>;
  env: AppEnv["Bindings"];
  capsuleRef: string | null | undefined;
}): Promise<BindingEmbedPolicy> {
  if (!trustedEmbedEnabled(args.env)) return "sandboxed";
  const ref = (args.capsuleRef || "").trim();
  if (!ref) return "sandboxed";
  const resolved = await resolveCapsuleRef({ db: args.db, idOrRef: ref }).catch(
    () => null,
  );
  if (!resolved || !resolved.ok) return "sandboxed";
  return isCapsuleAtoVerified(resolved.capsule)
    ? "trusted_unsandboxed"
    : "sandboxed";
}

/**
 * Default parent origins permitted to frame an embeddable app — the PWA shell
 * hosts that own the `/a/<slug>` embedded preview player. `ato.run` is
 * production and `stg-app.ato.run` is staging; the `app.ato.run` shell host
 * that used to sit here was retired, and its entry was dropped with it. Note
 * this is the FRAMING shell, not the framed app: `<session>.app.ato.run` is
 * still the app-proxy execution origin and is unaffected.
 */
const DEFAULT_FRAME_ANCESTOR_ORIGINS = [
  "https://ato.run",
  "https://stg-app.ato.run",
];

/**
 * Parent origins the app proxy permits to frame an embeddable session. Sourced
 * from `APP_PROXY_FRAME_ANCESTORS` (space/comma separated) when set, else the
 * production + staging PWA origins.
 */
export function frameAncestorOrigins(env: AppEnv["Bindings"]): string[] {
  const raw = (env.APP_PROXY_FRAME_ANCESTORS || "").trim();
  if (!raw) return DEFAULT_FRAME_ANCESTOR_ORIGINS;
  const origins = raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return origins.length ? origins : DEFAULT_FRAME_ANCESTOR_ORIGINS;
}

/** Display permission only. Never pass this list to a Bridge or an Origin gate. */
export function responseFrameAncestorOrigins(
  env: AppEnv["Bindings"],
  _accessMode: string,
): string[] {
  return frameAncestorOrigins(env);
}

/**
 * Rebuild a `Content-Security-Policy` value so its `frame-ancestors` directive
 * is exactly `frameAncestors`, preserving any OTHER directives the upstream app
 * declared. CSP framing is the AND of every policy's `frame-ancestors`, so we
 * must REPLACE the upstream directive in place — appending a second CSP header
 * would leave an upstream `frame-ancestors 'none'` still blocking the frame.
 *
 * A CSP header may carry multiple comma-separated policies; each is handled.
 */
export function normalizeCspFrameAncestors(
  upstreamCsp: string | null | undefined,
  frameAncestors: string,
): string {
  const directive = `frame-ancestors ${frameAncestors}`;
  const policies = (upstreamCsp || "")
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);

  if (!policies.length) return directive;

  return policies
    .map((policy) => {
      const kept = policy
        .split(";")
        .map((d) => d.trim())
        .filter(Boolean)
        .filter((d) => !/^frame-ancestors\b/i.test(d));
      kept.push(directive);
      return kept.join("; ");
    })
    .join(", ");
}

/**
 * Apply the framing headers for `policy` onto an upstream response's `headers`
 * (mutated in place). `external_only` denies all framing; otherwise the PWA
 * origins are permitted and `X-Frame-Options` (which cannot express an
 * allow-list) is removed so it can't override the CSP.
 */
export function applyEmbedFramingHeaders(
  headers: Headers,
  policy: EmbedPolicy,
  parentOrigins: string[],
): void {
  if (policy === "external_only") {
    headers.set(
      "content-security-policy",
      normalizeCspFrameAncestors(
        headers.get("content-security-policy"),
        "'none'",
      ),
    );
    headers.set("x-frame-options", "DENY");
    return;
  }
  const frameAncestors = ["'self'", ...parentOrigins].join(" ");
  headers.set(
    "content-security-policy",
    normalizeCspFrameAncestors(
      headers.get("content-security-policy"),
      frameAncestors,
    ),
  );
  // X-Frame-Options can only say DENY/SAMEORIGIN; either would block the PWA
  // frame. Drop it and let the allow-listed frame-ancestors govern.
  headers.delete("x-frame-options");
}

/**
 * Classify the embed policy to REPORT in a run/launch payload, given the public
 * `app_url` the client will open. A managed-cloud proxy URL under the app-proxy
 * base host carries the persisted binding policy; anything else (a raw Fly
 * origin, a Connected Runner `ready_url`, etc.) is `external_only` — Ato does
 * not control its headers, so it can only be opened in a new tab.
 */
export function classifyPayloadEmbedPolicy(args: {
  appUrl: string | null | undefined;
  bindingPolicy: BindingEmbedPolicy | null | undefined;
  baseHost?: string | null;
}): EmbedPolicy {
  const base = (args.baseHost || DEFAULT_APP_PROXY_BASE_HOST)
    .trim()
    .toLowerCase();
  if (!args.appUrl) return "external_only";
  let host: string;
  try {
    host = new URL(args.appUrl).hostname.toLowerCase();
  } catch {
    return "external_only";
  }
  // App-proxy sessions are STRICT single-label subdomains (`<slug>.<base>`),
  // mirroring `matchAppProxyHost`. The bare base host (`app.ato.run`) carries no
  // session and any multi-label host is not one either — both → external_only.
  const suffix = `.${base}`;
  const label = host.endsWith(suffix)
    ? host.slice(0, host.length - suffix.length)
    : "";
  const underBase = Boolean(label) && !label.includes(".");
  if (!underBase) return "external_only";
  return args.bindingPolicy ?? "sandboxed";
}

/**
 * Does one `frame-ancestors` source expression admit `parent`?
 *
 * Only the grammar framing can admit is interpreted. A source this cannot
 * understand is NOT a grant: forwarding a document the browser then refuses to
 * show would leave a frame blank instead of telling its parent why.
 */
function frameAncestorSourceAllows(
  source: string,
  parent: URL,
  documentOrigin: string,
): boolean {
  const token = source.toLowerCase();
  if (!token) return false;
  if (token === "*") return true;
  if (token === "'none'") return false;
  // 'self' is the framed document's own origin, never the management origin.
  if (token === "'self'") return parent.origin === documentOrigin;
  const schemeSource = /^([a-z][a-z0-9+.-]*):$/.exec(token);
  if (schemeSource) {
    const scheme = schemeSource[1];
    if (scheme === parent.protocol.slice(0, -1)) return true;
    // CSP upgrades an unencrypted scheme source to https.
    return scheme === "http" && parent.protocol === "https:";
  }
  // host-source: `[scheme://]host[:port]`. frame-ancestors admits an origin,
  // not a path, so no path part is interpreted.
  const hostSource =
    /^(?:([a-z][a-z0-9+.-]*):\/\/)?([^/:]+)(?::(\*|\d+))?$/.exec(token);
  if (!hostSource) return false;
  const [, scheme, host, port] = hostSource;
  if (scheme && scheme !== parent.protocol.slice(0, -1)) return false;
  const hostMatches =
    host === "*"
      ? true
      : host.startsWith("*.")
        ? parent.hostname.endsWith(host.slice(1))
        : parent.hostname === host;
  if (!hostMatches) return false;
  if (port === "*") return true;
  const defaultPort =
    parent.protocol === "https:" ? "443" : parent.protocol === "http:" ? "80" : "";
  return port === undefined
    ? parent.port === ""
    : port === (parent.port || defaultPort);
}

/** The sources of one policy's `frame-ancestors` directive, or null when absent. */
function frameAncestorsSources(policy: string): string[] | null {
  for (const directive of policy.split(";")) {
    const parts = directive.trim().split(/\s+/).filter(Boolean);
    if ((parts[0] ?? "").toLowerCase() === "frame-ancestors")
      return parts.slice(1);
  }
  return null;
}

/**
 * Whether a CSP value permits `parentOrigin` to frame a document served from
 * `documentOrigin`.
 *
 * Framing is the AND of every policy that declares `frame-ancestors`: a policy
 * without the directive restricts nothing, and any one source that matches is
 * enough for the policy it appears in. This is the read side of
 * `normalizeCspFrameAncestors`; it never rewrites a header.
 */
export function cspAllowsFramingFrom(
  csp: string | null | undefined,
  parentOrigin: string,
  documentOrigin: string,
): boolean {
  const policies = (csp || "")
    .split(",")
    .map((policy) => policy.trim())
    .filter(Boolean);
  let parent: URL;
  try {
    parent = new URL(parentOrigin);
  } catch {
    // An origin this cannot read is never admitted.
    return false;
  }
  for (const policy of policies) {
    const sources = frameAncestorsSources(policy);
    if (sources === null) continue;
    if (
      !sources.some((source) =>
        frameAncestorSourceAllows(source, parent, documentOrigin),
      )
    )
      return false;
  }
  return true;
}

/**
 * Whether an App's own response forbids `parentOrigin` from framing it.
 *
 * Any `X-Frame-Options` counts: the header can only say DENY or SAMEORIGIN,
 * never an allow-list, so its presence is a refusal by the management origin's
 * standards. A CSP `frame-ancestors` that does not admit the origin is the
 * other refusal. The gateway answers with its own page instead of forwarding a
 * body the browser would not show.
 */
export function responseForbidsFraming(
  headers: Headers,
  parentOrigin: string,
  documentOrigin: string,
): boolean {
  if (headers.has("x-frame-options")) return true;
  return !cspAllowsFramingFrom(
    headers.get("content-security-policy"),
    parentOrigin,
    documentOrigin,
  );
}
