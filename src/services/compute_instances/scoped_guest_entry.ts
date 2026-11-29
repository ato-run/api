/** A versioned entry used by a disposable staging guest's offline cache.
 * The caller must already have revalidated the live Instance-scoped grant.
 * Account/bearer requests and historical versions retain their existing denial. */
export function scopedGuestEntryAllowed(input: {
  environment: string | undefined;
  publicGuestAuthorized: boolean;
  requestedDigest: string;
  activeDigest: string;
  headers: Headers;
}): boolean {
  if (input.environment !== "staging" || !input.publicGuestAuthorized ||
      input.requestedDigest !== input.activeDigest || input.headers.has("authorization")) return false;
  const names = (input.headers.get("cookie") ?? "").split(";").map(item => item.trim()).filter(Boolean)
    .map(item => item.split("=", 1)[0]);
  return names.length === 1 && names[0] === "__Host-ato_app_view";
}
