/**
 * Boolean environment flags.
 *
 * Wrangler env vars are strings, and a flag written `"1"`, `"true"`, `"yes"`
 * or `"on"` all mean the same thing to whoever set it. Parsing that in each
 * feature's own module produced two identical private copies; this is the one
 * they now share, so a flag can never mean different things to two features.
 *
 * Anything else — including `"0"`, `"false"` and an unset var — is OFF. A
 * feature gated on a flag must be inert until the flag is deliberately turned
 * on, so an unparseable value fails closed.
 */
export function envFlagOn(raw: string | undefined): boolean {
  switch ((raw ?? "").trim().toLowerCase()) {
    case "1":
    case "true":
    case "yes":
    case "on":
      return true;
    default:
      return false;
  }
}
