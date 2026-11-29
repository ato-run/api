/**
 * The host's identity delivery, per Instance, resolved on every app request.
 *
 * The administrator turns delivery on for one Instance, chooses the header
 * names, and either links the people who may use it or lets Ato derive an
 * account from their verified address. This module owns the database side of
 * that decision; the pure rules live in src/core/app_identity.ts and the
 * gateway only wires the two together.
 *
 * Nothing here caches: an unlink, a changed header name or an ended session
 * takes effect on the next request, which is what revocation has to mean.
 */
import {
  DEFAULT_ACCOUNT_HEADER,
  DEFAULT_EMAIL_HEADER,
  deriveAppAccount,
  emailMatchesAutoDomain,
  type IdentityAccountPolicy,
} from "../src/core/app_identity";

export type AppIdentityMode = "none" | "headers";
export type AppAutoAccount = "none" | "email" | "email_local";

export interface AppIdentityConfig {
  mode: AppIdentityMode;
  accountHeader: string;
  emailHeader: string | null;
  autoAccount: AppAutoAccount;
  /**
   * Where the app expects the Coordinator's "create this person's account"
   * request, or null when it provisions nobody. Only the Coordinator may call
   * it: the path is under /__ato/, which the app gateway refuses to forward.
   */
  provisionPath: string | null;
  /** The one address domain automatic mapping applies to, or null for any. */
  autoDomain: string | null;
}

/** What an Instance has with no row: delivery off, the default names. */
export const DEFAULT_APP_IDENTITY: AppIdentityConfig = {
  mode: "none",
  accountHeader: DEFAULT_ACCOUNT_HEADER,
  emailHeader: DEFAULT_EMAIL_HEADER,
  autoAccount: "none",
  provisionPath: null,
  autoDomain: null,
};

interface AppIdentityRow {
  mode: string;
  account_header: string;
  email_header: string | null;
  auto_account: string;
  provision_path: string | null;
  auto_domain: string | null;
}

const AUTO_ACCOUNT_POLICIES: readonly AppAutoAccount[] = [
  "none",
  "email",
  "email_local",
];

/** The Instance's delivery settings, or the defaults when it has no row. */
export async function readAppIdentityConfig(
  db: D1Database,
  instanceId: string,
): Promise<AppIdentityConfig> {
  const row = await db
    .prepare(
      "SELECT mode, account_header, email_header, auto_account, provision_path, auto_domain FROM selfhost_app_identity WHERE instance_id=?",
    )
    .bind(instanceId)
    .first<AppIdentityRow>();
  if (!row) return DEFAULT_APP_IDENTITY;
  return {
    mode: row.mode === "headers" ? "headers" : "none",
    accountHeader: row.account_header || DEFAULT_ACCOUNT_HEADER,
    emailHeader: row.email_header,
    autoAccount: AUTO_ACCOUNT_POLICIES.includes(row.auto_account as AppAutoAccount)
      ? (row.auto_account as AppAutoAccount)
      : "none",
    // An existing installation gains the columns empty; a path that does not
    // look like the reserved namespace is treated as "not configured" rather
    // than dialled somewhere unexpected.
    provisionPath:
      typeof row.provision_path === "string" &&
      row.provision_path.startsWith("/__ato/")
        ? row.provision_path
        : null,
    autoDomain:
      typeof row.auto_domain === "string" && row.auto_domain
        ? row.auto_domain.toLowerCase()
        : null,
  };
}

export interface ResolvedAppAccount {
  account: string;
  email: string;
}

/**
 * The app account this viewer holds on this Instance, or null when the app
 * should show its own login screen.
 *
 * A link is authoritative — an administrator's link and an earlier automatic
 * one alike. Only a viewer with no link gets an automatic one, and only when
 * the administrator allowed that. A failure to derive or store the automatic
 * link is thrown rather than silently forwarded as "no identity", so the
 * gateway can log it and keep the app unusable for that person instead of
 * pretending they are signed in as somebody else.
 */
export async function resolveAppAccount(
  db: D1Database,
  input: {
    instanceId: string;
    userId: string;
    email: string;
    config: AppIdentityConfig;
  },
): Promise<ResolvedAppAccount | null> {
  const linked = await db
    .prepare(
      "SELECT account FROM selfhost_app_accounts WHERE instance_id=? AND user_id=?",
    )
    .bind(input.instanceId, input.userId)
    .first<{ account: string }>();
  if (linked) return { account: linked.account, email: input.email };
  if (input.config.autoAccount === "none") return null;
  const derived = await autoLinkAppAccount(db, input);
  return derived === null ? null : { account: derived, email: input.email };
}

/** Two writers can both decide to link one person; the second re-derives once. */
function isUniqueViolation(error: unknown): boolean {
  return /UNIQUE constraint failed/i.test(
    error instanceof Error ? error.message : String(error),
  );
}

async function autoLinkAppAccount(
  db: D1Database,
  input: {
    instanceId: string;
    userId: string;
    email: string;
    config: AppIdentityConfig;
  },
): Promise<string | null> {
  // An administrator may narrow the automatic policy to one address domain:
  // everybody else is linked by hand, exactly as before the option existed.
  if (!emailMatchesAutoDomain(input.email, input.config.autoDomain)) return null;
  const policy = input.config.autoAccount as IdentityAccountPolicy;
  for (let attempt = 0; attempt < 2; attempt++) {
    const taken = new Set(
      (
        await db
          .prepare(
            "SELECT account FROM selfhost_app_accounts WHERE instance_id=?",
          )
          .bind(input.instanceId)
          .all<{ account: string }>()
      ).results.map((row) => row.account),
    );
    const account = deriveAppAccount(policy, input.email, (name) =>
      taken.has(name),
    );
    try {
      await db
        .prepare(
          "INSERT INTO selfhost_app_accounts(instance_id,user_id,account,source,created_at) VALUES (?,?,?,'auto',?)",
        )
        .bind(input.instanceId, input.userId, account, Date.now())
        .run();
      return account;
    } catch (error) {
      if (attempt === 1 || !isUniqueViolation(error)) throw error;
    }
  }
  throw new Error("The app account could not be linked");
}
