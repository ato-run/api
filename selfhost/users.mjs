import { createHash, randomBytes, randomUUID } from "node:crypto";
import { hashPassword } from "better-auth/crypto";
import { z } from "zod";
import { transaction } from "./sqlite.mjs";
import { providerName } from "./auth-config.mjs";
import { validSubject } from "./trusted-proxy.mjs";

export function parseEmail(value) {
  return z.string().email().max(254).parse(value).toLowerCase();
}

/** Read one secret line from stdin; a terminal would echo and record it. */
export async function readPassword(stdin) {
  if (stdin.isTTY)
    throw new Error(
      "Pass the password through stdin from a secret file or a hidden prompt",
    );
  const chunks = [];
  let bytes = 0;
  for await (const chunk of stdin) {
    bytes += chunk.length;
    if (bytes > 1024) throw new Error("Password exceeds the input limit");
    chunks.push(chunk);
  }
  const password = Buffer.concat(chunks)
    .toString("utf8")
    .replace(/\r?\n$/, "");
  if (password.length < 12 || password.length > 128 || /[\r\n\0]/.test(password))
    throw new Error("Password must be one line of 12–128 characters");
  return hashPassword(password);
}

function findUser(db, email) {
  const user = db
    .prepare("SELECT id, name, email FROM user WHERE lower(email)=?")
    .get(email);
  if (!user) throw new Error("No user has that email address");
  return user;
}

// Signing out everywhere also ends the application sessions opened from those
// sessions (selfhost_surface_grants cascades) and any sign-in code in flight.
function revoke(db, userId, ...emails) {
  db.prepare("DELETE FROM session WHERE userId=?").run(userId);
  for (const email of emails)
    db.prepare("DELETE FROM verification WHERE identifier=?").run(
      "sign-in-otp-" + email,
    );
}

/** Give a user a new, verified address and end every session they hold. */
export function changeEmail(db, current, next) {
  transaction(db, () => {
    const user = findUser(db, current);
    if (db.prepare("SELECT 1 FROM user WHERE lower(email)=?").get(next))
      throw new Error("Another user already has that email address");
    db.prepare(
      "UPDATE user SET email=?, name=?, emailVerified=1, updatedAt=? WHERE id=?",
    ).run(next, user.name === user.email ? next : user.name, Date.now(), user.id);
    revoke(db, user.id, user.email.toLowerCase(), next);
  });
}

/** Replace a user's password and end every session they hold. */
export function changePassword(db, email, hash) {
  transaction(db, () => {
    const user = findUser(db, email);
    const changed = db
      .prepare(
        "UPDATE account SET password=?, updatedAt=? WHERE userId=? AND providerId='credential'",
      )
      .run(hash, Date.now(), user.id);
    if (!changed.changes)
      db.prepare(
        "INSERT INTO account (id,userId,accountId,providerId,password) VALUES (?,?,?,'credential',?)",
      ).run(randomUUID(), user.id, user.id, hash);
    revoke(db, user.id, user.email.toLowerCase());
  });
}

/** Remove every passkey a user registered and end every session they hold. */
export function removePasskeys(db, email) {
  return transaction(db, () => {
    const user = findUser(db, email);
    const removed = db.prepare("DELETE FROM passkey WHERE userId=?").run(user.id);
    revoke(db, user.id, user.email.toLowerCase());
    return Number(removed.changes);
  });
}

function identity(provider, subject) {
  if (!providerName.test(provider ?? ""))
    throw new Error("PROVIDER must be a short lowercase name");
  if (!validSubject(subject))
    throw new Error("SUBJECT must be the identity exactly as the proxy reports it");
}

/**
 * Let one network identity sign in as a user. The subject is whatever the
 * proxy reports and need not resemble the user's email address.
 */
export function linkIdentity(db, email, provider, subject) {
  identity(provider, subject);
  transaction(db, () => {
    const user = findUser(db, email);
    if (
      db
        .prepare("SELECT 1 FROM selfhost_identity_links WHERE provider=? AND subject=?")
        .get(provider, subject)
    )
      throw new Error("That identity is already linked to a user");
    db.prepare(
      "INSERT INTO selfhost_identity_links (provider,subject,user_id,created_at) VALUES (?,?,?,?)",
    ).run(provider, subject, user.id, Date.now());
  });
}

/** Remove a link and end the sessions that were opened through it. */
export function unlinkIdentity(db, email, provider, subject) {
  identity(provider, subject);
  transaction(db, () => {
    const user = findUser(db, email);
    const removed = db
      .prepare(
        "DELETE FROM selfhost_identity_links WHERE provider=? AND subject=? AND user_id=?",
      )
      .run(provider, subject, user.id);
    if (!removed.changes) throw new Error("That identity is not linked to that user");
    db.prepare(
      `DELETE FROM session WHERE id IN (SELECT session_id FROM selfhost_session_methods
        WHERE method='trusted_proxy' AND provider=? AND subject=?)`,
    ).run(provider, subject);
  });
}

export function listIdentities(db) {
  return db
    .prepare(
      `SELECT u.email, l.provider, l.subject FROM selfhost_identity_links l
        JOIN user u ON u.id=l.user_id ORDER BY u.email, l.provider, l.subject`,
    )
    .all()
    .map((row) => ({ ...row }));
}

export const PAIRING_SECONDS = 5 * 60;

/**
 * A one-time code that signs one user in from a browser. Only its hash is
 * stored; a new code replaces any earlier one for the same user.
 */
export function createPairingCode(db, email, now = Date.now()) {
  const code = randomBytes(32).toString("base64url");
  transaction(db, () => {
    const user = findUser(db, email);
    db.prepare(
      "DELETE FROM selfhost_pairing_codes WHERE user_id=? OR expires_at<=?",
    ).run(user.id, now);
    db.prepare(
      "INSERT INTO selfhost_pairing_codes (code_hash,user_id,expires_at) VALUES (?,?,?)",
    ).run(
      createHash("sha256").update(code).digest("hex"),
      user.id,
      now + PAIRING_SECONDS * 1000,
    );
  });
  return code;
}