import { runnerProvisionScope } from "../runner_enrollment_scope";
import type { Context } from "hono";
import type { AppEnv } from "../../bindings";
import { createDb } from "../../db";
import { bearerToken, findRunnerByToken } from "../../routes/runners";
import { runnerTokenAudienceMatches } from "../runner_tokens";
import type { RunnerDevice } from "../../db/schema";

/**
 * Who is calling a Formation route.
 *
 * Two kinds, and they are not interchangeable:
 *
 *   user     a signed-in account, or a runner that account enrolled itself
 *            (`user_managed`). It acts AS that person: it submits their jobs
 *            and builds their jobs, and nobody else's.
 *   managed  a runner the control plane placed (`ato_managed`). It is NOT a
 *            person. It builds work the control plane queued, and it may not
 *            submit anything, own anything, or read a job it is not building.
 *
 * The distinction is the whole point of this type. A single personal token
 * left on a shared builder makes that builder able to act as one human being
 * forever — which is not "managed Formation", it is somebody's account with
 * extra steps. `management_kind` and `token_audience` are server-owned and
 * already paired by `runnerTokenAudienceMatches`, so an opaque bearer can only
 * ever be one of these.
 */
/**
 * `runner` is the device row that carries the operator's drain/update state so
 * the claim gate needs no second read. It is null for a session principal and
 * for synthetic principals that have no row (source-archive test fixtures and
 * system call sites); the gate treats "no row" as "no operator signal".
 */
export type FormationPrincipal =
  | {
      kind: "user";
      userId: string;
      runnerId?: string;
      runner: RunnerDevice | null;
      boundJobId?: string;
    }
  | {
      kind: "managed";
      runnerId: string;
      runner: RunnerDevice | null;
      boundJobId?: string;
    };

export async function formationPrincipal(
  c: Context<AppEnv>,
): Promise<FormationPrincipal | null> {
  const session = c.get("user")?.id;
  if (session) return { kind: "user", userId: session, runner: null };
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return null;
  const runner = await findRunnerByToken(createDb(c.env.DB), token);
  if (!runner || runner.status === "revoked") return null;
  const provision = await runnerProvisionScope(createDb(c.env.DB), runner.id);
  // A rented app Runner is not a shared Formation builder. A dedicated GPU
  // builder is restricted to its one job, including artifact authorization.
  if (
    provision &&
    (!provision.formationJobId ||
      c.req.path.startsWith("/v1/internal/formation/source-archives"))
  )
    return null;
  const boundJobId = provision?.formationJobId ?? undefined;

  // An opaque bearer is bound to exactly one server-owned audience. A token
  // minted for a user runner must never be honoured as a managed one.
  if (!runnerTokenAudienceMatches(runner)) return null;
  // The row travels with the principal so the claim gate can honour operator
  // drain/update state without a second read, and so a SESSION principal is
  // recognisably not a runner token (its `runner` is null).
  if (runner.managementKind === "ato_managed")
    return { kind: "managed", runnerId: runner.id, runner, boundJobId };
  return {
    kind: "user",
    userId: runner.userId,
    runnerId: runner.id,
    runner,
    boundJobId,
  };
}

/** The account a principal acts as, or null for a managed worker. */
export function principalUserId(principal: FormationPrincipal): string | null {
  return principal.kind === "user" ? principal.userId : null;
}

/**
 * May this principal act on this job's attempt?
 *
 * A user may act on their own job. A managed worker may act only on an attempt
 * IT claimed — never on one another worker holds, and never on a job it has
 * not claimed at all.
 */
export function principalHoldsAttempt(
  principal: FormationPrincipal,
  job: { requestedByUserId: string; id?: string },
  attempt: { claimedByRunnerId: string | null },
): boolean {
  if (principal.boundJobId && job.id !== principal.boundJobId) return false;
  return principal.kind === "user"
    ? job.requestedByUserId === principal.userId
    : attempt.claimedByRunnerId === principal.runnerId;
}
