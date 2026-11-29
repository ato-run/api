export type BillingPayer = "viewer" | "publisher" | "platform";

export type BillingOffer =
  | { kind: "free"; payer: BillingPayer }
  | {
      kind: "included";
      payer: BillingPayer;
      session_seconds: number;
    }
  | {
      kind: "flat_session";
      payer: BillingPayer;
      amount_cents: number;
      currency: string;
      session_seconds: number;
    };

export type ExecutionProvider =
  | { kind: "browser" }
  | { kind: "personal_runner" }
  | { kind: "managed_cloud" };

/**
 * Billing is a policy projection over a chosen provider, never an execution
 * class. Keeping this switch here prevents callers from deriving price from a
 * badge (Cloud/GPU) or evaluator (browser/runner).
 */
export function resolveBillingOffer(provider: ExecutionProvider): BillingOffer {
  switch (provider.kind) {
    case "browser":
    case "personal_runner":
      return { kind: "free", payer: "viewer" };
    case "managed_cloud":
      return {
        kind: "included",
        payer: "viewer",
        session_seconds: 60 * 60,
      };
  }
}
