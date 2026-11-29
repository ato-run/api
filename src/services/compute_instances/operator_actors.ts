/**
 * The operator badge is an activity projection, not a presence projection.
 * Keep the wire shape here so the route and its tests share the same boundary.
 */

export type OperatorClientKind = "chatgpt" | "claude" | "opencode" | "unknown";

export type OperatorActor =
  | {
      kind: "human";
      actorId: string;
      principalId: string;
      displayName?: string;
      avatarUrl?: string;
    }
  | {
      kind: "agent";
      actorId: string;
      source: "mcp";
      clientKind: OperatorClientKind;
      displayName: string;
      ownerPrincipalId?: string;
    };

export const OPERATOR_ACTIVITY_TTL_MS = 20_000;

export type McpClientInfo = {
  name?: unknown;
  title?: unknown;
  version?: unknown;
};

export type McpClientClassificationInput = {
  /** Ato-side connected-app identity, when one is available. */
  connectedAppIdentity?: string | null;
  /** MCP initialize.clientInfo, retained only long enough to classify. */
  clientInfo?: McpClientInfo | null;
  /** A weak fallback signal; never used for authorization. */
  userAgent?: string | null;
};

function classifyText(
  value: string | null | undefined,
): OperatorClientKind | null {
  const text = value?.trim().toLowerCase() ?? "";
  if (!text) return null;
  if (/\bchatgpt\b/u.test(text)) return "chatgpt";
  if (/\bclaude(?:[-_ ]code)?\b/u.test(text)) return "claude";
  if (/\bopencode\b/u.test(text)) return "opencode";
  return null;
}

/**
 * Classify an MCP client for presentation only.
 *
 * The order is deliberate: an Ato-authenticated connected identity wins over
 * client-supplied initialize metadata, which wins over transport decoration.
 * "openai" and "codex" are intentionally not treated as ChatGPT.
 */
export function classifyMcpClient(
  input: McpClientClassificationInput,
): OperatorClientKind {
  const connected = classifyText(input.connectedAppIdentity);
  if (connected) return connected;

  const info = input.clientInfo;
  const metadata = [info?.name, info?.title, info?.version]
    .filter((value): value is string => typeof value === "string")
    .join(" ");
  const fromMetadata = classifyText(metadata);
  if (fromMetadata) return fromMetadata;

  return classifyText(input.userAgent) ?? "unknown";
}

type OperatorReceiptRow = {
  instance_id: string;
  compute_id: string;
  activity_id: string;
  owner_principal_id: string;
  actor_id: string | null;
  actor_participant_id: string | null;
  actor_display_name: string | null;
  participant_principal_kind: string | null;
  participant_user_id: string | null;
  participant_display_name: string | null;
  user_name: string | null;
  user_image: string | null;
  controller_kind: string | null;
  mcp_client_kind: string | null;
  run_seq: number;
  applied_at: string;
};

function clientKindFromRow(row: OperatorReceiptRow): OperatorClientKind {
  const stored = row.mcp_client_kind;
  if (stored === "chatgpt" || stored === "claude" || stored === "opencode") {
    return stored;
  }
  return classifyMcpClient({
    connectedAppIdentity: row.controller_kind,
  });
}

function operatorFromRow(row: OperatorReceiptRow): OperatorActor | null {
  const isAgent =
    row.controller_kind != null && row.controller_kind !== "human_web";
  if (isAgent) {
    if (!row.actor_id || !row.actor_display_name) return null;
    return {
      kind: "agent",
      actorId: row.actor_id,
      source: "mcp",
      clientKind: clientKindFromRow(row),
      displayName: row.actor_display_name,
      ownerPrincipalId: row.owner_principal_id || undefined,
    };
  }

  const actorId = row.actor_id ?? row.actor_participant_id;
  const principalId =
    row.participant_principal_kind === "user"
      ? row.participant_user_id
      : row.participant_principal_kind === "guest"
        ? "guest:" +
          (row.actor_participant_id ??
            row.participant_display_name ??
            "unknown")
        : row.owner_principal_id;
  if (!actorId || !principalId) return null;
  return {
    kind: "human",
    actorId,
    principalId,
    ...(row.user_name || row.participant_display_name
      ? {
          displayName:
            row.user_name ?? row.participant_display_name ?? undefined,
        }
      : {}),
    ...(row.user_image ? { avatarUrl: row.user_image } : {}),
  };
}

export type InstanceOperatorProjection = {
  instance_id: string;
  compute_id: string;
  operators: Array<{
    actor: OperatorActor;
    last_applied_at: number;
    run_seq: number;
  }>;
};

/**
 * Return one latest successful operation per Actor for each App visible to
 * the viewer. Rejected, failed, and merely dispatched operations never enter
 * this projection because the source is the applied receipt table.
 */
export async function listInstanceOperators(
  db: D1Database,
  input: { ownerUserId: string; nowMs?: number },
): Promise<InstanceOperatorProjection[]> {
  const nowMs = input.nowMs ?? Date.now();
  const cutoff = new Date(nowMs - OPERATOR_ACTIVITY_TTL_MS).toISOString();
  const result = await db
    .prepare(
      `SELECT instance.id AS instance_id,
              instance.compute_id AS compute_id,
              activity.id AS activity_id,
              activity.owner_principal_id AS owner_principal_id,
              receipt.actor_id AS actor_id,
              receipt.actor_participant_id AS actor_participant_id,
              actor.display_name AS actor_display_name,
              participant.principal_kind AS participant_principal_kind,
              participant.user_id AS participant_user_id,
              participant.display_name AS participant_display_name,
              account.name AS user_name,
              account.image AS user_image,
              session.controller_kind AS controller_kind,
              session.mcp_client_kind AS mcp_client_kind,
              receipt.run_seq AS run_seq,
              receipt.applied_at AS applied_at
         FROM instance_activity_bindings binding
         JOIN compute_instances instance
           ON instance.id = binding.instance_id
          AND instance.status IN ('active', 'deleting')
         LEFT JOIN compute_instance_members member
           ON member.instance_id = instance.id
          AND member.user_id = ?1
         JOIN activities activity
           ON activity.id = binding.activity_id
          AND activity.status IN ('waiting', 'live')
         JOIN activity_run_operation_receipts receipt
           ON receipt.activity_run_id = binding.application_run_id
          AND receipt.result IN ('applied', 'duplicate', 'applied_after_abort_requested')
          AND receipt.applied_at >= ?2
         LEFT JOIN activity_actors actor ON actor.id = receipt.actor_id
         LEFT JOIN activity_controller_sessions session
           ON session.id = receipt.controller_session_id
         LEFT JOIN activity_participants participant
           ON participant.id = receipt.actor_participant_id
            OR (receipt.actor_participant_id IS NULL
                AND participant.actor_id = receipt.actor_id)
         LEFT JOIN user account ON account.id = participant.user_id
        WHERE member.role IN ('owner', 'editor')
           OR instance.owner_user_id = ?1
        ORDER BY receipt.applied_at DESC, receipt.run_seq DESC`,
    )
    .bind(input.ownerUserId, cutoff)
    .all<OperatorReceiptRow>();

  const perInstance = new Map<
    string,
    Map<string, InstanceOperatorProjection["operators"][number]>
  >();
  const computeIds = new Map<string, string>();
  for (const row of result.results) {
    computeIds.set(row.instance_id, row.compute_id);
    const actor = operatorFromRow(row);
    if (!actor) continue;
    const appliedAt = Date.parse(row.applied_at);
    if (!Number.isFinite(appliedAt)) continue;
    const operators = perInstance.get(row.instance_id) ?? new Map();
    const previous = operators.get(actor.actorId);
    if (
      previous &&
      (previous.last_applied_at > appliedAt ||
        (previous.last_applied_at === appliedAt &&
          previous.run_seq >= row.run_seq))
    ) {
      perInstance.set(row.instance_id, operators);
      continue;
    }
    operators.set(actor.actorId, {
      actor,
      last_applied_at: appliedAt,
      run_seq: row.run_seq,
    });
    perInstance.set(row.instance_id, operators);
  }

  return Array.from(perInstance.entries()).map(([instanceId, operators]) => ({
    instance_id: instanceId,
    compute_id: computeIds.get(instanceId)!,
    operators: Array.from(operators.values()).sort(
      (left, right) => right.last_applied_at - left.last_applied_at,
    ),
  }));
}
