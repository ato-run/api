import { z } from "zod";

import { signCompactHmac, verifyCompactHmac } from "./compact_hmac";

export const SESSION_SURFACE_CONTRACT_VERSION = "1" as const;
export const WEB_SURFACE_PROFILE_V1 = "ato.web-surface.v1" as const;
export const PIXEL_STREAM_PROFILE_V1 = "ato.pixel-stream.v1" as const;
export const TERMINAL_SURFACE_PROFILE_V1 = "ato.terminal-surface.v1" as const;
export const SURFACE_ASSERTION_AUDIENCE = "ato.runner.surface-gateway" as const;
export const SURFACE_ASSERTION_HEADER = "X-Ato-Surface-Assertion" as const;

export const sessionSurfaceKindSchema = z.enum([
  "web",
  "pixel_stream",
  "terminal",
]);
export type SessionSurfaceKind = z.infer<typeof sessionSurfaceKindSchema>;

const profileSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^ato\.[a-z0-9][a-z0-9_.-]*\.v[1-9][0-9]*$/);
const transportSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z][a-z0-9_]*$/);

export const acceptedSessionSurfaceSchema = z
  .object({
    kind: sessionSurfaceKindSchema,
    profiles: z.array(profileSchema).min(1).max(8),
  })
  .strict();
export const acceptedSessionSurfacesSchema = z
  .array(acceptedSessionSurfaceSchema)
  .min(1)
  .max(8);
export type AcceptedSessionSurface = z.infer<
  typeof acceptedSessionSurfaceSchema
>;

export const supportedSessionSurfaceSchema = z
  .object({
    kind: sessionSurfaceKindSchema,
    profiles: z.array(profileSchema).min(1).max(8),
    transports: z.array(transportSchema).min(1).max(8),
  })
  .strict();
export const supportedSessionSurfacesSchema = z
  .array(supportedSessionSurfaceSchema)
  .min(1)
  .max(8);
export type SupportedSessionSurface = z.infer<
  typeof supportedSessionSurfaceSchema
>;

export const sessionSurfaceRequirementSchema = z
  .object({
    kind: sessionSurfaceKindSchema,
    profiles: z.array(profileSchema).min(1).max(8).optional(),
  })
  .strict();
export type SessionSurfaceRequirement = z.infer<
  typeof sessionSurfaceRequirementSchema
>;

const surfaceIdSchema = z
  .string()
  .min(1)
  .max(160)
  .regex(/^[A-Za-z0-9:_-]+$/);
const embedPolicySchema = z.enum([
  "sandboxed",
  "trusted_ato_capsule",
  "external_only",
]);

const webSurfaceDescriptorSchema = z
  .object({
    kind: z.literal("web"),
    profile: z.literal(WEB_SURFACE_PROFILE_V1),
    surface_id: surfaceIdSchema,
    embed_policy: embedPolicySchema,
  })
  .strict();

const pixelStreamSurfaceDescriptorSchema = z
  .object({
    kind: z.literal("pixel_stream"),
    profile: z.literal(PIXEL_STREAM_PROFILE_V1),
    surface_id: surfaceIdSchema,
    transport: z.literal("rfb_websocket"),
    viewport: z
      .object({
        width: z.number().int().positive().max(8192),
        height: z.number().int().positive().max(8192),
      })
      .strict(),
    capabilities: z
      .object({
        pointer: z.boolean(),
        keyboard: z.literal("us"),
        clipboard: z.literal(false),
        file_transfer: z.literal(false),
        audio: z.literal(false),
        accessibility: z.literal("pixel_only"),
        max_fps: z.number().int().positive().max(60),
      })
      .strict(),
  })
  .strict();

const terminalSurfaceDescriptorSchema = z
  .object({
    kind: z.literal("terminal"),
    profile: z.literal(TERMINAL_SURFACE_PROFILE_V1),
    surface_id: surfaceIdSchema,
    transport: z.literal("terminal_websocket"),
    capabilities: z
      .object({
        input: z.literal(true),
        resize: z.literal(true),
        clipboard: z.literal(false),
        file_transfer: z.literal(false),
        recording: z.literal(false),
        encoding: z.literal("utf-8"),
        // Optional physical presentation size, projected by Rust for Native D.
        cols: z.number().int().min(2).max(500).optional(),
        rows: z.number().int().min(2).max(200).optional(),
      })
      .strict(),
  })
  .strict();

export const sessionSurfaceDescriptorSchema = z
  .discriminatedUnion("kind", [
    webSurfaceDescriptorSchema,
    pixelStreamSurfaceDescriptorSchema,
    terminalSurfaceDescriptorSchema,
  ])
  .superRefine((descriptor, context) => {
    if (
      descriptor.kind === "terminal" &&
      (descriptor.capabilities.cols === undefined) !==
        (descriptor.capabilities.rows === undefined)
    )
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "Terminal presentation size requires both cols and rows",
      });
  });
export type SessionSurfaceDescriptor = z.infer<
  typeof sessionSurfaceDescriptorSchema
>;

export interface SessionSurfaceLaunchWrite {
  surfaceContractVersion: typeof SESSION_SURFACE_CONTRACT_VERSION;
  surfaceJson: string;
  /**
   * The legacy launch column is dual-written only for Web. Pixel/terminal
   * descriptors deliberately clear it so a future caller cannot accidentally
   * expose a gateway URL through the ordinary app lane.
   */
  appUrl: string | null;
}

/**
 * Build the canonical + legacy launch columns as one value so callers persist
 * them in the same INSERT/UPDATE statement. The descriptor is validated again
 * at this write boundary; access credentials are intentionally not accepted.
 */
export function buildSessionSurfaceLaunchWrite(params: {
  descriptor: SessionSurfaceDescriptor;
  legacyAppUrl: string | null | undefined;
}): SessionSurfaceLaunchWrite {
  const descriptor = sessionSurfaceDescriptorSchema.parse(params.descriptor);
  return {
    surfaceContractVersion: SESSION_SURFACE_CONTRACT_VERSION,
    surfaceJson: JSON.stringify(descriptor),
    appUrl: descriptor.kind === "web" ? (params.legacyAppUrl ?? null) : null,
  };
}

/** Physical per-Run controls, independent of the immutable Surface descriptor. */
export const surfaceOperationalControlsSchema = z
  .object({
    clipboard_paste: z.boolean(),
    framebuffer_resize: z.boolean(),
  })
  .strict();
export type SurfaceOperationalControls = z.infer<
  typeof surfaceOperationalControlsSchema
>;

export const sessionSurfaceAccessSchema = z
  .object({
    surface_controls: surfaceOperationalControlsSchema.optional(),
    connect_url: z.string().url(),
    auth_exchange_url: z.string().url().optional(),
    expires_at: z.string().datetime(),
    generation: z.number().int().nonnegative(),
  })
  .strict();
export type SessionSurfaceAccess = z.infer<typeof sessionSurfaceAccessSchema>;

export const sessionSurfaceSchema = z
  .object({
    descriptor: sessionSurfaceDescriptorSchema,
    access: sessionSurfaceAccessSchema,
  })
  .strict();
export type SessionSurface = z.infer<typeof sessionSurfaceSchema>;

export type RunnerSurfaceAdvertisement =
  | { state: "unreported"; surfaces: null }
  | { state: "empty"; surfaces: [] }
  | { state: "invalid"; surfaces: null }
  | { state: "reported"; surfaces: SupportedSessionSurface[] };

/**
 * Preserve all runner-advertisement states. NULL is a legacy runner, `[]` is a
 * typed invalid-empty document, and malformed JSON is independently fail-closed.
 */
export function parseRunnerSurfaceAdvertisement(
  raw: string | null | undefined,
): RunnerSurfaceAdvertisement {
  if (raw == null) return { state: "unreported", surfaces: null };
  try {
    const value = JSON.parse(raw) as unknown;
    // Empty is not a valid capability document (the Rust runner contract also
    // rejects it), but it remains distinguishable from both omission and a
    // malformed payload for stored-data diagnostics and typed selection errors.
    if (Array.isArray(value) && value.length === 0) {
      return { state: "empty", surfaces: [] };
    }
    const parsed = supportedSessionSurfacesSchema.safeParse(value);
    return parsed.success
      ? { state: "reported", surfaces: parsed.data }
      : { state: "invalid", surfaces: null };
  } catch {
    return { state: "invalid", surfaces: null };
  }
}

export interface SelectedSessionSurface {
  kind: SessionSurfaceKind;
  profile: string;
  transport: string;
  compatibility: "reported" | "legacy_web";
}

export type SessionSurfaceNegotiation =
  | { ok: true; selected: SelectedSessionSurface }
  | {
      ok: false;
      error:
        | "invalid_runner_surface_advertisement"
        | "empty_runner_surface_advertisement"
        | "session_surface_not_supported";
    };

function requiredTransport(kind: SessionSurfaceKind): string {
  switch (kind) {
    case "web":
      return "https";
    case "pixel_stream":
      return "rfb_websocket";
    case "terminal":
      return "terminal_websocket";
  }
}

function implementedProfile(kind: SessionSurfaceKind): string {
  switch (kind) {
    case "web":
      return WEB_SURFACE_PROFILE_V1;
    case "pixel_stream":
      return PIXEL_STREAM_PROFILE_V1;
    case "terminal":
      return TERMINAL_SURFACE_PROFILE_V1;
  }
}

/**
 * Select a surface only from the capsule requirement ∩ client acceptance ∩
 * runner advertisement. A missing capsule requirement is legacy `web`, never
 * an unconstrained wildcard. `preferredKind` only changes order inside that
 * already-safe intersection.
 */
export function negotiateSessionSurface(params: {
  requirement?: SessionSurfaceRequirement | null;
  accepted: AcceptedSessionSurface[];
  runnerAdvertisement: RunnerSurfaceAdvertisement;
  preferredKind?: SessionSurfaceKind | null;
}): SessionSurfaceNegotiation {
  const requirement = params.requirement ?? { kind: "web" as const };
  if (params.runnerAdvertisement.state === "invalid") {
    return { ok: false, error: "invalid_runner_surface_advertisement" };
  }
  if (params.runnerAdvertisement.state === "empty") {
    return { ok: false, error: "empty_runner_surface_advertisement" };
  }

  const supported: Array<
    SupportedSessionSurface & {
      compatibility: "reported" | "legacy_web";
    }
  > =
    params.runnerAdvertisement.state === "unreported"
      ? [
          {
            kind: "web",
            profiles: [WEB_SURFACE_PROFILE_V1],
            transports: ["https"],
            compatibility: "legacy_web",
          },
        ]
      : params.runnerAdvertisement.surfaces.map((surface) => ({
          ...surface,
          compatibility: "reported" as const,
        }));

  const accepted = params.accepted.filter(
    (candidate) => candidate.kind === requirement.kind,
  );
  if (params.preferredKind) {
    accepted.sort((left, right) =>
      left.kind === params.preferredKind
        ? -1
        : right.kind === params.preferredKind
          ? 1
          : 0,
    );
  }

  for (const client of accepted) {
    for (const runner of supported) {
      if (runner.kind !== client.kind) continue;
      const transport = requiredTransport(client.kind);
      if (!runner.transports.includes(transport)) continue;
      const supportedProfile = implementedProfile(client.kind);
      const profile = client.profiles.find(
        (candidate) =>
          candidate === supportedProfile &&
          runner.profiles.includes(candidate) &&
          (!requirement.profiles || requirement.profiles.includes(candidate)),
      );
      if (!profile) continue;
      return {
        ok: true,
        selected: {
          kind: client.kind,
          profile,
          transport,
          compatibility: runner.compatibility,
        },
      };
    }
  }

  return { ok: false, error: "session_surface_not_supported" };
}

export function buildSessionSurfaceDescriptor(params: {
  selected: SelectedSessionSurface;
  surfaceId: string;
  embedPolicy?: z.infer<typeof embedPolicySchema>;
}): SessionSurfaceDescriptor {
  switch (params.selected.kind) {
    case "web":
      return webSurfaceDescriptorSchema.parse({
        kind: "web",
        profile: params.selected.profile,
        surface_id: params.surfaceId,
        embed_policy: params.embedPolicy ?? "external_only",
      });
    case "pixel_stream":
      return pixelStreamSurfaceDescriptorSchema.parse({
        kind: "pixel_stream",
        profile: params.selected.profile,
        surface_id: params.surfaceId,
        transport: params.selected.transport,
        viewport: { width: 1280, height: 720 },
        capabilities: {
          pointer: true,
          keyboard: "us",
          clipboard: false,
          file_transfer: false,
          audio: false,
          accessibility: "pixel_only",
          max_fps: 30,
        },
      });
    case "terminal":
      return terminalSurfaceDescriptorSchema.parse({
        kind: "terminal",
        profile: params.selected.profile,
        surface_id: params.surfaceId,
        transport: params.selected.transport,
        capabilities: {
          input: true,
          resize: true,
          clipboard: false,
          file_transfer: false,
          recording: false,
          encoding: "utf-8",
        },
      });
  }
}

export type PersistedSurfaceRead =
  | {
      ok: true;
      descriptor: SessionSurfaceDescriptor;
      source: "surface" | "legacy_app_url";
    }
  | {
      ok: false;
      error: "invalid_session_surface" | "unsupported_session_surface";
    };

/**
 * Authoritative read rule: present surface JSON always wins. Unknown kinds and
 * malformed JSON are typed failures and may never fall back to app_url.
 */
export function readPersistedSurface(params: {
  surfaceJson: string | null | undefined;
  contractVersion: string | null | undefined;
  legacyAppUrl: string | null | undefined;
  legacyEmbedPolicy?: z.infer<typeof embedPolicySchema> | null;
  legacySurfaceId: string;
}): PersistedSurfaceRead {
  if (params.surfaceJson != null) {
    if (params.contractVersion !== SESSION_SURFACE_CONTRACT_VERSION) {
      return { ok: false, error: "unsupported_session_surface" };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(params.surfaceJson) as unknown;
    } catch {
      return { ok: false, error: "invalid_session_surface" };
    }
    if (
      parsed &&
      typeof parsed === "object" &&
      "kind" in parsed &&
      typeof (parsed as { kind?: unknown }).kind === "string" &&
      !sessionSurfaceKindSchema.safeParse((parsed as { kind: string }).kind)
        .success
    ) {
      return { ok: false, error: "unsupported_session_surface" };
    }
    if (
      parsed &&
      typeof parsed === "object" &&
      "kind" in parsed &&
      "profile" in parsed &&
      typeof (parsed as { kind?: unknown }).kind === "string" &&
      typeof (parsed as { profile?: unknown }).profile === "string"
    ) {
      const kind = sessionSurfaceKindSchema.safeParse(
        (parsed as { kind: string }).kind,
      );
      if (
        kind.success &&
        (parsed as { profile: string }).profile !==
          implementedProfile(kind.data)
      ) {
        return { ok: false, error: "unsupported_session_surface" };
      }
    }
    const descriptor = sessionSurfaceDescriptorSchema.safeParse(parsed);
    return descriptor.success
      ? { ok: true, descriptor: descriptor.data, source: "surface" }
      : { ok: false, error: "invalid_session_surface" };
  }

  if (!params.legacyAppUrl) {
    return { ok: false, error: "invalid_session_surface" };
  }
  return {
    ok: true,
    source: "legacy_app_url",
    descriptor: {
      kind: "web",
      profile: WEB_SURFACE_PROFILE_V1,
      surface_id: params.legacySurfaceId,
      embed_policy: params.legacyEmbedPolicy ?? "external_only",
    },
  };
}

export type StoredSurfaceRequirementRead =
  | {
      ok: true;
      requirement: SessionSurfaceRequirement;
      source: "stored" | "legacy_web";
    }
  | {
      ok: false;
      error: "invalid_surface_requirement" | "unsupported_surface_requirement";
    };

/**
 * Snapshot metadata is trusted build output. Missing metadata is a legacy Web
 * capsule; present-but-malformed or unknown metadata fails closed.
 */
export function readStoredSurfaceRequirement(
  raw: string | null | undefined,
): StoredSurfaceRequirementRead {
  if (raw == null) {
    return { ok: true, requirement: { kind: "web" }, source: "legacy_web" };
  }
  let value: unknown;
  try {
    value = JSON.parse(raw) as unknown;
  } catch {
    return { ok: false, error: "invalid_surface_requirement" };
  }
  if (
    value &&
    typeof value === "object" &&
    "kind" in value &&
    typeof (value as { kind?: unknown }).kind === "string" &&
    !sessionSurfaceKindSchema.safeParse((value as { kind: string }).kind)
      .success
  ) {
    return { ok: false, error: "unsupported_surface_requirement" };
  }
  const parsed = sessionSurfaceRequirementSchema.safeParse(value);
  return parsed.success
    ? { ok: true, requirement: parsed.data, source: "stored" }
    : { ok: false, error: "invalid_surface_requirement" };
}

function normalizedSessionHost(rawHost: string): string {
  const host = rawHost.trim().toLowerCase().replace(/\.$/, "");
  if (
    !host ||
    host.includes("/") ||
    host.includes(":") ||
    host === "localhost" ||
    host === "0.0.0.0" ||
    host.startsWith("127.")
  ) {
    throw new Error("invalid_session_surface_host");
  }
  return host;
}

export function buildSessionSurfaceAccessUrls(sessionHost: string): {
  connectUrl: string;
  authExchangeUrl: string;
} {
  const host = normalizedSessionHost(sessionHost);
  return {
    connectUrl: `wss://${host}/__ato/surface`,
    authExchangeUrl: `https://${host}/__ato/surface/access`,
  };
}

export interface SurfaceAccessGrant {
  principal: { kind: "user" | "guest"; id: string };
  session_id: string;
  surface_id: string;
  connect_url: string;
  auth_exchange_url: string;
  expires_at: string;
  generation: number;
}

export function buildAuthenticatedSurfaceAccessGrant(params: {
  principalId: string;
  sessionId: string;
  surfaceId: string;
  sessionHost: string;
  expiresAt: string;
  generation?: number;
}): SurfaceAccessGrant {
  const urls = buildSessionSurfaceAccessUrls(params.sessionHost);
  const expiresAt = z.string().datetime().parse(params.expiresAt);
  return {
    principal: { kind: "user", id: params.principalId },
    session_id: params.sessionId,
    surface_id: params.surfaceId,
    connect_url: urls.connectUrl,
    auth_exchange_url: urls.authExchangeUrl,
    expires_at: expiresAt,
    generation: params.generation ?? 1,
  };
}

export const surfaceExecutionScopeSchema = z
  .object({
    run_id: z.string().min(1).max(200),
    lease_id: z.string().min(1).max(200),
    runner_id: z.string().min(1).max(200),
  })
  .strict();
export type SurfaceExecutionScope = z.infer<typeof surfaceExecutionScopeSchema>;

export const surfaceAssertionClaimsSchema = z
  .object({
    aud: z.literal(SURFACE_ASSERTION_AUDIENCE),
    execution: surfaceExecutionScopeSchema.optional(),
    // Adapter input permissions; omission grants neither operation. Physical
    // support and an explicit authorized exchange are separate requirements.
    clipboard_paste: z.boolean().optional(),
    framebuffer_resize: z.boolean().optional(),
    session_id: z.string().min(1).max(160),
    surface_id: surfaceIdSchema,
    principal: z
      .object({
        kind: z.enum(["user", "guest"]),
        id: z.string().min(1).max(160),
      })
      .strict(),
    exp: z.number().int().positive(),
    jti: z.string().min(1).max(160),
    kid: z.string().min(1).max(160),
  })
  .strict()
  .superRefine((claims, context) => {
    if (
      (claims.clipboard_paste === true || claims.framebuffer_resize === true) &&
      (claims.principal.kind !== "user" || !claims.execution)
    ) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message:
          "Native interaction permission requires a User and execution scope",
      });
    }
  });
export type SurfaceAssertionClaims = z.infer<
  typeof surfaceAssertionClaimsSchema
>;

export interface SurfaceAssertionSigner {
  sign(claims: SurfaceAssertionClaims): Promise<string>;
}

export interface SurfaceAssertionValidator {
  validate(params: {
    token: string;
    expected: {
      session_id: string;
      surface_id: string;
      execution?: SurfaceExecutionScope;
      principal: { kind: "user" | "guest"; id: string };
    };
    nowSeconds: number;
  }): Promise<SurfaceAssertionValidation>;
}

export function hmacSurfaceAssertionSigner(params: {
  secret: string;
}): SurfaceAssertionSigner {
  return {
    sign: async (claims) => {
      surfaceAssertionClaimsSchema.parse(claims);
      // Validate without rewriting the original payload or legacy wire bytes.
      return signCompactHmac(params.secret, claims);
    },
  };
}

export function hmacSurfaceAssertionValidator(params: {
  secret: string;
}): SurfaceAssertionValidator {
  return {
    validate: (input) =>
      validateSurfaceAssertion({ secret: params.secret, ...input }),
  };
}

export type SurfaceAssertionValidation =
  | { ok: true; claims: SurfaceAssertionClaims }
  | {
      ok: false;
      reason:
        | "invalid_format"
        | "invalid_signature"
        | "invalid_payload"
        | "expired"
        | "scope_mismatch";
    };

export async function validateSurfaceAssertion(params: {
  secret: string;
  token: string;
  expected: {
    session_id: string;
    surface_id: string;
    execution?: SurfaceExecutionScope;
    principal: { kind: "user" | "guest"; id: string };
  };
  nowSeconds: number;
}): Promise<SurfaceAssertionValidation> {
  const verified = await verifyCompactHmac(params.secret, params.token);
  if (!verified.ok) return verified;
  const parsed = surfaceAssertionClaimsSchema.safeParse(verified.payload);
  if (!parsed.success) return { ok: false, reason: "invalid_payload" };
  if (parsed.data.exp <= params.nowSeconds) {
    return { ok: false, reason: "expired" };
  }
  if (
    parsed.data.session_id !== params.expected.session_id ||
    parsed.data.surface_id !== params.expected.surface_id ||
    parsed.data.principal.kind !== params.expected.principal.kind ||
    parsed.data.principal.id !== params.expected.principal.id ||
    parsed.data.execution?.run_id !== params.expected.execution?.run_id ||
    parsed.data.execution?.lease_id !== params.expected.execution?.lease_id ||
    parsed.data.execution?.runner_id !== params.expected.execution?.runner_id
  ) {
    return { ok: false, reason: "scope_mismatch" };
  }
  return { ok: true, claims: parsed.data };
}
