/**
 * Describing an App's current software, and handing back its source.
 *
 * Two questions with deliberately different answers:
 *
 *   "what is this App running?"   a DESCRIPTION. Safe to poll, safe to render,
 *                                 carries no capability. Every screen that
 *                                 shows "Current: GitHub · abc1234" asks this.
 *
 *   "give me the code"            a CAPABILITY. Minted only on an explicit
 *                                 user action, scoped to one object and one
 *                                 method, expiring in minutes.
 *
 * Keeping them apart is the whole security shape of this feature. If the
 * description carried the URL, then every render of the Code panel would mint
 * a bearer credential nobody asked for, and it would sit in whatever cached
 * the response. So {@link describeCurrentSoftware} never returns an object key,
 * an upload id, or a URL — not even for the owner.
 *
 * Both answers come from {@link resolveCurrentSchemaSource}, which resolves the
 * schema the instance ACTUALLY adopted and refuses to guess. This module adds
 * no lineage logic of its own; it only decides what a given viewer may see and
 * be handed.
 */
import type { Database } from "../../db";
import {
  authorizeArchiveDownload,
  type ArchiveTransportConfig,
} from "../submission_wizard/archive_transport";
import {
  resolveCurrentSchemaSource,
  SOURCE_EXPORT_UNAVAILABLE,
  type ResolveCurrentSchemaSourceResult,
  type SourceNotPermittedReason,
  type SourceUnavailableReason,
} from "./resolve";

export { SOURCE_EXPORT_UNAVAILABLE };

/** The single code reported when a viewer may not take an App's source. */
export const SOURCE_EXPORT_FORBIDDEN = "source_export_forbidden" as const;

/**
 * How an App's current code may be replaced.
 *
 * `github` appears only for a GitHub-pinned source, because updating from a
 * repository is a GitHub-specific flow (PR F). A Codeberg-pinned App is
 * described honestly as Codeberg but offers only the two transport-shaped
 * modes, rather than being offered an update path that does not exist for it.
 */
export type SourceUpdateMode = "folder" | "archive" | "github";

export type SoftwareSourceKind =
  | "local_upload"
  | "github_pinned"
  | "codeberg_pinned"
  /** The source could not be established, or is not this viewer's to see. */
  | "unknown";

export interface SoftwareSourceDescription {
  kind: SoftwareSourceKind;
  exportable: boolean;
  update_modes: SourceUpdateMode[];
  label: string;
  /** `owner/name`, for a repository-backed source only. */
  repository?: string;
  /** The pinned commit, for a repository-backed source only. */
  commit?: string;
}

export interface CurrentSoftwareDescription {
  schema_id: string;
  source: SoftwareSourceDescription;
}

/**
 * A source whose provenance is withheld.
 *
 * Used for BOTH "no recorded source" and "not yours to take", on purpose. A
 * fork of somebody's private App must not learn its origin repository from a
 * refusal — and an editor has no need for the owner's repository either. The
 * viewer still gets `schema_id`, because they can already see the App.
 */
const OPAQUE_SOURCE: SoftwareSourceDescription = {
  kind: "unknown",
  exportable: false,
  update_modes: [],
  label: "Not available",
};

/** `https://github.com/ato-run/example` → `ato-run/example`. */
function repositorySlug(canonicalRepository: string): string | undefined {
  try {
    const path = new URL(canonicalRepository).pathname.replace(/^\/+|\/+$/g, "");
    return path.length > 0 ? path : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Describe a resolved source.
 *
 * `exportable` is true here because this is only reached for a viewer the
 * resolver already permitted — the permission decision is upstream, not a
 * second opinion formed here.
 */
function describeResolved(
  resolved: Extract<ResolveCurrentSchemaSourceResult, { outcome: "resolved" }>,
): SoftwareSourceDescription {
  const { provider, canonicalRepository, resolvedCommitSha } = resolved.identity;

  if (provider === "local_archive") {
    return {
      kind: "local_upload",
      exportable: true,
      update_modes: ["folder", "archive"],
      label: "Uploaded code",
    };
  }

  const slug = repositorySlug(canonicalRepository);
  const isGithub = provider === "github";
  return {
    kind: isGithub ? "github_pinned" : "codeberg_pinned",
    exportable: true,
    update_modes: isGithub
      ? ["folder", "archive", "github"]
      : ["folder", "archive"],
    label: slug ?? (isGithub ? "GitHub" : "Codeberg"),
    ...(slug ? { repository: slug } : {}),
    commit: resolvedCommitSha,
  };
}

export type DescribeCurrentSoftwareResult =
  | { outcome: "described"; software: CurrentSoftwareDescription }
  /** The instance's own schema pointer could not be read at all. */
  | { outcome: "unavailable"; reason: SourceUnavailableReason };

/**
 * What is this App running right now?
 *
 * Answers for every viewer who may USE the App, including an editor — they are
 * looking at a real App and deserve to know it has code, just not whose or
 * where. Only a break so early that even the schema id is unknown produces
 * `unavailable`; everything else degrades to an opaque source description so
 * the screen can still render the App.
 */
export async function describeCurrentSoftware(
  db: Database,
  input: { instanceId: string; viewerUserId: string; schemaId: string },
): Promise<DescribeCurrentSoftwareResult> {
  const resolved = await resolveCurrentSchemaSource(db, {
    instanceId: input.instanceId,
    viewerUserId: input.viewerUserId,
  });

  if (resolved.outcome === "resolved") {
    return {
      outcome: "described",
      software: {
        schema_id: resolved.schemaId,
        source: describeResolved(resolved),
      },
    };
  }

  // The caller already read the instance to get here, so the schema id is
  // known even when its lineage is not. Reporting it lets the Code panel say
  // "Current: <unknown source>" instead of failing to render the App at all.
  if (
    resolved.outcome === "unavailable" &&
    (resolved.reason === "instance_not_found" ||
      resolved.reason === "schema_not_found")
  ) {
    return { outcome: "unavailable", reason: resolved.reason };
  }

  return {
    outcome: "described",
    software: {
      schema_id:
        resolved.outcome === "not_permitted" ? resolved.schemaId : input.schemaId,
      source: OPAQUE_SOURCE,
    },
  };
}

export interface SourceExportAuthorization {
  download_url: string;
  filename: string;
  source_closure_ref: string;
  expires_at: string;
}

export type AuthorizeSourceExportResult =
  | { outcome: "authorized"; export: SourceExportAuthorization }
  | { outcome: "forbidden"; reason: SourceNotPermittedReason }
  | { outcome: "unavailable"; reason: SourceUnavailableReason | "transport_unconfigured" };

/**
 * A filename a person can recognize on their disk.
 *
 * Derived from the App's display name, which is arbitrary user text, so it is
 * reduced to a conservative set rather than escaped: this string ends up in a
 * `Content-Disposition`-shaped position and in a shell somewhere downstream,
 * and "clever quoting" is how that goes wrong. A name that reduces to nothing
 * falls back to a constant rather than producing `-source.tar.zst`.
 */
export function sourceExportFilename(displayName: string): string {
  const slug = displayName
    .normalize("NFKD")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return `${slug.length > 0 ? slug : "app"}-source.tar.zst`;
}

/**
 * Mint a short-lived download for an App's current source.
 *
 * The URL is returned and never stored: no D1 row, no audit record, no log
 * line. It is a bearer credential, and the only place it belongs is the
 * response to the person who asked for it. `authorizeArchiveDownload` derives
 * the object key from the archive digest rather than accepting one, so a
 * caller cannot steer this at another object.
 *
 * `source_closure_ref` is included because it is the identity a subsequent
 * Update can be checked against — it is what makes the round trip
 * "edit THIS code" rather than "upload something new".
 */
export async function authorizeSourceExport(
  db: Database,
  transport: ArchiveTransportConfig | null,
  input: {
    instanceId: string;
    viewerUserId: string;
    displayName: string;
    now: Date;
  },
): Promise<AuthorizeSourceExportResult> {
  const resolved = await resolveCurrentSchemaSource(db, {
    instanceId: input.instanceId,
    viewerUserId: input.viewerUserId,
  });

  if (resolved.outcome === "not_permitted") {
    return { outcome: "forbidden", reason: resolved.reason };
  }
  if (resolved.outcome === "unavailable") {
    return { outcome: "unavailable", reason: resolved.reason };
  }
  if (!transport) {
    // Genuinely unavailable from the caller's side: there is a recorded
    // source, but this deployment cannot hand out bytes.
    return { outcome: "unavailable", reason: "transport_unconfigured" };
  }

  const authorization = await authorizeArchiveDownload(transport, {
    sourceArchiveDigest: resolved.materialization.sourceArchiveDigest,
    now: input.now,
  });

  const expiresAt = new Date(
    input.now.getTime() + authorization.expiresInSeconds * 1000,
  ).toISOString();

  return {
    outcome: "authorized",
    export: {
      download_url: authorization.url,
      filename: sourceExportFilename(input.displayName),
      // The closure when the schema was FORMED; for an imported revision there
      // is no closure, so the tree digest identifies the same source instead of
      // inventing a closure that was never computed.
      source_closure_ref:
        resolved.formation?.sourceClosureRef ?? resolved.identity.sourceTreeDigest,
      expires_at: expiresAt,
    },
  };
}
