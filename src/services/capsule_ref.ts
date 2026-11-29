import { and, eq } from "drizzle-orm";

import type { Database } from "../db";
import { capsules, publishers } from "../db/schema";

const SEGMENT_REGEX = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;
const ULID_REGEX = /^[0-9A-HJKMNP-TV-Z]{26}$/i;

export type CapsuleRefErrorCode =
  | "scoped_id_required"
  | "invalid_capsule_ref"
  | "not_found";

export type CapsuleRefError = {
  code: CapsuleRefErrorCode;
  message: string;
};

export type ParsedCapsuleRef =
  | { kind: "id"; id: string }
  | { kind: "scoped"; publisher: string; slug: string; scopedId: string };

export function isUlidLike(value: string): boolean {
  return ULID_REGEX.test(value.trim());
}

function normalizeSegment(value: string): string {
  return value.trim().toLowerCase();
}

export function parseCapsuleRef(value: string): {
  ok: true;
  ref: ParsedCapsuleRef;
} | {
  ok: false;
  error: CapsuleRefError;
} {
  const raw = value.trim();
  if (!raw) {
    return {
      ok: false,
      error: {
        code: "invalid_capsule_ref",
        message: "Capsule reference must not be empty.",
      },
    };
  }

  if (isUlidLike(raw)) {
    return { ok: true, ref: { kind: "id", id: raw } };
  }

  const stripped = raw.replace(/^@/, "");
  const segments = stripped.split("/");
  if (segments.length === 1) {
    return {
      ok: false,
      error: {
        code: "scoped_id_required",
        message:
          "Scoped capsule ID is required. Use publisher/slug (for example: koh0920/sample-capsule).",
      },
    };
  }
  if (segments.length !== 2) {
    return {
      ok: false,
      error: {
        code: "invalid_capsule_ref",
        message:
          "Invalid capsule reference format. Use publisher/slug (optionally @publisher/slug).",
      },
    };
  }

  const publisher = normalizeSegment(segments[0]);
  const slug = normalizeSegment(segments[1]);
  if (!SEGMENT_REGEX.test(publisher) || !SEGMENT_REGEX.test(slug)) {
    return {
      ok: false,
      error: {
        code: "invalid_capsule_ref",
        message:
          "Invalid publisher/slug. Use lowercase alphanumeric kebab-case segments.",
      },
    };
  }
  return {
    ok: true,
    ref: { kind: "scoped", publisher, slug, scopedId: `${publisher}/${slug}` },
  };
}

export async function resolveCapsuleRef(params: {
  db: Database;
  idOrRef: string;
}): Promise<
  | {
      ok: true;
      capsule: typeof capsules.$inferSelect;
      publisher: typeof publishers.$inferSelect;
      scopedId: string;
    }
  | {
      ok: false;
      error: CapsuleRefError;
    }
> {
  const parsed = parseCapsuleRef(params.idOrRef);
  if (!parsed.ok) return parsed;

  const queryById = async (id: string) => {
    const rows = await params.db
      .select({
        capsule: capsules,
        publisher: publishers,
      })
      .from(capsules)
      .innerJoin(publishers, eq(capsules.publisherId, publishers.id))
      .where(eq(capsules.id, id))
      .limit(1);
    return rows[0] || null;
  };

  const queryByScoped = async (publisherHandle: string, slug: string) => {
    const rows = await params.db
      .select({
        capsule: capsules,
        publisher: publishers,
      })
      .from(capsules)
      .innerJoin(publishers, eq(capsules.publisherId, publishers.id))
      .where(
        and(eq(capsules.slug, slug), eq(publishers.handle, publisherHandle)),
      )
      .limit(1);
    return rows[0] || null;
  };

  const row =
    parsed.ref.kind === "id"
      ? await queryById(parsed.ref.id)
      : await queryByScoped(parsed.ref.publisher, parsed.ref.slug);
  if (!row) {
    return {
      ok: false,
      error: {
        code: "not_found",
        message: "Capsule not found.",
      },
    };
  }

  return {
    ok: true,
    capsule: row.capsule,
    publisher: row.publisher,
    scopedId: `${row.publisher.handle}/${row.capsule.slug}`,
  };
}

