/**
 * The data a Run may use, served to the Runner that holds its lease
 * (`managed-data-plane.md` §6.4). Every request is authorized afresh by
 * `authorizeDataRequest` (runner token + assigned active lease + grant +
 * execution authorization + hand-off generation); nothing is a bearer URL.
 *
 * v0 streams bytes through the Worker from the Model Objects bucket rather
 * than issuing presigned URLs: authorization is per request, and a revoked or
 * fenced grant stops the next range request at once.
 *
 * GET /v1/runner-leases/:id/data                         what this Run is granted
 * GET /v1/runner-leases/:id/data/model-sets/:digest      manifest (exact bytes)
 * GET /v1/runner-leases/:id/data/model-objects/:digest   object bytes, Range supported
 * POST /v1/runner-leases/:id/data/delivery-report        what the Runner delivered
 */
import { Hono } from "hono";
import type { Context } from "hono";
import { z } from "zod";

import type { AppEnv } from "../bindings";
import { createDb } from "../db";
import {
  authorizeDataRequest,
  grantCoversModelObject,
  type AuthorizedGrant,
} from "../services/data_grants";
import { getModelSet, streamModelObject } from "../services/model_objects";
import {
  completeRunOutput,
  failRunOutput,
  type GrantScope,
  reserveRunOutput,
  RunOutputError,
  uploadRunOutputPart,
} from "../services/run_outputs";
import { bearerToken, findRunnerByToken } from "./runners";

export const runnerLeaseDataRoutes = new Hono<AppEnv>();

runnerLeaseDataRoutes.use("*", async (c, next) => {
  c.header("Cache-Control", "private, no-store");
  await next();
});

async function authorized(
  c: Context<AppEnv>,
  options: { allowStopping?: boolean } = {},
): Promise<AuthorizedGrant | Response> {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return c.json({ error: "auth_required" }, 401);
  const runner = await findRunnerByToken(createDb(c.env.DB), token);
  if (!runner || runner.status === "revoked") {
    return c.json({ error: "invalid_runner_token" }, 401);
  }
  const result = await authorizeDataRequest(c.env.DB, {
    runnerId: runner.id,
    leaseId: c.req.param("id")!,
    allowStopping: options.allowStopping,
  });
  if (!result.ok) return c.json({ error: result.error }, result.status);
  return result.value;
}

runnerLeaseDataRoutes.get("/:id/data", async (c) => {
  const auth = await authorized(c);
  if (auth instanceof Response) return auth;
  return c.json({
    run_id: auth.grant.run_id,
    expires_at: auth.grant.expires_at,
    model_sets: auth.permissions.model_sets,
    input_assets: auth.permissions.input_assets,
    outputs: auth.permissions.outputs,
  });
});

runnerLeaseDataRoutes.get("/:id/data/model-sets/:digest", async (c) => {
  const auth = await authorized(c);
  if (auth instanceof Response) return auth;
  const digest = c.req.param("digest");
  if (!auth.permissions.model_sets.some((set) => set.digest === digest)) {
    return c.json({ error: "model_set_not_granted" }, 403);
  }
  const set = await getModelSet(c.env.DB, digest);
  if (!set) return c.json({ error: "model_set_unavailable" }, 409);
  const row = await c.env.DB.prepare(
    "SELECT manifest_json FROM model_sets WHERE digest = ?",
  )
    .bind(digest)
    .first<{ manifest_json: string }>();
  return new Response(row!.manifest_json, {
    headers: {
      "content-type": "application/json",
      "cache-control": "private, no-store",
    },
  });
});


runnerLeaseDataRoutes.get("/:id/data/model-objects/:digest", async (c) => {
  const auth = await authorized(c);
  if (auth instanceof Response) return auth;
  const digest = c.req.param("digest");
  if (!(await grantCoversModelObject(c.env.DB, auth.permissions, digest))) {
    return c.json({ error: "model_object_not_granted" }, 403);
  }
  return streamModelObject(c.env.DB,c.env.MODEL_OBJECTS_BUCKET,digest,c.req.header("range"));
});

const deliveryReportSchema = z
  .object({
    objects: z
      .array(
        z
          .object({
            digest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
            cache: z.enum(["hit", "rehash", "miss"]),
            bytes_requested: z.number().int().min(0).optional(),
            bytes_transferred: z.number().int().min(0),
            verification_millis: z.number().int().min(0).optional(),
            millis: z.number().int().min(0),
          })
          .strict(),
      )
      .max(512),
    millis: z.number().int().min(0),
  })
  .strict();

runnerLeaseDataRoutes.post("/:id/data/delivery-report", async (c) => {
  const auth = await authorized(c);
  if (auth instanceof Response) return auth;
  const parsed = deliveryReportSchema.safeParse(
    await c.req.json().catch(() => null),
  );
  if (!parsed.success) return c.json({ error: "invalid_delivery_report" }, 400);
  await c.env.DB.prepare(
    "UPDATE data_grants SET delivery_report_json = ? WHERE id = ?",
  )
    .bind(JSON.stringify(parsed.data), auth.grant.id)
    .run();
  return c.body(null, 204);
});

// ─────────────────────────────────────────────
// Input Assets and Run outputs (managed-data-plane.md §5)
// ─────────────────────────────────────────────

function scopeOf(auth: AuthorizedGrant): GrantScope {
  return {
    leaseId: auth.grant.lease_id,
    runId: auth.grant.run_id,
    instanceId: auth.grant.instance_id,
    ownerUserId: auth.grant.owner_user_id,
    permissions: auth.permissions,
  };
}

function outputFailure(c: Context<AppEnv>, error: unknown) {
  if (error instanceof RunOutputError) return c.json({ error: error.code }, error.status);
  throw error;
}

runnerLeaseDataRoutes.get("/:id/data/assets/:assetId", async (c) => {
  const auth = await authorized(c);
  if (auth instanceof Response) return auth;
  const assetId = c.req.param("assetId");
  if (!auth.permissions.input_assets.includes(assetId)) {
    return c.json({ error: "asset_not_granted" }, 403);
  }
  const row = await c.env.DB.prepare(
    `SELECT object_key, byte_size, content_type, filename, checksum_sha256 FROM instance_assets
      WHERE id = ? AND instance_id = ? AND owner_user_id = ? AND status = 'available'`,
  )
    .bind(assetId, auth.grant.instance_id, auth.grant.owner_user_id)
    .first<{ object_key: string; byte_size: number; content_type: string; filename: string; checksum_sha256: string }>();
  const bucket = c.env.INSTANCE_ASSETS_BUCKET;
  if (!row || !bucket) return c.json({ error: "asset_unavailable" }, 409);
  const object = await bucket.get(row.object_key);
  if (!object) return c.json({ error: "asset_unavailable" }, 409);
  return new Response(object.body, {
    headers: {
      "content-type": row.content_type,
      "content-length": String(row.byte_size),
      "cache-control": "private, no-store",
      "x-ato-asset-sha256": row.checksum_sha256,
      "x-ato-asset-filename": encodeURIComponent(row.filename),
    },
  });
});

const reserveSchema = z
  .object({
    output_key: z.string().min(1).max(255),
    filename: z.string().min(1).max(255),
    content_type: z.string().min(3).max(255),
    byte_size: z.number().int().positive(),
    checksum_sha256: z.string().regex(/^sha256:[0-9a-f]{64}$/),
    generated_at: z.string().datetime(),
  })
  .strict();

runnerLeaseDataRoutes.post("/:id/data/outputs", async (c) => {
  const auth = await authorized(c, { allowStopping: true });
  if (auth instanceof Response) return auth;
  const parsed = reserveSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "invalid_run_output" }, 400);
  const bucket = c.env.INSTANCE_ASSETS_BUCKET;
  if (!bucket) return c.json({ error: "assets_unavailable" }, 503);
  try {
    const reserved = await reserveRunOutput(c.env.DB, bucket, scopeOf(auth), {
      outputKey: parsed.data.output_key,
      filename: parsed.data.filename,
      contentType: parsed.data.content_type,
      byteSize: parsed.data.byte_size,
      checksumSha256: parsed.data.checksum_sha256,
      generatedAt: parsed.data.generated_at,
    });
    return c.json(
      {
        output_id: reserved.outputId,
        asset_id: reserved.assetId,
        part_bytes: reserved.partBytes,
        parts: reserved.parts,
      },
      201,
    );
  } catch (error) {
    return outputFailure(c, error);
  }
});

runnerLeaseDataRoutes.put("/:id/data/outputs/:outputId/parts/:part", async (c) => {
  const auth = await authorized(c, { allowStopping: true });
  if (auth instanceof Response) return auth;
  const bucket = c.env.INSTANCE_ASSETS_BUCKET;
  if (!bucket) return c.json({ error: "assets_unavailable" }, 503);
  const partSha256 = c.req.header("x-ato-part-sha256") ?? "";
  try {
    const part = await uploadRunOutputPart(c.env.DB, bucket, scopeOf(auth), {
      outputId: c.req.param("outputId"),
      partNumber: Number(c.req.param("part")),
      partSha256,
      body: await c.req.arrayBuffer(),
    });
    return c.json({ part_number: part.partNumber, etag: part.etag });
  } catch (error) {
    return outputFailure(c, error);
  }
});

runnerLeaseDataRoutes.post("/:id/data/outputs/:outputId/complete", async (c) => {
  const auth = await authorized(c, { allowStopping: true });
  if (auth instanceof Response) return auth;
  const bucket = c.env.INSTANCE_ASSETS_BUCKET;
  if (!bucket) return c.json({ error: "assets_unavailable" }, 503);
  const parsed = z
    .object({
      parts: z
        .array(z.object({ part_number: z.number().int().min(1), etag: z.string().min(1) }).strict())
        .min(1)
        .max(64),
    })
    .strict()
    .safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "invalid_parts" }, 400);
  try {
    const result = await completeRunOutput(c.env.DB, bucket, scopeOf(auth), {
      outputId: c.req.param("outputId"),
      parts: parsed.data.parts.map((p) => ({ partNumber: p.part_number, etag: p.etag })),
    });
    return c.json({ asset_id: result.assetId, save_status: "saved", outcome: result.outcome });
  } catch (error) {
    return outputFailure(c, error);
  }
});

runnerLeaseDataRoutes.post("/:id/data/outputs/:outputId/failed", async (c) => {
  const auth = await authorized(c, { allowStopping: true });
  if (auth instanceof Response) return auth;
  const bucket = c.env.INSTANCE_ASSETS_BUCKET;
  if (!bucket) return c.json({ error: "assets_unavailable" }, 503);
  const parsed = z.object({ error: z.string().min(1).max(1000) }).strict().safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "invalid_failure" }, 400);
  try {
    await failRunOutput(c.env.DB, bucket, scopeOf(auth), {
      outputId: c.req.param("outputId"),
      error: parsed.data.error,
    });
    return c.json({ save_status: "save_failed" });
  } catch (error) {
    return outputFailure(c, error);
  }
});
