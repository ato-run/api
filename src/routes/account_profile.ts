import {
  accountImageKey,
  ownedAccountImageKey,
} from "../services/account_management/images";
import { Hono } from "hono";
import { z } from "zod";
import { zValidator } from "@hono/zod-validator";
import type { AppEnv } from "../bindings";
import { requireAuth } from "../middleware/auth";
import { requireSameOriginForAppMutations } from "../middleware/same_origin";
import {
  acceptIconBytes,
  MAX_ICON_BYTES,
  sniffIconType,
  isIconImageType,
} from "../services/compute_instances/icon_image";
import {
  inspectNormalizedIcon,
  NormalizedIconError,
} from "../services/normalized_icon";

export const accountProfileRoutes = new Hono<AppEnv>();
accountProfileRoutes.use(
  "*",
  requireAuth(),
  requireSameOriginForAppMutations({ allowAppOrigin: true }),
);
accountProfileRoutes.use("*", async (c, next) => {
  c.header("Cache-Control", "private, no-store");
  await next();
});
accountProfileRoutes.patch(
  "/profile",
  zValidator("json", z.object({ name: z.string().trim().min(1).max(80) })),
  async (c) => {
    const { name } = c.req.valid("json");
    await c.env.DB.prepare(
      'UPDATE "user" SET name=?1, updatedAt=?2 WHERE id=?3',
    )
      .bind(name, Date.now(), c.get("user")!.id)
      .run();
    return c.json({ name });
  },
);
accountProfileRoutes.put("/image", async (c) => {
  if (!c.env.ACCOUNT_IMAGES_BUCKET)
    return c.json({ error: "storage_unavailable" }, 503);
  if (Number(c.req.header("content-length") ?? 0) > MAX_ICON_BYTES)
    return c.json({ error: "icon_too_large" }, 413);
  const body = await c.req.arrayBuffer();
  if (body.byteLength > MAX_ICON_BYTES)
    return c.json({ error: "icon_too_large" }, 413);
  const bytes = new Uint8Array(body);
  let type: string;
  if (sniffIconType(bytes) === "image/gif") {
    const accepted = await acceptIconBytes(bytes);
    if (!accepted.ok) return c.json({ error: accepted.code }, 400);
    type = accepted.value.type;
  } else {
    try {
      type = (
        await inspectNormalizedIcon(body, c.req.header("content-type") ?? "")
      ).mediaType;
    } catch (e) {
      if (e instanceof NormalizedIconError)
        return c.json({ error: e.code, message: e.message }, 400);
      throw e;
    }
  }
  const userId = c.get("user")!.id;
  const id = crypto.randomUUID();
  const key = accountImageKey(userId, id);
  const previous = await c.env.DB.prepare('SELECT image FROM "user" WHERE id=?')
    .bind(userId)
    .first<{ image: string | null }>();
  const image = `${new URL(c.req.url).origin}/v1/account-images/${encodeURIComponent(userId)}/${id}`;
  await c.env.ACCOUNT_IMAGES_BUCKET.put(key, body, {
    httpMetadata: { contentType: type },
  });
  try {
    const result = await c.env.DB.prepare(
      'UPDATE "user" SET image=?1, updatedAt=?2 WHERE id=?3 AND image IS ?4',
    )
      .bind(image, Date.now(), userId, previous?.image ?? null)
      .run();
    if (!result.meta.changes) {
      await c.env.ACCOUNT_IMAGES_BUCKET.delete(key);
      return c.json(
        {
          error: "profile_changed",
          message: "Your profile changed. Refresh and try again.",
        },
        409,
      );
    }
  } catch (e) {
    await c.env.ACCOUNT_IMAGES_BUCKET.delete(key);
    throw e;
  }
  const old = ownedAccountImageKey(previous?.image, userId);
  if (old) await c.env.ACCOUNT_IMAGES_BUCKET.delete(old);
  return c.json({ image });
});
accountProfileRoutes.delete("/image", async (c) => {
  if (!c.env.ACCOUNT_IMAGES_BUCKET)
    return c.json({ error: "storage_unavailable" }, 503);
  const userId = c.get("user")!.id;
  const previous = await c.env.DB.prepare('SELECT image FROM "user" WHERE id=?')
    .bind(userId)
    .first<{ image: string | null }>();
  const result = await c.env.DB.prepare(
    'UPDATE "user" SET image=NULL, updatedAt=?1 WHERE id=?2 AND image IS ?3',
  )
    .bind(Date.now(), userId, previous?.image ?? null)
    .run();
  if (!result.meta.changes) return c.json({ error: "profile_changed" }, 409);
  const key = ownedAccountImageKey(previous?.image, userId);
  if (key) await c.env.ACCOUNT_IMAGES_BUCKET.delete(key);
  return c.json({ image: null });
});
export const accountImageRoutes = new Hono<AppEnv>();
accountImageRoutes.get("/:userId/:imageId", async (c) => {
  const { userId, imageId } = c.req.param();
  if (!/^[a-f0-9-]{36}$/.test(imageId) || !c.env.ACCOUNT_IMAGES_BUCKET)
    return c.notFound();
  const row = await c.env.DB.prepare('SELECT image FROM "user" WHERE id=?')
    .bind(userId)
    .first<{ image: string | null }>();
  const key = accountImageKey(userId, imageId);
  if (ownedAccountImageKey(row?.image, userId) !== key) return c.notFound();
  const object = await c.env.ACCOUNT_IMAGES_BUCKET.get(key);
  if (!object || !isIconImageType(object.httpMetadata?.contentType))
    return c.notFound();
  return new Response(object.body, {
    headers: {
      "Content-Type": object.httpMetadata!.contentType!,
      "Cache-Control": "private, no-cache",
      "X-Content-Type-Options": "nosniff",
    },
  });
});
