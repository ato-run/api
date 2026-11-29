/**
 * Runner builds, served by digest.
 *
 * `GET /v1/runner-artifacts/:platform/:sha256/runner` streams the object at
 * `infra/runner-artifacts/<platform>/<sha256>/runner` in the artifacts bucket.
 * There is no "latest" and no mutable name: a request names the exact build,
 * and the pod verifies the bytes against that same digest before running
 * them. The artifact is not a secret, so the route needs no credential; it
 * serves nothing but objects under this one content-addressed prefix.
 */
import { Hono } from "hono";

import type { AppEnv } from "../bindings";
import {
  RUNNER_ARTIFACT_PLATFORMS,
  runnerArtifactKey,
} from "../services/runner_artifact_keys";

export const runnerArtifactsRoutes = new Hono<AppEnv>();

const SHA256 = /^[0-9a-f]{64}$/;

runnerArtifactsRoutes.get("/:platform/:sha256/runner", async (c) => {
  const platform = c.req.param("platform");
  const sha256 = c.req.param("sha256");
  if (
    !(RUNNER_ARTIFACT_PLATFORMS as readonly string[]).includes(platform) ||
    !SHA256.test(sha256)
  ) {
    return c.json({ error: "not_found" }, 404);
  }
  const object = await c.env.ARTIFACT_BUCKET.get(
    runnerArtifactKey(platform, sha256),
  );
  if (!object) return c.json({ error: "not_found" }, 404);
  return new Response(object.body, {
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(object.size),
      "cache-control": "public, max-age=31536000, immutable",
      "x-ato-runner-sha256": sha256,
    },
  });
});
