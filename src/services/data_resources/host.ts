import { subscribeResource } from "./realtime";
import { portContext } from "./bindings";
import { readDataPort, mutateDataPort, dataRequirements } from "./bindings";
import { z } from "zod";
import type { Bindings } from "../../bindings";
import { isSameOriginRequest } from "../../middleware/same_origin";
import {
  actorFence,
  boundedJson,
  DataResourceError,
  mutationRequest,
  slotName,
  type ResourceActor,
} from "./contract";
import {
  openPersonalResource,
  personalResourceContext,
  resolvePersonalResource,
} from "./repository";
import { mutateResource } from "./operations";
import { readResourceDescription } from "./description";
import { DATA_BRIDGE_JS, DATA_BRIDGE_PATH } from "./bridge";
import {
  connectRequestInput,
  createConnectRequest,
  readConnectRequest,
} from "./connect_requests";

export { DATA_BRIDGE_PATH } from "./bridge";
export const DATA_HOST_PREFIX = "/__ato/data/";
const json = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "private, no-store",
      "x-content-type-options": "nosniff",
    },
  });
export async function handleDataHostRequest(
  request: Request,
  env: Bindings,
  actor: ResourceActor,
  instanceId: string,
  schemaId: string,
): Promise<Response> {
  if (env.DATA_RESOURCES_ENABLED !== "true")
    return json({ error: "not_found" }, 404);
  if (actor.userId.startsWith("guest:"))
    return json({ error: "personal_data_requires_sign_in" }, 401);
  try {
    const url = new URL(request.url);
    if (url.pathname === DATA_BRIDGE_PATH) {
      if (request.method !== "GET" && request.method !== "HEAD")
        return json({ error: "method_not_allowed" }, 405);
      return new Response(request.method === "HEAD" ? null : DATA_BRIDGE_JS, {
        headers: {
          "content-type": "application/javascript; charset=utf-8",
          "cache-control": "private, no-store",
          "x-content-type-options": "nosniff",
        },
      });
    }
    if (!isSameOriginRequest(request.url, request.headers))
      throw new DataResourceError("data_origin_forbidden", 403);
    if (
      (request.headers.get("x-ato-observed-schema") ??
        (request.headers.get("upgrade")?.toLowerCase() === "websocket"
          ? url.searchParams.get("schema")
          : null)) !== schemaId
    )
      throw new DataResourceError("stale_data_schema", 409);
    const currentActor = await actorFence(actor);
    if (
      url.pathname === `${DATA_HOST_PREFIX}context` &&
      request.method === "GET"
    )
      return json({ actor_fence: currentActor, schema_id: schemaId });
    if (
      url.pathname === `${DATA_HOST_PREFIX}requirements` &&
      request.method === "GET"
    ) {
      const { personal_slots, ...requirements } = await dataRequirements(
        env.DB,
        actor,
        instanceId,
      );
      return json(requirements);
    }
    if (
      url.pathname === `${DATA_HOST_PREFIX}connect-requests` &&
      request.method === "POST"
    ) {
      const body = connectRequestInput.parse(await boundedJson(request));
      return json(
        await createConnectRequest(env.DB, actor, instanceId, body),
        201,
      );
    }
    const connectMatch = url.pathname.match(
      /^\/__ato\/data\/connect-requests\/([^/]+)$/,
    );
    if (connectMatch && request.method === "GET")
      return json(
        await readConnectRequest(
          env.DB,
          actor,
          instanceId,
          decodeURIComponent(connectMatch[1]),
        ),
      );
    const portMatch = url.pathname.match(
      /^\/__ato\/data\/ports\/([^/]+)(?:\/(operations|subscribe|description))?$/,
    );
    if (portMatch) {
      const port = slotName.parse(decodeURIComponent(portMatch[1]));
      if (request.method === "GET" && portMatch[2] === "subscribe")
        return subscribeResource(
          env,
          await portContext(env.DB, actor, instanceId, schemaId, port),
        );
      // What the connected data claims to be, reachable through the port the
      // App already holds — never through a search of the account's Resources.
      // Read-only, and only for the one Resource this Binding resolves to.
      if (request.method === "GET" && portMatch[2] === "description")
        return json(
          await readResourceDescription(
            env.DB,
            await portContext(env.DB, actor, instanceId, schemaId, port),
          ),
        );
      if (request.method === "GET" && !portMatch[2])
        return json(
          await readDataPort(env.DB, actor, instanceId, schemaId, port),
        );
      if (request.method === "POST" && portMatch[2] === "operations")
        return json(
          await mutateDataPort(
            env.DB,
            actor,
            instanceId,
            schemaId,
            port,
            mutationRequest.parse(await boundedJson(request)),
          ),
        );
      return json({ error: "method_not_allowed" }, 405);
    }
    const match = url.pathname.match(
      /^\/__ato\/data\/personal\/([^/]+)(?:\/(open|operations|subscribe))?$/,
    );
    if (!match) return json({ error: "not_found" }, 404);
    const slot = slotName.parse(decodeURIComponent(match[1]));
    const input = { instanceId, schemaId, slot };
    if (request.method === "GET" && match[2] === "subscribe")
      return subscribeResource(
        env,
        await personalResourceContext(env.DB, actor, input),
      );
    if (request.method === "GET" && !match[2])
      return json(await resolvePersonalResource(env.DB, actor, input));
    if (request.method !== "POST")
      return json({ error: "method_not_allowed" }, 405);
    const body = await boundedJson(request);
    if (match[2] === "open") {
      const parsed = z
        .object({ actor_fence: z.string().optional() })
        .strict()
        .parse(body);
      if (parsed.actor_fence && parsed.actor_fence !== currentActor)
        throw new DataResourceError("data_actor_changed", 409);
      return json(await openPersonalResource(env.DB, actor, input));
    }
    if (match[2] === "operations") {
      const parsed = mutationRequest.parse(body);
      if (parsed.actor_fence !== currentActor)
        throw new DataResourceError("data_actor_changed", 409);
      return json(
        await mutateResource(
          env.DB,
          await personalResourceContext(env.DB, actor, input),
          parsed,
        ),
      );
    }
    return json({ error: "not_found" }, 404);
  } catch (e) {
    if (e instanceof DataResourceError)
      return json({ error: e.code }, e.status);
    if (e instanceof z.ZodError || e instanceof URIError)
      return json({ error: "invalid_data_request" }, 400);
    console.error("data_host_request_failed");
    return json({ error: "data_resource_unavailable" }, 503);
  }
}
