import type { Context } from "hono";

import type { AppEnv } from "./bindings";

export const CACHE_CONTROL_PUBLIC_SWR =
  "public, max-age=60, s-maxage=60, stale-while-revalidate=600";
export const CACHE_CONTROL_PRIVATE_NO_STORE = "private, no-store";

export function setPublicSwrCache(c: Context<AppEnv>) {
  c.header("Cache-Control", CACHE_CONTROL_PUBLIC_SWR);
}

export function setPrivateNoStore(c: Context<AppEnv>) {
  c.header("Cache-Control", CACHE_CONTROL_PRIVATE_NO_STORE);
}
