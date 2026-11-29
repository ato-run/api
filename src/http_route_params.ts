import { HTTPException } from "hono/http-exception";

/** Required parameters in helpers whose Context has no literal route type. */
export function requiredRouteParam(value: string | undefined): string {
  if (!value) {
    throw new HTTPException(400, {
      res: Response.json({ error: "invalid_route_param" }, { status: 400 }),
    });
  }
  return value;
}
