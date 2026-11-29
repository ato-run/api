import { z } from "zod";

export const OCI_USER_RUNTIME_FEATURE = "runtime_feature=oci_user_v1";
export const ociUserSchema = z
  .object({
    uid: z.number().int().min(1).max(4_294_967_294),
    gid: z.number().int().min(1).max(4_294_967_294),
  })
  .strict();
export type OciUser = z.infer<typeof ociUserSchema>;
export const ociUserRuntimeSchema = z
  .string()
  .regex(/^[0-9]+:[0-9]+$/)
  .transform((value) => {
    const [uid, gid] = value.split(":");
    return { uid: Number(uid), gid: Number(gid) };
  })
  .pipe(ociUserSchema);
export function declaredOciUser(
  runtimes: Record<string, string>,
): OciUser | undefined {
  return runtimes["oci.user"] === undefined
    ? undefined
    : ociUserRuntimeSchema.parse(runtimes["oci.user"]);
}
type OciUserRoute = {
  realization: string;
  runtimes: Record<string, string>;
  services?: { runtimes: Record<string, string> }[];
};
export function validRouteOciUsers(route: OciUserRoute): boolean {
  const isOci =
    route.realization === "oci" || route.realization === "native_oci_container";
  if (
    route.realization === "native_oci_container" &&
    route.runtimes["oci.user"] === undefined
  )
    return false;
  if (!isOci && route.runtimes["oci.user"] !== undefined) return false;
  const declarations =
    route.realization === "oci_service_group"
      ? (route.services ?? [])
      : isOci
        ? [route]
        : [];
  return declarations.every(
    (declaration) =>
      declaration.runtimes["oci.user"] === undefined ||
      ociUserRuntimeSchema.safeParse(declaration.runtimes["oci.user"]).success,
  );
}
export function ociUserCapabilities(route: OciUserRoute): string[] {
  return ((route.realization === "oci" ||
    route.realization === "native_oci_container") &&
    route.runtimes["oci.user"] !== undefined) ||
    (route.realization === "oci_service_group" &&
      route.services?.some(
        (service) => service.runtimes["oci.user"] !== undefined,
      ))
    ? [OCI_USER_RUNTIME_FEATURE]
    : [];
}
