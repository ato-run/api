/** Namespace isolation may serve multiple owners; host-boundary may not. */
export function supportsSharedIsolation(
  capabilities: readonly string[],
  leaseKind?: string,
): boolean {
  const shared =
    capabilities.includes("isolation=untrusted-v1") &&
    !capabilities.includes("isolation=host-boundary-v1");
  if (!shared || !leaseKind) return shared;
  const prefix = `isolation:${leaseKind}=`;
  const scoped = capabilities.filter((capability) =>
    capability.startsWith(prefix),
  );
  // runtime_launch can be either a host-network process or an isolated OCI
  // executor. A VM capability elsewhere on the same Runner proves neither.
  // Legacy unscoped advertisements therefore cannot authorize this lane.
  if (leaseKind === "runtime_launch" || scoped.length > 0)
    return scoped.length === 1 && scoped[0] === `${prefix}untrusted-v1`;
  return true;
}
