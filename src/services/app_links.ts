/** PWA navigation links. Public details never imply starting a runtime. */
export function appDetailsPath(
  kind: "discover" | "instance" | "capsule",
  id: string,
  tab?: "app" | "data" | "permissions",
): string {
  const query = new URLSearchParams({
    view: "discover",
    detail: `${kind}:${id}`,
  });
  if (tab) query.set("tab", tab);
  return `/?${query}`;
}

export function appFramePath(kind: "instance" | "capsule", id: string): string {
  return `/?${new URLSearchParams({ view: "discover", app: `${kind}:${id}` })}`;
}

export function launchReturnPath(ref: string): string {
  return `/launch/return?${new URLSearchParams({ ref })}`;
}
