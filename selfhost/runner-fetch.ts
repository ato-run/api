// Node fetch streams decoded gzip, deflate and Brotli bytes but retains the
// headers of the encoded representation. Normalize only the signed ingress hop.
export async function fetchRunnerResponse(outbound: Request): Promise<Response> {
  const headers = new Headers(outbound.headers);
  headers.set("accept-encoding", "identity");
  const response = await fetch(outbound, { headers, redirect: "manual" });
  const codings = response.headers.get("content-encoding")?.toLowerCase().split(",");
  if (!codings?.every(coding => ["gzip", "x-gzip", "deflate", "br"].includes(coding.trim()))) {
    return response;
  }
  if (response.status === 206) {
    // Byte offsets in a compressed range cannot describe its decoded stream.
    await response.body?.cancel();
    return new Response(null, { status: 502 });
  }
  const decoded = new Headers(response.headers);
  for (const name of ["content-encoding", "content-length", "content-md5", "digest", "content-digest", "repr-digest", "accept-ranges"]) {
    decoded.delete(name);
  }
  if (!decoded.get("etag")?.startsWith("W/")) decoded.delete("etag");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers: decoded });
}
