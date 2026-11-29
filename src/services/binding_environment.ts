/** Fixed SDK delivery projection. The api-key scalar is a short-lived per-Run
 * embedding capability, never the upstream operator/provider credential. */
export const MANAGED_EMBEDDING_API_KEY_PROTOCOL =
  "ato.openai.embeddings.api-key@1";
export const MANAGED_EMBEDDING_BASE_URL_PROTOCOL =
  "ato.openai.embeddings.base-url@1";
/** The sealed value a managed embedding Binding carries: the Broker resolves
 * it to a short-lived per-Run capability. */
export const MANAGED_EMBEDDING_BINDING_REF = "ato:broker:text-embedding";
export const MANAGED_EMBEDDING_API_KEY_REF =
  "ato:broker:text-embedding:api_key";
export const MANAGED_EMBEDDING_BASE_URL_REF =
  "ato:broker:text-embedding:base_url";

export function managedEmbeddingEnvironment(protocol: string): string | null {
  if (protocol === MANAGED_EMBEDDING_API_KEY_PROTOCOL) return "OPENAI_API_KEY";
  if (protocol === MANAGED_EMBEDDING_BASE_URL_PROTOCOL)
    return "OPENAI_BASE_URL";
  return null;
}
export function validBindingEnvironment(
  protocol: string,
  environment: string,
): boolean {
  const projected = managedEmbeddingEnvironment(protocol);
  return projected !== null
    ? environment === projected
    : /^ATO_BINDING_[A-Z][A-Z0-9_]{0,63}$/.test(environment);
}

/** IEEE-754 float32 little-endian, matching the SDK embedding representation.
 * Callers supply only their already validated fixed 1536-element vector. */
export function embeddingBase64(values: readonly number[]): string {
  if (
    values.length !== 1536 ||
    values.some((n) => !Number.isFinite(Math.fround(n)))
  )
    throw new Error("invalid_embedding_representation");
  const bytes = new Uint8Array(1536 * 4);
  const view = new DataView(bytes.buffer);
  values.forEach((value, index) => view.setFloat32(index * 4, value, true));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
