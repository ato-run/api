/** A CSP directive, saved string or prose mentioning a URL is not a loaded SDK. */
export function hasRuntimeScript(html: string, path: string): boolean {
  const escapedPath = path
    .replace(/^\//, "")
    .replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(
    `<script\\b[^>]*\\b(?:src|data-ato-runtime)\\s*=\\s*["']/?${escapedPath}(?:\\?[^"']*)?["']`,
    "i",
  ).test(html);
}
