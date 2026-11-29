/**
 * Static SVG (passive SVG profile) inspection for Store metadata assets.
 *
 * An SVG accepted as a Store metadata image is a STATIC document: no scripts,
 * no event handlers, no external references, no CSS that fetches or imports.
 * A document that fails ANY rule is rejected outright — it is never rewritten,
 * because sanitizer variance between the builder and the API would split
 * `content_digest` / `artifact_ref` / `capsule.lock` identity. The SVG stays a
 * fixed byte string from acceptance through storage (the digest is computed
 * over the ORIGINAL bytes).
 *
 * Parsing is fail-closed and namespace-aware:
 *  - `@rgrove/parse-xml` enforces XML well-formedness (exactly one root,
 *    matching tags, quoted non-duplicate attributes) and throws on an
 *    undefined named entity, so entity smuggling is rejected.
 *  - Constructs the parser silently drops (DOCTYPE, entity declarations,
 *    CDATA, processing instructions) are rejected up-front by a raw-text scan.
 *  - Namespaces are resolved manually (the library leaves `prefix:name`
 *    intact). Every element must resolve to the SVG namespace or the null
 *    namespace, and its LOCAL name must be on a static-SVG allowlist — so
 *    namespace-aliasable attacks (`s:script`, `s:foreignObject` over
 *    http://www.w3.org/2000/svg) are caught by the local-name allowlist, and
 *    foreign namespaces are rejected outright.
 *  - Every attribute value is scanned for `url(...)`, `@import`, event
 *    handlers, `xml:base`, dangerous schemes, and protocol-relative refs.
 */

import { parseXml } from "@rgrove/parse-xml";

export const SVG_NAMESPACE = "http://www.w3.org/2000/svg";

export const MAX_SVG_ELEMENTS = 10_000;
export const MAX_SVG_DEPTH = 64;
export const MAX_SVG_ATTRS_PER_ELEMENT = 40;

/**
 * Elements permitted in a static metadata SVG, by LOCAL name. Everything else
 * (script, style, foreignObject, a, image, iframe, object, embed, animate*,
 * set, …) is rejected. An allowlist (not a denylist) means a new browser
 * feature can never introduce a dangerous element by surprise.
 */
const STATIC_SVG_ELEMENTS = new Set([
  "svg",
  "g",
  "defs",
  "symbol",
  "marker",
  "clipPath",
  "mask",
  "pattern",
  "view",
  "switch",
  "use",
  "desc",
  "title",
  "path",
  "rect",
  "circle",
  "ellipse",
  "line",
  "polyline",
  "polygon",
  "text",
  "tspan",
  "textPath",
  "linearGradient",
  "radialGradient",
  "stop",
]);

/** Resource-bearing attributes that may only hold a same-document fragment. */
const FRAGMENT_ONLY_ATTRS = new Set(["href", "xlink:href", "src"]);

const MAX_DIMENSION = 16_384;

export type SvgInspectionResult = {
  width: number;
  height: number;
};

/** Strip a UTF-8 BOM if present. */
function stripBom(text: string): string {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/** A non-negative unitless or px-suffixed length, or `undefined`. */
function parseFixedLength(value: string): number | undefined {
  const match = /^([0-9]+(?:\.[0-9]+)?)(?:px)?$/i.exec(value.trim());
  if (!match) return undefined;
  const raw = Number(match[1]);
  return Number.isFinite(raw) ? raw : undefined;
}

function assertDimension(raw: number, what: string): number {
  const value = Math.ceil(raw);
  if (!Number.isFinite(raw) || raw <= 0 || value < 1 || value > MAX_DIMENSION) {
    throw new Error(`SVG ${what} must be within 1..=${MAX_DIMENSION}.`);
  }
  return value;
}

function parseViewBox(
  value: string | undefined,
): { width: number; height: number } | null {
  if (value === undefined) return null;
  const trimmed = value.trim();
  if (trimmed === "") return null;
  const parts = trimmed.split(/[\s,]+/).filter(Boolean);
  if (parts.length !== 4) {
    throw new Error("SVG viewBox must be 'minX minY width height'.");
  }
  const w = Number(parts[2]);
  const h = Number(parts[3]);
  if (!Number.isFinite(w) || !Number.isFinite(h) || w < 0 || h < 0) {
    throw new Error(
      "SVG viewBox dimensions must be finite non-negative numbers.",
    );
  }
  return { width: w, height: h };
}

/** Resolve intrinsic dimensions: fixed width+height win, else viewBox, else reject. */
function svgRootDimensions(rootAttrs: {
  [attr: string]: string;
}): SvgInspectionResult {
  const fixedWidth =
    rootAttrs.width !== undefined
      ? parseFixedLength(rootAttrs.width)
      : undefined;
  const fixedHeight =
    rootAttrs.height !== undefined
      ? parseFixedLength(rootAttrs.height)
      : undefined;

  if (fixedWidth !== undefined && fixedHeight !== undefined) {
    return {
      width: assertDimension(fixedWidth, "width"),
      height: assertDimension(fixedHeight, "height"),
    };
  }

  const viewBox = parseViewBox(rootAttrs.viewBox ?? rootAttrs.viewbox);
  if (viewBox) {
    return {
      width: assertDimension(viewBox.width, "viewBox width"),
      height: assertDimension(viewBox.height, "viewBox height"),
    };
  }

  throw new Error("SVG must declare fixed width and height, or a viewBox.");
}

/** Validate an `<?xml …?>` declaration body: encoding optional, UTF-8 when present. */
function validateXmlDeclaration(declarationBody: string): void {
  const encoding = /encoding\s*=\s*(["'])([^"']+)\1/i.exec(
    declarationBody,
  )?.[2];
  if (encoding !== undefined && !/utf-8|us-ascii/i.test(encoding)) {
    throw new Error("SVG must be UTF-8 encoded.");
  }
}

/**
 * Fail-closed raw-text scan. The parser silently DROPS DOCTYPE/CDATA/PI, so we
 * reject them ourselves before parsing. Only comments, pure text, and the
 * single leading XML declaration are permitted PI/markup constructs.
 */
function rejectDisallowedConstructs(text: string): void {
  let i = 0;
  let xmlDeclarationSeen = false;
  while (i < text.length) {
    const lt = text.indexOf("<", i);
    if (lt === -1) return;
    const rest = text.slice(lt);

    if (rest.startsWith("<!--")) {
      const end = text.indexOf("-->", lt + 4);
      if (end === -1) throw new Error("SVG contains an unterminated comment.");
      i = end + 3;
      continue;
    }
    if (rest.startsWith("<![CDATA[")) {
      throw new Error("SVG must not contain CDATA sections.");
    }
    if (/^<!\s*DOCTYPE/i.test(rest)) {
      throw new Error("SVG must not contain a DOCTYPE.");
    }
    if (/^<!\s*ENTITY/i.test(rest)) {
      throw new Error("SVG must not contain an entity declaration.");
    }
    if (rest.startsWith("<?")) {
      const declEnd = text.indexOf("?>", lt + 2);
      if (declEnd === -1) {
        throw new Error("SVG contains an unterminated processing instruction.");
      }
      const body = text.slice(lt + 2, declEnd).trimStart();
      if (!xmlDeclarationSeen && /^xml\b/i.test(body)) {
        validateXmlDeclaration(body);
        xmlDeclarationSeen = true;
      } else {
        throw new Error("SVG must not contain processing instructions.");
      }
      i = declEnd + 2;
      continue;
    }
    if (rest.startsWith("<![")) {
      throw new Error("SVG must not contain markup declarations.");
    }
    i = lt + 1;
  }
}

/** Parse `prefix:local` into its parts. */
function splitQName(name: string): { prefix: string | null; local: string } {
  const colon = name.indexOf(":");
  if (colon === -1) return { prefix: null, local: name };
  return { prefix: name.slice(0, colon), local: name.slice(colon + 1) };
}

type ElementNode = {
  name: string;
  attributes: Record<string, string>;
  children: unknown[];
};

function isElementNode(node: unknown): node is ElementNode {
  return (
    typeof node === "object" &&
    node !== null &&
    typeof (node as ElementNode).name === "string" &&
    typeof (node as ElementNode).attributes === "object" &&
    Array.isArray((node as ElementNode).children)
  );
}

/** Validate a single attribute value on an element. */
function validateAttribute(name: string, value: string): void {
  const lower = name.toLowerCase();

  if (lower.startsWith("on")) {
    throw new Error(`SVG attribute '${name}' event handler is not allowed.`);
  }
  if (name === "xml:base" || lower === "xml:base") {
    throw new Error("SVG must not declare xml:base.");
  }

  const trimmed = value.trim();

  if (FRAGMENT_ONLY_ATTRS.has(lower)) {
    // href / xlink:href / src → a same-document fragment only.
    const fragment = trimmed.startsWith("#") ? trimmed.slice(1) : "";
    const id = fragment.replace(/^["']|["']$/g, "");
    if (!/^[a-zA-Z_][a-zA-Z0-9_.-]*$/.test(id)) {
      throw new Error(
        `SVG attribute ${name} must be a same-document fragment (#local).`,
      );
    }
    return;
  }

  if (lower === "style" || /url\s*\(/i.test(value)) {
    validateCssValue(name, value);
  }

  if (/^(javascript|data|file):/i.test(trimmed)) {
    throw new Error(
      `SVG attribute ${name} must not carry a scripted or external value.`,
    );
  }
  if (trimmed.startsWith("//")) {
    throw new Error(
      `SVG attribute ${name} must not be a protocol-relative URL.`,
    );
  }
  if (trimmed.includes("\\")) {
    throw new Error(`SVG attribute ${name} contains a disallowed escape.`);
  }
}

/**
 * Scan ALL sibling `url(...)` occurrences in a value and require every target
 * to be a local fragment. Also reject `@import` (external CSS) and `xml:base`.
 */
function validateCssValue(name: string, value: string): void {
  if (/@import/i.test(value)) {
    throw new Error(`SVG ${name} must not import external CSS.`);
  }
  if (value.includes("\\")) {
    throw new Error(`SVG ${name} contains a disallowed escape.`);
  }
  const re = /url\(\s*["']?([^)"']*)["']?\s*\)/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(value)) !== null) {
    const raw = (match[1] ?? "").trim();
    if (!raw.startsWith("#")) {
      throw new Error(
        `SVG ${name} url() must reference a local fragment (#local).`,
      );
    }
    const id = raw.slice(1);
    if (!/^[a-zA-Z_][a-zA-Z0-9_.-]*$/.test(id)) {
      throw new Error(
        `SVG ${name} url() must reference a local fragment (#local).`,
      );
    }
  }
}

/**
 * Walk the parsed tree: resolve namespaces, enforce the element allowlist and
 * attribute rules. `parseXml` guarantees a well-formed single-root document.
 */
function walkTree(root: ElementNode): void {
  let depth = 0;
  let count = 0;
  const scopeStack: Array<Map<string, string>> = [];

  const visit = (node: unknown): void => {
    if (!isElementNode(node)) return; // text/comment are inert
    const parentScope =
      scopeStack[scopeStack.length - 1] ?? new Map<string, string>();
    const scope = new Map<string, string>(parentScope);

    for (const [attrName, attrValue] of Object.entries(node.attributes)) {
      if (attrName === "xmlns") {
        scope.set("", attrValue);
      } else if (attrName.startsWith("xmlns:")) {
        scope.set(attrName.slice("xmlns:".length), attrValue);
      } else if (attrName === "xml") {
        // Implicit xml: prefix. Only xml:base is banned (validateAttribute).
      } else {
        validateAttribute(attrName, attrValue);
      }
    }

    const { prefix, local } = splitQName(node.name);
    const uri =
      prefix === null ? (scope.get("") ?? null) : (scope.get(prefix) ?? null);
    if (uri !== null && uri !== SVG_NAMESPACE) {
      throw new Error(
        `SVG element <${node.name}> is not in the SVG namespace.`,
      );
    }
    if (!STATIC_SVG_ELEMENTS.has(local)) {
      throw new Error(
        `SVG element <${node.name}> is not allowed in a static image.`,
      );
    }

    depth += 1;
    count += 1;
    if (count > MAX_SVG_ELEMENTS) {
      throw new Error("SVG exceeds the element count limit.");
    }
    if (depth > MAX_SVG_DEPTH) {
      throw new Error("SVG exceeds the XML nesting depth limit.");
    }

    scopeStack.push(scope);
    for (const child of node.children) {
      visit(child);
    }
    scopeStack.pop();
    depth -= 1;
  };

  visit(root);
}

/** Require the document root to be `<svg>` in the SVG namespace. */
function requireSvgRoot(root: ElementNode): void {
  if (root.name !== "svg") {
    throw new Error("SVG document root must be <svg>.");
  }
  const { prefix } = splitQName(root.name);
  const xmlns =
    prefix === null
      ? root.attributes.xmlns
      : root.attributes[`xmlns:${prefix}`];
  if (xmlns !== SVG_NAMESPACE) {
    throw new Error("SVG document root must use the w3.org SVG namespace.");
  }
}

/**
 * Inspect UTF-8 SVG source text. Returns intrinsic dimensions or throws.
 * Never rewrites `markup`: the caller keeps the original bytes for the digest.
 */
export function inspectSvgMarkup(markup: string): SvgInspectionResult {
  const text = stripBom(markup);
  rejectDisallowedConstructs(text);

  let documentNode;
  try {
    documentNode = parseXml(text);
  } catch (error) {
    throw new Error(
      `SVG is not well-formed XML: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  const root = (documentNode.children ?? []).find((node) =>
    isElementNode(node),
  ) as ElementNode | undefined;
  if (!root) {
    throw new Error("SVG document has no root element.");
  }
  requireSvgRoot(root);
  walkTree(root);

  const rootAttrs: Record<string, string> = {};
  for (const [name, value] of Object.entries(root.attributes)) {
    if (name === "xmlns" || name.startsWith("xmlns:")) continue;
    rootAttrs[name] = value;
  }
  return svgRootDimensions(rootAttrs);
}
