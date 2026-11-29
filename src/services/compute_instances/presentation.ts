/**
 * App presentation metadata: the single place the App-identity fallback lives.
 *
 * An App's human identity is:
 *
 *   title
 *     personalized display_name
 *     → listing title (catalogue snapshot)
 *     → Compute default display name
 *
 *   icon
 *     uploaded personal icon
 *     → public listing icon
 *     → selected color + glyph
 *     → neutral app glyph
 *
 * Every caller — the instance view, the invite preview, the fixed-URL
 * presentation injection, the app-icon / og-image endpoints — resolves through
 * {@link resolveAppPresentation}. No second copy of this ordering may exist
 * elsewhere; callers map the resolved value onto their own wire shape.
 *
 * The private personalization palette and neutral glyph rule are kept in step
 * with the PWA's `AppIcon.tsx` on purpose: the drawn icon must be the same
 * colour and letters whether it is painted by React or by this edge. A key
 * this module does not carry is refused upstream (see personalization.ts), so
 * an unknown stored colour falls back to derived rather than rendering nothing.
 */

export const APP_ICON_PALETTE = {
  rose: { from: "#ff6b8a", to: "#da0d5e" },
  sky: { from: "#7dd3fc", to: "#3b82f6" },
  green: { from: "#86efac", to: "#16a34a" },
  amber: { from: "#fcd34d", to: "#f59e0b" },
  violet: { from: "#c4b5fd", to: "#7c3aed" },
  teal: { from: "#5eead4", to: "#0d9488" },
  orange: { from: "#fdba74", to: "#ea580c" },
  magenta: { from: "#f0abfc", to: "#c026d3" },
} as const;

export type AppIconColor = keyof typeof APP_ICON_PALETTE;

/** Stated, so the derived-colour default does not depend on object key order. */
export const APP_ICON_COLORS: readonly AppIconColor[] = [
  "rose",
  "sky",
  "green",
  "amber",
  "violet",
  "teal",
  "orange",
  "magenta",
];

export function isAppIconColor(value: unknown): value is AppIconColor {
  return typeof value === "string" && value in APP_ICON_PALETTE;
}

/** The colour an App has when nobody has chosen one. */
export function derivedAppColor(seed: string): AppIconColor {
  return APP_ICON_COLORS[fnv1a(seed) % APP_ICON_COLORS.length];
}

/** FNV-1a. Small, stable, and not trying to be a hash function for security. */
function fnv1a(seed: string): number {
  let value = 0x811c9dc5;
  for (let index = 0; index < seed.length; index += 1) {
    value ^= seed.charCodeAt(index);
    value = Math.imul(value, 0x01000193);
  }
  return value >>> 0;
}

export type ResolvedAppIcon =
  | {
      kind: "uploaded";
      /** R2 key in ASSETS_BUCKET. Never serialized to a public payload. */
      key: string;
      type: string;
      digest: string;
    }
  | { kind: "listing"; url: string }
  | { kind: "generated"; color: AppIconColor; label: string; seed: string };

export interface AppPresentation {
  title: string;
  icon: ResolvedAppIcon;
}

export interface PresentationInput {
  computeDisplayName: string;
  listingTitle?: string | null;
  personalDisplayName?: string | null;
  iconColor?: string | null;
  iconGlyph?: string | null;
  iconImageKey?: string | null;
  iconImageType?: string | null;
  iconImageDigest?: string | null;
  /** Stable seed for the derived colour. The Compute id. */
  seed: string;
  listingIconUrl?: string | null;
}

const FALLBACK_TITLE = "Untitled App";

/**
 * The one title/icon resolution. Title: personal → listing → Compute.
 * Icon: uploaded → listing → selected color+glyph → neutral app glyph.
 */
export function resolveAppPresentation(
  input: PresentationInput,
): AppPresentation {
  const personal = (input.personalDisplayName ?? "").trim() || null;
  const listing = (input.listingTitle ?? "").trim() || null;
  const compute = (input.computeDisplayName ?? "").trim() || null;
  const title = personal || listing || compute || FALLBACK_TITLE;

  if (input.iconImageKey && input.iconImageType && input.iconImageDigest) {
    return {
      title,
      icon: {
        kind: "uploaded",
        key: input.iconImageKey,
        type: input.iconImageType,
        digest: input.iconImageDigest,
      },
    };
  }
  const listingUrl = (input.listingIconUrl ?? "").trim() || null;
  if (listingUrl) {
    return { title, icon: { kind: "listing", url: listingUrl } };
  }
  const color = isAppIconColor(input.iconColor)
    ? input.iconColor
    : derivedAppColor(input.seed);
  const glyph = (input.iconGlyph ?? "").trim() || null;
  return {
    title,
    icon: {
      kind: "generated",
      color,
      label: glyph ?? "",
      seed: input.seed,
    },
  };
}

export function escapePresentationHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export interface PresentationInjection {
  title: string;
  description: string;
  canonicalUrl: string;
  imageUrl: string;
  /** Same-origin platform icon endpoint, e.g. `/__ato/app-icon`. */
  iconHref: string;
}

/**
 * rel tokens that name an icon the browser does NOT use as the tab favicon.
 *
 * The touch icons, the Safari pinned-tab mask and the manifest are separate
 * surfaces; only the tab icon competes with Ato's, so only it is removed.
 */
const PRESERVED_ICON_RELS: ReadonlySet<string> = new Set([
  "apple-touch-icon",
  "apple-touch-icon-precomposed",
  "mask-icon",
]);

/** The rel attribute of one <link> tag as a lowercased token list. */
function linkRelTokens(tag: string): string[] {
  const match = tag.match(
    /\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i,
  );
  const value = match?.[1] ?? match?.[2] ?? match?.[3] ?? "";
  return value.toLowerCase().split(/\s+/).filter(Boolean);
}

/**
 * Is this <link> tag the browser's tab favicon?
 *
 * rel is a token list, and every spelling browsers accept for a tab icon is
 * covered: `icon`, the legacy `shortcut icon`, `alternate icon` and the
 * hyphenated vendor variants such as `fluid-icon`. A document may name
 * several; when Ato injects its own, all of them go, so the browser cannot
 * pick the App's artifact icon over the Library one.
 */
function isFaviconLinkTag(tag: string): boolean {
  const tokens = linkRelTokens(tag);
  if (tokens.some((token) => PRESERVED_ICON_RELS.has(token))) return false;
  return tokens.some(
    (token) =>
      token === "icon" || token === "shortcut" || token.endsWith("-icon"),
  );
}

/**
 * Normalize an artifact/upstream document to the Ato App identity.
 *
 * Existing <title>, favicon <link>, description/canonical and OG/Twitter tags
 * are removed first — tags are never duplicated. The artifact's own
 * `<title>Todo App</title>` loses to the App identity on purpose: the fixed
 * App URL is the App's address, not the bundle's. Every favicon link goes, not
 * just the first: with several, the browser would choose among the artifact's
 * icons and Ato's. The touch icons, the mask icon and the manifest stay —
 * they are not the tab favicon.
 */
export function injectAppPresentation(
  html: string,
  presentation: PresentationInjection,
): string {
  const title = escapePresentationHtml(presentation.title);
  const description = escapePresentationHtml(presentation.description);
  const canonical = escapePresentationHtml(presentation.canonicalUrl);
  const image = escapePresentationHtml(presentation.imageUrl);
  const icon = escapePresentationHtml(presentation.iconHref);
  const tags = [
    `<title>${title}</title>`,
    `<meta name="description" content="${description}" />`,
    `<link rel="canonical" href="${canonical}" />`,
    `<link rel="icon" href="${icon}" />`,
    `<meta property="og:type" content="website" />`,
    `<meta property="og:site_name" content="Ato" />`,
    `<meta property="og:title" content="${title}" />`,
    `<meta property="og:description" content="${description}" />`,
    `<meta property="og:image" content="${image}" />`,
    `<meta property="og:image:type" content="image/png" />`,
    `<meta property="og:image:width" content="1200" />`,
    `<meta property="og:image:height" content="630" />`,
    `<meta property="og:url" content="${canonical}" />`,
    `<meta name="twitter:card" content="summary_large_image" />`,
    `<meta name="twitter:title" content="${title}" />`,
    `<meta name="twitter:description" content="${description}" />`,
    `<meta name="twitter:image" content="${image}" />`,
  ].join("\n    ");
  const withoutGeneric = html
    .replace(/\s*<title>[^<]*<\/title>/i, "")
    .replace(/\s*<meta\s+name=["']description["'][^>]*>/i, "")
    .replace(/\s*<link\s+rel=["']canonical["'][^>]*>/i, "")
    .replace(/(\s*)<link\b[^>]*>/gi, (tag) =>
      isFaviconLinkTag(tag) ? "" : tag,
    )
    .replace(
      /\s*<meta\s+(?:property=["']og:[^"']+["']|name=["']twitter:[^"']+["'])[^>]*>/gi,
      "",
    );
  if (!/<\/head>/i.test(withoutGeneric)) return withoutGeneric;
  return withoutGeneric.replace(/<\/head>/i, `    ${tags}\n  </head>`);
}

/** Render the generated (drawn) icon as a standalone SVG favicon. */
export function renderGeneratedIconSvg(
  icon: Extract<ResolvedAppIcon, { kind: "generated" }>,
  size = 180,
): string {
  if (!icon.label)
    return `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 24 24" aria-label="App"><rect width="24" height="24" rx="6" fill="#eef0f4"/><rect x="5" y="6" width="14" height="12" rx="2" fill="none" stroke="#667085" stroke-width="1.5"/><path d="M5 10h14" stroke="#667085" stroke-width="1.5"/></svg>`;
  const palette = APP_ICON_PALETTE[icon.color];
  const label = [...icon.label].slice(0, 8).join("");
  const fontSize = Math.round(size * ([...label].length > 1 ? 0.34 : 0.42));
  const radius = Math.round(size * 0.28);
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" role="img" aria-label="${escapePresentationHtml(label)}">` +
    `<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop stop-color="${palette.from}"/><stop offset="1" stop-color="${palette.to}"/></linearGradient></defs>` +
    `<rect width="${size}" height="${size}" rx="${radius}" fill="url(#g)"/>` +
    `<text x="50%" y="54%" text-anchor="middle" dominant-baseline="central" font-family="system-ui, -apple-system, sans-serif" font-weight="700" font-size="${fontSize}" fill="#ffffff">${escapePresentationHtml(label)}</text>` +
    `</svg>`
  );
}

// Tiny vector-safe 5×7 face, copied from the ato-pwa OG card so the two
// surfaces keep the same visual identity. Edge rasterizers ship without
// system fonts; drawing glyphs as geometry keeps the PNG deterministic on
// workerd.
const BITMAP_FONT: Record<string, string> = {
  A: "01110/10001/10001/11111/10001/10001/10001",
  B: "11110/10001/10001/11110/10001/10001/11110",
  C: "01111/10000/10000/10000/10000/10000/01111",
  D: "11110/10001/10001/10001/10001/10001/11110",
  E: "11111/10000/10000/11110/10000/10000/11111",
  F: "11111/10000/10000/11110/10000/10000/10000",
  G: "01111/10000/10000/10111/10001/10001/01111",
  H: "10001/10001/10001/11111/10001/10001/10001",
  I: "11111/00100/00100/00100/00100/00100/11111",
  J: "00111/00010/00010/00010/10010/10010/01100",
  K: "10001/10010/10100/11000/10100/10010/10001",
  L: "10000/10000/10000/10000/10000/10000/11111",
  M: "10001/11011/10101/10101/10001/10001/10001",
  N: "10001/11001/10101/10011/10001/10001/10001",
  O: "01110/10001/10001/10001/10001/10001/01110",
  P: "11110/10001/10001/11110/10000/10000/10000",
  Q: "01110/10001/10001/10001/10101/10010/01101",
  R: "11110/10001/10001/11110/10100/10010/10001",
  S: "01111/10000/10000/01110/00001/00001/11110",
  T: "11111/00100/00100/00100/00100/00100/00100",
  U: "10001/10001/10001/10001/10001/10001/01110",
  V: "10001/10001/10001/10001/10001/01010/00100",
  W: "10001/10001/10001/10101/10101/10101/01010",
  X: "10001/10001/01010/00100/01010/10001/10001",
  Y: "10001/10001/01010/00100/00100/00100/00100",
  Z: "11111/00001/00010/00100/01000/10000/11111",
  "0": "01110/10001/10011/10101/11001/10001/01110",
  "1": "00100/01100/00100/00100/00100/00100/01110",
  "2": "01110/10001/00001/00010/00100/01000/11111",
  "3": "11110/00001/00001/01110/00001/00001/11110",
  "4": "00010/00110/01010/10010/11111/00010/00010",
  "5": "11111/10000/10000/11110/00001/00001/11110",
  "6": "01110/10000/10000/11110/10001/10001/01110",
  "7": "11111/00001/00010/00100/01000/01000/01000",
  "8": "01110/10001/10001/01110/10001/10001/01110",
  "9": "01110/10001/10001/01111/00001/00001/01110",
  ".": "00000/00000/00000/00000/00000/00110/00110",
  "/": "00001/00010/00010/00100/01000/01000/10000",
  "-": "00000/00000/00000/11111/00000/00000/00000",
  _: "00000/00000/00000/00000/00000/00000/11111",
  ":": "00000/00110/00110/00000/00110/00110/00000",
  "?": "01110/10001/00001/00010/00100/00000/00100",
  "→": "00100/00010/11111/00010/00100/00000/00000",
  " ": "00000/00000/00000/00000/00000/00000/00000",
};

function truncatePresentation(value: string, max: number): string {
  const normalized = value.replace(/\s+/g, " ").trim();
  return normalized.length > max
    ? `${normalized.slice(0, max - 1).trimEnd()}…`
    : normalized;
}

function wrapPresentationText(
  value: string,
  maxChars: number,
  maxLines: number,
): string[] {
  const words = truncatePresentation(value, maxChars * maxLines)
    .split(" ")
    .flatMap((word) => {
      const chunks: string[] = [];
      for (let index = 0; index < word.length; index += maxChars) {
        chunks.push(word.slice(index, index + maxChars));
      }
      return chunks;
    });
  const lines: string[] = [];
  let current = "";
  for (const word of words) {
    const next = current ? `${current} ${word}` : word;
    if (next.length <= maxChars || !current) {
      current = next;
      continue;
    }
    lines.push(current);
    current = word;
    if (lines.length === maxLines - 1) break;
  }
  if (current && lines.length < maxLines) lines.push(current);
  return lines;
}

function bitmapPresentationText(
  lines: string[],
  x: number,
  y: number,
  scale: number,
  color: string,
): string {
  const glyphWidth = 6 * scale;
  const lineHeight = 9 * scale;
  const rects: string[] = [];
  lines.forEach((line, lineIndex) => {
    Array.from(line.toUpperCase()).forEach((char, charIndex) => {
      const rows = (BITMAP_FONT[char] || BITMAP_FONT["?"]).split("/");
      rows.forEach((row, rowIndex) => {
        let start = -1;
        for (let column = 0; column <= row.length; column += 1) {
          const on = row[column] === "1";
          if (on && start === -1) start = column;
          if (!on && start !== -1) {
            rects.push(
              `<rect x="${x + charIndex * glyphWidth + start * scale}" y="${y + lineIndex * lineHeight + rowIndex * scale}" width="${(column - start) * scale}" height="${scale}" fill="${color}"/>`,
            );
            start = -1;
          }
        }
      });
    });
  });
  return rects.join("");
}

export interface PresentationOgInput {
  appName: string;
  description: string;
  eyebrow: string;
  /** Data-URI or https URL for the right-side media, or null for generic. */
  sourceImageUrl: string | null;
  /** Drawn icon, used for the left-side badge when no photographic source. */
  icon: ResolvedAppIcon;
}

/**
 * 1200×630 card SVG. Same palette, same bitmap face and same layout family
 * as the ato.run OG card, so the fixed App URL and the Share URL read as the
 * same App: name + icon + visual style are common, URL/description vary per
 * surface.
 */
export function renderPresentationOgSvg(input: PresentationOgInput): string {
  const titleLines = wrapPresentationText(
    input.appName.replace(/\//g, "/ "),
    16,
    2,
  );
  const descriptionLines = wrapPresentationText(input.description, 34, 2);
  const generated =
    input.icon.kind === "generated"
      ? input.icon
      : !input.sourceImageUrl
        ? {
            kind: "generated" as const,
            color: "sky" as const,
            label: "",
            seed: "",
          }
        : null;
  const badge =
    generated && !generated.label
      ? `<g transform="translate(82 330) scale(5)"><rect width="24" height="24" rx="6" fill="#eef0f4"/><rect x="5" y="6" width="14" height="12" rx="2" fill="none" stroke="#667085" stroke-width="1.5"/><path d="M5 10h14" stroke="#667085" stroke-width="1.5"/></g>`
      : generated
        ? (() => {
            const palette = APP_ICON_PALETTE[generated.color];
            return (
              `<rect x="82" y="330" width="120" height="120" rx="34" fill="${palette.from}"/>` +
              `<rect x="82" y="330" width="120" height="120" rx="34" fill="url(#badgeShade)"/>` +
              bitmapPresentationText(
                [generated.label.slice(0, 2).toUpperCase()],
                106,
                372,
                7,
                "#ffffff",
              )
            );
          })()
        : "";
  const sourceImage = input.sourceImageUrl
    ? `<image href="${escapePresentationHtml(input.sourceImageUrl)}" x="790" y="0" width="410" height="630" preserveAspectRatio="xMidYMid slice" clip-path="url(#media)" />\n       <rect x="790" y="0" width="410" height="630" fill="url(#shade)" />`
    : `<circle cx="1010" cy="315" r="196" fill="#d4f55e" opacity=".14" />
       <circle cx="1010" cy="315" r="126" fill="none" stroke="#d4f55e" stroke-width="2" opacity=".55" />
       <path d="M945 315h130M1010 250v130" stroke="#d4f55e" stroke-width="10" stroke-linecap="round" />`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="${escapePresentationHtml(input.appName)}">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#17211b"/><stop offset="1" stop-color="#0b120e"/></linearGradient>
    <linearGradient id="shade" x1="0" y1="0" x2="1" y2="0"><stop stop-color="#17211b" stop-opacity=".94"/><stop offset=".45" stop-color="#17211b" stop-opacity=".32"/><stop offset="1" stop-color="#17211b" stop-opacity=".1"/></linearGradient>
    <linearGradient id="badgeShade" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#ffffff" stop-opacity=".18"/><stop offset="1" stop-color="#000000" stop-opacity=".18"/></linearGradient>
    <clipPath id="media"><rect x="790" y="0" width="410" height="630"/></clipPath>
  </defs>
  <rect width="1200" height="630" rx="0" fill="url(#bg)"/>
  <circle cx="80" cy="70" r="210" fill="#d4f55e" opacity=".045"/>
  ${sourceImage}
  <rect x="82" y="62" width="45" height="45" rx="12" fill="#d4f55e"/>
  <path d="M96 85h17M104.5 76.5v17" stroke="#17211b" stroke-width="4" stroke-linecap="round"/>
  ${bitmapPresentationText(["ATO.RUN"], 141, 70, 4, "#f6f6ee")}
  ${bitmapPresentationText([input.eyebrow], 82, 150, 3, "#d4f55e")}
  ${bitmapPresentationText(titleLines, 82, 215, 7, "#ffffff")}
  ${bitmapPresentationText(descriptionLines, 82, 420, 3, "#b8c5bc")}
  ${badge}
  <line x1="82" y1="548" x2="694" y2="548" stroke="#445149"/>
  ${bitmapPresentationText(["RUN ON ATO"], 82, 570, 3, "#f1f3ed")}
  ${bitmapPresentationText(["BUILD / VERIFY / SHARE"], 282, 570, 2, "#7f8d84")}
</svg>`;
}
