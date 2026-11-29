// Types for the plain-JavaScript branding module, which the routes in app.ts
// import. The module is shared with the host CLI, so it stays .mjs.
export type BrandingField =
  | "display_name"
  | "page_title"
  | "accent_color"
  | "logo"
  | "favicon";

export type BrandingRow = {
  display_name: string | null;
  page_title: string | null;
  accent_color: string | null;
  logo: Uint8Array | null;
  logo_type: string | null;
  logo_sha256: string | null;
  favicon: Uint8Array | null;
  favicon_type: string | null;
  favicon_sha256: string | null;
  updated_at: number;
};

export type PublicBranding = {
  display_name: string | null;
  page_title: string | null;
  accent_color: string | null;
  logo_url: string | null;
  favicon_url: string | null;
};

export type BrandingImage = {
  type: string | null;
  bytes: number;
  sha256_prefix: string;
};

export type BrandingDescription = {
  display_name: string | null;
  page_title: string | null;
  accent_color: string | null;
  logo: BrandingImage | null;
  favicon: BrandingImage | null;
  updated_at: string | null;
};

export type BrandingChanges = {
  display_name?: string;
  page_title?: string;
  accent_color?: string;
  logo?: Uint8Array;
  favicon?: Uint8Array;
};

export const MAX_IMAGE_BYTES: number;
export const BRANDING_FIELDS: readonly BrandingField[];

export function validateDisplayName(value: unknown): string;
export function validatePageTitle(value: unknown): string;
export function validateAccentColor(value: unknown): string;
export function detectImageType(
  kind: "logo" | "favicon",
  bytes: Uint8Array,
): string;
export function readBranding(db: D1Database): Promise<BrandingRow | null>;
export function publicBranding(row: BrandingRow | null): PublicBranding;
export function describeBranding(row: BrandingRow | null): BrandingDescription;
export function setBranding(
  db: D1Database,
  changes: BrandingChanges,
): Promise<BrandingRow | null>;
export function clearBranding(
  db: D1Database,
  fields?: readonly BrandingField[],
): Promise<BrandingRow | null>;
