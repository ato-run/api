// UUID filenames prevent a delayed remove/replace from deleting a newer upload of identical bytes.
export const accountImageKey = (userId: string, id: string) =>
  `profiles/${encodeURIComponent(userId)}/${id}`;
export function ownedAccountImageKey(
  image: string | null | undefined,
  userId: string,
): string | null {
  if (!image) return null;
  try {
    const match = new URL(image, "https://account.invalid").pathname.match(
      /^\/v1\/account-images\/([^/]+)\/([a-f0-9-]{36})$/,
    );
    return match && decodeURIComponent(match[1]) === userId
      ? accountImageKey(userId, match[2])
      : null;
  } catch {
    return null;
  }
}
