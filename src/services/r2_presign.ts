/**
 * R2 Presigned URL helper (AWS SigV4)
 *
 * Generates presigned URLs for R2 S3-compatible endpoint. Thin account-id
 * flavored wrapper over the shared SigV4 presigner in `s3_presign.ts`
 * (identical output — region "auto", path-style, host-only signed header).
 */

import { presignS3Url } from "./s3_presign";

export type PresignOptions = {
  method: "GET" | "PUT";
  key: string;
  expiresIn: number; // seconds
  accountId: string;
  bucketName: string;
  accessKeyId: string;
  secretAccessKey: string;
  /**
   * Headers the client MUST send verbatim for the signature to validate (they
   * join the canonical request). Used by the Hub large-upload lane to pin the
   * content-type and the sha256 checksum of a presigned PUT, so R2 itself
   * refuses bytes that do not match the publisher's declaration.
   */
  requiredHeaders?: Record<string, string>;
};

export async function createPresignedUrl(
  options: PresignOptions,
): Promise<string> {
  return presignS3Url({
    method: options.method,
    endpoint: `https://${options.accountId}.r2.cloudflarestorage.com`,
    bucket: options.bucketName,
    key: options.key,
    region: "auto",
    expiresInSeconds: options.expiresIn,
    accessKeyId: options.accessKeyId,
    secretAccessKey: options.secretAccessKey,
    now: new Date(),
    ...(options.requiredHeaders === undefined
      ? {}
      : { requiredHeaders: options.requiredHeaders }),
  });
}
