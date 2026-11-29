/** A portable verification refusal, carrying the typed code and HTTP status
 * the route answers with. */
export class CurationError extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 403 | 404 | 409 = 409,
  ) {
    super(code);
  }
}
