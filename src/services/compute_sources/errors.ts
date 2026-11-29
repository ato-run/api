export class SourceServiceError extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 404 | 409 | 410 | 413 | 429 | 503 = 400,
    readonly details?: Record<string, unknown>,
  ) {
    super(code);
  }
}
