import type { SourceFile } from "./input";
import { SourceServiceError } from "./service";

/** Disclosure policy only. Never apply content heuristics to Formation intake,
 * or redact bytes and misrepresent the immutable authoring source. */
export function assertSourceTreeDisclosable(
  files: readonly SourceFile[],
): void {
  for (const file of files) {
    const content = new TextDecoder().decode(file.bytes);
    if (
      /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/u.test(content) ||
      /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/u.test(content) ||
      /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b/u.test(
        content,
      )
    )
      throw new SourceServiceError("source_contains_secrets");
    const assignments = content.matchAll(
      /\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|private[_-]?key|aws_secret_access_key)["']?\s*[:=]\s*(["'`])([^"'`\r\n]{8,})\1/giu,
    );
    for (const match of assignments) {
      const value = match[2].trim();
      // Whole-value placeholders only; never suppress other secrets in the file.
      if (
        /^(?:YOUR_[A-Z0-9_]+|REPLACE_ME|REPLACE_WITH_[A-Z0-9_]+|example[^\r\n]*|changeme[^\r\n]*|\$\{[A-Z_][A-Z0-9_]*\})$/iu.test(
          value,
        )
      )
        continue;
      throw new SourceServiceError("source_contains_secrets");
    }
  }
}
