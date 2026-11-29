import { z } from "zod";

/** Credential-free public repository URL used by both source entry points. */
export const githubUrlSchema = z
  .string()
  .url()
  .max(2048)
  .transform((value, ctx) => {
    const parsed = new URL(value);
    if (
      parsed.protocol !== "https:" ||
      parsed.hostname.toLowerCase() !== "github.com" ||
      parsed.username ||
      parsed.password ||
      parsed.port ||
      parsed.search ||
      parsed.hash
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "Use a credential-free https://github.com URL.",
      });
      return z.NEVER;
    }
    const segments = parsed.pathname.split("/").filter(Boolean);
    if (segments.length !== 2) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "Use https://github.com/<owner>/<repo>.",
      });
      return z.NEVER;
    }
    const owner = segments[0];
    const repo = segments[1].replace(/\.git$/i, "");
    if (
      !/^[A-Za-z0-9_.-]{1,100}$/.test(owner) ||
      !/^[A-Za-z0-9_.-]{1,100}$/.test(repo) ||
      owner === "." ||
      owner === ".." ||
      repo === "." ||
      repo === ".."
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "GitHub owner or repository is invalid.",
      });
      return z.NEVER;
    }
    return {
      owner,
      repo,
      canonicalRepository: `https://github.com/${owner}/${repo}`,
    };
  });
