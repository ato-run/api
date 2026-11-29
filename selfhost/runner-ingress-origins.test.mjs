/**
 * The Runner ingress origins the Coordinator admits.
 *
 * A guest may run several single-slot Runners, each on its own origin. The
 * gateway dials an App through the origin its route names and refuses any
 * other, so this parse decides whether a configuration typo refuses startup or
 * leaves an App answering 503. The helper is exercised in the built bundle,
 * the form the Coordinator actually runs.
 */
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { buildSelfhost } from "./build.mjs";

const root = resolve(".");

/** The helper, bundled on its own so a test calls built code. */
async function originsBundle() {
  await mkdir(join(root, ".tmp"), { recursive: true });
  const directory = await mkdtemp(join(root, ".tmp/origins-"));
  const entry = join(directory, "origins-entry.mjs");
  await writeFile(
    entry,
    "export { runnerIngressOrigins } from " +
      JSON.stringify(join(root, "selfhost/runner-ingress-origins.ts")) +
      ";",
  );
  const output = join(directory, "bundle");
  await buildSelfhost({
    entryPoint: entry,
    outputDir: output,
    metafilePath: undefined,
  });
  const bundle = await import(
    pathToFileURL(join(output, "origins-entry.mjs")).href
  );
  return { bundle, directory };
}

test("Runner ingress origins", { timeout: 120000 }, async (t) => {
  const { bundle, directory } = await originsBundle();
  const parse = bundle.runnerIngressOrigins;
  try {
    await t.test("with only the single value, it is the whole set", () => {
      assert.deepEqual(
        [...parse("https://runner.example.invalid", undefined)],
        ["https://runner.example.invalid"],
      );
    });

    await t.test("the list admits every origin, spaces after commas included", () => {
      assert.deepEqual(
        [
          ...parse(
            undefined,
            "https://runner-1.example.invalid:8445, https://runner-2.example.invalid:8446",
          ),
        ],
        [
          "https://runner-1.example.invalid:8445",
          "https://runner-2.example.invalid:8446",
        ],
      );
    });

    await t.test("an origin named by both is admitted once", () => {
      assert.deepEqual(
        [
          ...parse(
            "https://runner.example.invalid",
            "https://runner.example.invalid,https://runner-2.example.invalid:8446",
          ),
        ],
        [
          "https://runner.example.invalid",
          "https://runner-2.example.invalid:8446",
        ],
      );
    });

    await t.test("with neither variable set, no origin is admitted", () => {
      assert.equal(parse(undefined, undefined).size, 0);
      assert.equal(parse("", "").size, 0);
    });

    await t.test("an invalid entry refuses startup naming its variable", () => {
      assert.throws(
        () => parse("http://runner.example.invalid", undefined),
        (error) => {
          assert.match(error.message, /ATO_RUNNER_INGRESS_ORIGIN/);
          assert.match(error.message, /http:\/\/runner\.example\.invalid/);
          return true;
        },
      );
      for (const entry of [
        "runner.example.invalid",
        "https://runner.example.invalid/",
        "https://runner.example.invalid/path",
      ])
        assert.throws(
          () =>
            parse(
              undefined,
              "https://runner-1.example.invalid:8445," + entry,
            ),
          (error) => {
            assert.match(error.message, /ATO_RUNNER_INGRESS_ORIGINS/);
            assert.equal(error.message.includes(entry), true, error.message);
            return true;
          },
          entry,
        );
    });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
