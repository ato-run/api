import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { request as httpRequest } from "node:http";
import { installation } from "./auth-harness.mjs";

const BRANDING = "/v1/selfhost/branding";

// Image bytes are recognised by their magic bytes alone; the fixtures only
// need to be the formats the contract names, plus the ones it refuses.
const PNG = Buffer.from(
  "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489",
  "hex",
);
const JPEG = Buffer.from("ffd8ffe000104a46494600010100000100010000", "hex");
const WEBP = Buffer.concat([
  Buffer.from("RIFF", "latin1"),
  Buffer.from([0x1a, 0x00, 0x00, 0x00]),
  Buffer.from("WEBPVP8 ", "latin1"),
  Buffer.alloc(8),
]);
const ICO = Buffer.concat([
  Buffer.from([0x00, 0x00, 0x01, 0x00, 0x01, 0x00]), // ICO, one image
  Buffer.alloc(16), // its directory entry
  Buffer.from([0x00]), // the image's first byte
]);
const GIF = Buffer.from("4749463839610100010000003b", "hex");
const SVG = Buffer.from(
  '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"></svg>',
);
const OVERSIZE = Buffer.alloc(524289);
PNG.copy(OVERSIZE, 0);

const hashPrefix = (bytes) =>
  createHash("sha256").update(bytes).digest("hex").slice(0, 16);

const emptyBranding = {
  display_name: null,
  page_title: null,
  accent_color: null,
  logo_url: null,
  favicon_url: null,
};

const emptyDescription = {
  display_name: null,
  page_title: null,
  accent_color: null,
  logo: null,
  favicon: null,
  updated_at: null,
};

/** The response as bytes, which the sign-in test's JSON helper cannot do. */
function image(site, path) {
  return new Promise((accept, reject) => {
    const request = httpRequest(
      {
        host: "127.0.0.1",
        port: site.port,
        path,
        method: "GET",
        headers: { host: site.origin.replace(/^https?:\/\//, "") },
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () =>
          accept({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks),
          }),
        );
      },
    );
    request.on("error", reject);
    request.end();
  });
}

const imageHeaders = (response) =>
  Object.fromEntries(
    [
      "content-type",
      "x-content-type-options",
      "content-security-policy",
      "cache-control",
    ].map((name) => [name, response.headers[name]]),
  );

test(
  "the management origin serves the organization's branding before sign-in",
  { timeout: 180000 },
  async (t) => {
    // A real Coordinator and real CLI runs against a fresh installation.
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    const { call, cli, sql } = site;
    const fixture = {};
    for (const [name, bytes] of Object.entries({
      PNG,
      JPEG,
      WEBP,
      ICO,
      GIF,
      SVG,
    }))
      await writeFile(join(site.root, name + ".bin"), bytes);
    fixture.empty = join(site.root, "empty.bin");
    await writeFile(fixture.empty, Buffer.alloc(0));
    await writeFile(join(site.root, "oversize.bin"), OVERSIZE);
    fixture.logo = join(site.root, "PNG.bin");
    fixture.jpeg = join(site.root, "JPEG.bin");
    fixture.webp = join(site.root, "WEBP.bin");
    fixture.ico = join(site.root, "ICO.bin");
    fixture.gif = join(site.root, "GIF.bin");
    fixture.svg = join(site.root, "SVG.bin");
    fixture.oversize = join(site.root, "oversize.bin");

    await site.start();

    const shown = async () => {
      const result = await cli(["show-branding"]);
      assert.equal(result.status, 0, result.stderr);
      return JSON.parse(result.stdout);
    };

    await t.test(
      "nothing is set until the host administrator sets it",
      async () => {
        // No session is sent on any request here: the shell reads this signed out.
        assert.equal((await call("GET", "/v1/runners")).status, 401);
        const answers = await call("GET", BRANDING);
        assert.equal(answers.status, 200);
        assert.equal(answers.headers["cache-control"], "no-cache");
        assert.deepEqual(answers.json, emptyBranding);
        for (const kind of ["logo", "favicon"]) {
          const missing = await image(site, BRANDING + "/" + kind);
          assert.equal(missing.status, 404, kind);
          assert.deepEqual(JSON.parse(missing.body.toString("utf8")), {
            error: "not_found",
          });
        }
        assert.deepEqual(await shown(), emptyDescription);
        assert.equal(
          sql("SELECT count(*) AS n FROM selfhost_branding")[0].n,
          0,
        );
      },
    );

    await t.test(
      "the host sets the name, title and accent colour from the CLI",
      async () => {
        const result = await cli([
          "set-branding",
          "--name",
          "  Acme Research  ",
          "--title",
          "Acme",
          "--accent",
          "#1A2B3C",
        ]);
        assert.equal(result.status, 0, result.stderr);
        const { updated_at, ...stored } = JSON.parse(result.stdout);
        assert.deepEqual(stored, {
          display_name: "Acme Research",
          page_title: "Acme",
          accent_color: "#1a2b3c",
          logo: null,
          favicon: null,
        });
        assert.equal(typeof updated_at, "string");
        const answers = await call("GET", BRANDING);
        assert.deepEqual(answers.json, {
          display_name: "Acme Research",
          page_title: "Acme",
          accent_color: "#1a2b3c",
          logo_url: null,
          favicon_url: null,
        });
        assert.equal(answers.headers["cache-control"], "no-cache");
      },
    );

    await t.test("invalid values are refused and change nothing", async () => {
      const before = (await call("GET", BRANDING)).json;
      const cases = [
        [["--accent", "red"], /Accent colour must be #rrggbb/],
        [["--accent", "#12345"], /Accent colour must be #rrggbb/],
        [["--accent", "#1234567"], /Accent colour must be #rrggbb/],
        [["--name", ""], /Display name must be 1–80 characters/],
        [["--name", "   "], /Display name must be 1–80 characters/],
        [["--name", "x".repeat(81)], /Display name must be 1–80 characters/],
        [
          ["--title", "Acme\nLab"],
          /Page title must not contain control characters/,
        ],
        [["--logo", fixture.svg], /Logo must be a PNG, JPEG or WebP image/],
        [["--logo", fixture.gif], /Logo must be a PNG, JPEG or WebP image/],
        [["--logo", fixture.empty], /Logo must be a PNG, JPEG or WebP image/],
        [["--logo", fixture.oversize], /Logo must be at most 524288 bytes/],
        [["--favicon", fixture.jpeg], /Favicon must be a PNG or ICO image/],
        [["--favicon", fixture.svg], /Favicon must be a PNG or ICO image/],
        [["--color", "#123456"], /Unknown option --color/],
        [["--name"], /Missing value after --name/],
        [
          ["--logo", join(site.root, "nowhere.png")],
          /Cannot read the logo image/,
        ],
      ];
      for (const [args, message] of cases) {
        const refused = await cli(["set-branding", ...args]);
        assert.notEqual(refused.status, 0, JSON.stringify(args));
        assert.match(refused.stderr, message, JSON.stringify(args));
        assert.doesNotMatch(refused.stdout, /"display_name"/);
      }
      // An image from stdin is validated exactly like one from a file, and
      // only one of the two images may read stdin.
      const stdinSvg = await cli(["set-branding", "--logo", "-"], SVG);
      assert.notEqual(stdinSvg.status, 0);
      assert.match(stdinSvg.stderr, /Logo must be a PNG, JPEG or WebP image/);
      const both = await cli(
        ["set-branding", "--logo", "-", "--favicon", "-"],
        PNG,
      );
      assert.notEqual(both.status, 0);
      assert.match(both.stderr, /At most one of --logo and --favicon/);
      for (const args of [
        ["clear-branding", "--colour"],
        ["clear-branding", "--name", "--name"],
      ]) {
        const refused = await cli(args);
        assert.notEqual(refused.status, 0, JSON.stringify(args));
      }
      // Every refusal left the stored branding as it was.
      assert.deepEqual((await call("GET", BRANDING)).json, before);
      assert.equal(sql("SELECT count(*) AS n FROM selfhost_branding")[0].n, 1);
    });

    await t.test(
      "the logo is served with its type, hardened headers and a version",
      async () => {
        const result = await cli(["set-branding", "--logo", fixture.logo]);
        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(JSON.parse(result.stdout).logo, {
          type: "image/png",
          bytes: PNG.length,
          sha256_prefix: hashPrefix(PNG),
        });
        // The fields set earlier are untouched.
        const answers = (await call("GET", BRANDING)).json;
        assert.equal(answers.display_name, "Acme Research");
        assert.equal(answers.logo_url, BRANDING + "/logo?v=" + hashPrefix(PNG));
        assert.equal(answers.favicon_url, null);

        const versioned = await image(site, answers.logo_url);
        assert.equal(versioned.status, 200);
        assert.deepEqual(versioned.body, PNG);
        assert.deepEqual(imageHeaders(versioned), {
          "content-type": "image/png",
          "x-content-type-options": "nosniff",
          "content-security-policy": "default-src 'none'",
          "cache-control": "public, max-age=31536000, immutable",
        });

        // The same bytes without the version, or with another one, are not
        // cacheable: the address has to name what is stored.
        for (const path of [
          BRANDING + "/logo",
          BRANDING + "/logo?v=" + "0".repeat(16),
        ]) {
          const unversioned = await image(site, path);
          assert.equal(unversioned.status, 200, path);
          assert.deepEqual(unversioned.body, PNG, path);
          assert.equal(unversioned.headers["cache-control"], "no-cache", path);
          assert.equal(unversioned.headers["content-type"], "image/png");
        }

        // A replacement changes the address; the old one stops being immutable.
        assert.equal(
          (await cli(["set-branding", "--logo", fixture.jpeg])).status,
          0,
        );
        const replaced = (await call("GET", BRANDING)).json;
        assert.equal(
          replaced.logo_url,
          BRANDING + "/logo?v=" + hashPrefix(JPEG),
        );
        assert.equal(
          (await image(site, answers.logo_url)).headers["cache-control"],
          "no-cache",
        );
        const current = await image(site, replaced.logo_url);
        assert.deepEqual(current.body, JPEG);
        assert.equal(current.headers["content-type"], "image/jpeg");
        assert.equal(
          (await cli(["set-branding", "--logo", fixture.webp])).status,
          0,
        );
        const webp = await image(
          site,
          (await call("GET", BRANDING)).json.logo_url,
        );
        assert.deepEqual(webp.body, WEBP);
        assert.equal(webp.headers["content-type"], "image/webp");
      },
    );

    await t.test(
      "the favicon accepts PNG and ICO, and stdin is an image source",
      async () => {
        const png = await cli(["set-branding", "--favicon", fixture.logo]);
        assert.equal(png.status, 0, png.stderr);
        let answers = (await call("GET", BRANDING)).json;
        assert.equal(
          answers.favicon_url,
          BRANDING + "/favicon?v=" + hashPrefix(PNG),
        );
        let served = await image(site, answers.favicon_url);
        assert.deepEqual(
          [served.status, served.headers["content-type"], served.body],
          [200, "image/png", PNG],
        );
        const ico = await cli(["set-branding", "--favicon", "-"], ICO);
        assert.equal(ico.status, 0, ico.stderr);
        assert.deepEqual(JSON.parse(ico.stdout).favicon, {
          type: "image/x-icon",
          bytes: ICO.length,
          sha256_prefix: hashPrefix(ICO),
        });
        answers = (await call("GET", BRANDING)).json;
        assert.equal(
          answers.favicon_url,
          BRANDING + "/favicon?v=" + hashPrefix(ICO),
        );
        served = await image(site, answers.favicon_url);
        assert.deepEqual(
          [served.status, served.headers["content-type"], served.body],
          [200, "image/x-icon", ICO],
        );
        // A different logo does not disturb the favicon.
        assert.equal(
          answers.logo_url,
          BRANDING + "/logo?v=" + hashPrefix(WEBP),
        );
      },
    );

    await t.test(
      "clear-branding removes only the named fields, then everything",
      async () => {
        const nameOnly = await cli(["clear-branding", "--name"]);
        assert.equal(nameOnly.status, 0, nameOnly.stderr);
        let stored = JSON.parse(nameOnly.stdout);
        assert.deepEqual(
          [stored.display_name, stored.page_title, stored.accent_color],
          [null, "Acme", "#1a2b3c"],
        );
        assert.ok(stored.logo);
        assert.ok(stored.favicon);
        assert.equal((await call("GET", BRANDING)).json.display_name, null);

        const logoOnly = await cli(["clear-branding", "--logo"]);
        stored = JSON.parse(logoOnly.stdout);
        assert.equal(stored.logo, null);
        assert.ok(stored.favicon);
        assert.equal((await image(site, BRANDING + "/logo")).status, 404);
        assert.equal((await image(site, BRANDING + "/favicon")).status, 200);
        assert.equal(
          sql("SELECT count(*) AS n FROM selfhost_branding")[0].n,
          1,
        );

        // No flag removes the row and returns to the defaults.
        const reset = await cli(["clear-branding"]);
        assert.equal(reset.status, 0, reset.stderr);
        assert.deepEqual(JSON.parse(reset.stdout), emptyDescription);
        assert.equal(
          sql("SELECT count(*) AS n FROM selfhost_branding")[0].n,
          0,
        );
        assert.deepEqual((await call("GET", BRANDING)).json, emptyBranding);
        for (const kind of ["logo", "favicon"])
          assert.equal((await image(site, BRANDING + "/" + kind)).status, 404);
        // Clearing an installation that has nothing stored is not an error.
        const again = await cli(["clear-branding"]);
        assert.equal(again.status, 0, again.stderr);
        assert.deepEqual(JSON.parse(again.stdout), emptyDescription);
      },
    );
  },
);

test(
  "a no_auth installation serves the same branding before sign-in",
  { timeout: 120000 },
  async (t) => {
    const site = await installation(
      t,
      { ATO_AUTH_METHODS: "no_auth" },
      { origin: (port) => "http://localhost:" + port },
    );
    // Delivered in two parts with a pause, as `docker exec -i` over ssh does:
    // the whole image must still arrive (a synchronous read failed with EAGAIN).
    const half = Math.floor(PNG.length / 2);
    const set = await site.cli(
      ["set-branding", "--name", "Homelab", "--logo", "-"],
      [PNG.subarray(0, half), PNG.subarray(half)],
    );
    assert.equal(set.status, 0, set.stderr);
    assert.equal(JSON.parse(set.stdout).logo.sha256_prefix, hashPrefix(PNG));
    await site.start();
    assert.deepEqual((await site.call("GET", "/v1/selfhost/auth")).json, {
      methods: ["no_auth"],
      auto: ["no_auth"],
    });
    // Still signed out: the branding is not behind any method.
    assert.equal((await site.call("GET", "/v1/runners")).status, 401);
    const answers = await site.call("GET", BRANDING);
    assert.equal(answers.status, 200);
    assert.equal(answers.headers["cache-control"], "no-cache");
    assert.deepEqual(answers.json, {
      display_name: "Homelab",
      page_title: null,
      accent_color: null,
      logo_url: BRANDING + "/logo?v=" + hashPrefix(PNG),
      favicon_url: null,
    });
    const served = await image(site, answers.json.logo_url);
    assert.equal(served.status, 200);
    assert.deepEqual(served.body, PNG);
  },
);
