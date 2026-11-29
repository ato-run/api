import assert from "node:assert/strict";
import { request } from "node:http";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

export async function verifySurfaceGrants(base, directory, ownerCookie, email) {
  const db = new DatabaseSync(join(directory, "coordinator.sqlite"));
  const control = "control.example.invalid";
  const origin = "https://" + control;
  const host = "mail.apps." + control;
  const call = (path, method, headers, body) => new Promise((resolve, reject) => {
    const req = request(base + path, { method, headers: { host: control, ...headers } }, res => {
      const chunks = [];
      res.on("data", chunk => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
    });
    req.on("error", reject);
    req.end(body);
  });
  try {
    const owner = db.prepare("SELECT id FROM user WHERE email=?").get(email).id;
    db.prepare("INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES('test-mail',?,'local_upload','Mail')").run(owner);
    db.exec("INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES('test-schema','test-mail','test-revision','test-artifact')");
    const insert = db.prepare("INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,'test-mail','test-schema',?)");
    insert.run("mail", owner, "mail");
    insert.run("other", "member", "other");
    // A person who goes straight to an app URL is sent to the management
    // origin's Open page. Known and unknown hosts answer alike, and only the
    // host label travels: no path, query, ticket or session value.
    const page = { accept: "text/html,application/xhtml+xml,*/*;q=0.8" };
    const browser = { ...page, "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" };
    const openPage = name => origin + "/apps/open?host=" + name;
    for (const [name, headers] of [["mail", page], ["mail", browser], ["absent", browser], ["other", browser]]) {
      const sent = await call("/inbox?token=secret#x", "GET", { host: name + ".apps." + control, ...headers });
      assert.equal(sent.status, 303);
      assert.equal(sent.headers.location, openPage(name));
      assert.equal(sent.headers["cache-control"], "no-store");
      assert.equal(sent.headers["set-cookie"], undefined);
      assert.equal(sent.body, "");
    }
    // The target never follows what the request claims about itself.
    assert.equal((await call("/", "GET", { host, ...browser, "x-forwarded-host": "evil.invalid",
      origin: "https://evil.invalid", referer: "https://evil.invalid/" })).headers.location, openPage("mail"));
    // Anything that is not a top-level page load is still refused with 403,
    // and the refusal now says why: a machine-readable answer for a client
    // that did not ask for HTML, and a minimal page for one that did.
    const jsonRefusal = JSON.stringify({
      error: "app_session_required",
      open: origin + "/v1/selfhost/surfaces/mail/open",
    });
    const assertHtmlRefusal = (body) => {
      assert.match(body, /^<!doctype html>/);
      assert.match(body, /This app must be opened from Ato\./);
      assert.match(body, new RegExp('href="' + origin + '/"'));
    };
    // A workspace tab's iframe is not navigated anywhere: the gateway answers
    // its own minimal page, which posts the one message the workspace reads.
    // No App content and no management redirect is in it.
    const framed = await call("/", "GET", { host, ...page, "sec-fetch-mode": "navigate", "sec-fetch-dest": "iframe" });
    assert.equal(framed.status, 200);
    assert.equal(framed.headers["cache-control"], "no-store");
    assert.match(
      framed.headers["content-security-policy"],
      /^default-src 'none'; script-src 'nonce-[A-Za-z0-9_-]+'; frame-ancestors https:\/\/control\.example\.invalid$/,
    );
    assert.match(
      framed.body,
      /parent\.postMessage\(\{"type":"ato:app-session-required","instance_id":"mail"\}, "https:\/\/control\.example\.invalid"\)/,
    );
    assert.equal(framed.body.includes("Mail"), false);
    for (const [method, headers, expected] of [
      ["GET", {}, jsonRefusal],
      ["GET", { accept: "application/json" }, jsonRefusal],
      ["GET", { accept: "*/*" }, jsonRefusal],
      ["GET", { ...page, "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" }, "html"],
      ["HEAD", browser, ""],
      ["POST", { ...browser, origin: "https://" + host }, "html"],
      ["DELETE", { ...browser, origin: "https://" + host }, "html"],
    ]) {
      const denied = await call("/", method, { host, ...headers });
      assert.equal(denied.status, 403, method + " " + JSON.stringify(headers));
      assert.equal(denied.headers.location, undefined);
      if (expected === "html") assertHtmlRefusal(denied.body);
      else assert.equal(denied.body, expected);
    }
    assert.equal((await call("/", "GET", { host: "embed.apps." + control, ...browser })).status, 404);
    assert.equal((await call("/__ato/selfhost/open", "GET", { host, ...browser })).status, 404);
    assert.equal((await call("/", "GET", { host: "mail.elsewhere.invalid", ...browser })).status, 421);
    const mint = (id, site = origin) => call("/v1/selfhost/surfaces/" + id + "/open", "POST", { cookie: ownerCookie, origin: site });
    assert.equal((await mint("other")).status, 404);
    assert.equal((await mint("mail", "https://" + host)).status, 403);
    const issued = await mint("mail");
    assert.equal(issued.status, 200);
    const ticket = issued.body.match(/name=ticket value="([a-zA-Z0-9_-]+)"/)?.[1];
    assert.ok(ticket);
    const exchange = (name, site = origin) => call("/__ato/selfhost/open", "POST", {
      host: name, origin: site, "content-type": "application/x-www-form-urlencoded",
    }, "ticket=" + ticket);
    assert.equal((await exchange("other.apps." + control)).status, 403);
    assert.equal((await exchange(host, "https://elsewhere.invalid")).status, 403);
    const accepted = await exchange(host);
    assert.equal(accepted.status, 303);
    assert.equal(accepted.headers.location, "/");
    const [setCookie] = accepted.headers["set-cookie"];
    assert.match(setCookie, /^__Host-ato_app_view=.+; Path=\/;.+; HttpOnly; Secure;/);
    assert.doesNotMatch(setCookie, /domain=/i);
    assert.equal((await exchange(host)).status, 403);
    const cookie = setCookie.split(";")[0];
    assert.equal((await call("/v1/runners", "GET", { cookie })).status, 401);
    assert.equal((await call("/", "GET", { host: "other.apps." + control, cookie })).status, 403);
    assert.equal((await call("/", "GET", { host, cookie: ownerCookie })).status, 403);
    // With no active route, a scoped viewer must still not be able to reach the Coordinator via this origin.
    assert.notEqual((await call("/api/auth/get-session", "GET", { host, cookie })).body.includes(email), true);
    await call("/api/auth/sign-out", "POST", { origin, cookie: ownerCookie, "content-type": "application/json" }, "{}");
    assert.equal((await call("/", "GET", { host, cookie })).status, 403);
    // A session that ended is a page load without one.
    assert.equal((await call("/", "GET", { host, cookie, ...browser })).headers.location, openPage("mail"));
    assert.equal((await call("/", "GET", { host: "other.apps." + control, cookie, ...browser })).headers.location, openPage("other"));
  } finally {
    db.close();
  }
}
