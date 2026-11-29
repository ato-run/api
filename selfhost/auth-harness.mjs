// Shared by the sign-in tests: one real Coordinator process per test, reached
// over its own listening sockets. Nothing here leaves the loopback interface.
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer as createTcpServer } from "node:net";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { request as httpRequest } from "node:http";

export const script = resolve("dist/selfhost/server.mjs");
const temporary = resolve(".tmp");

export async function reservePort() {
  const reserved = createTcpServer();
  reserved.listen(0, "127.0.0.1");
  await once(reserved, "listening");
  const value = reserved.address().port;
  await new Promise((done) => reserved.close(done));
  return value;
}

/** Cookies a browser would hold for the management origin. */
export function cookieJar() {
  const values = new Map();
  return {
    store(response) {
      for (const line of response.headers["set-cookie"] ?? []) {
        const [pair, ...attributes] = line.split(";");
        const at = pair.indexOf("=");
        const name = pair.slice(0, at).trim();
        const expired = attributes.some((item) => /^\s*max-age=0\s*$/i.test(item));
        if (expired || !pair.slice(at + 1)) values.delete(name);
        else values.set(name, pair.slice(at + 1));
      }
      return this;
    },
    header() {
      return [...values].map(([name, value]) => `${name}=${value}`).join("; ");
    },
    has: (name) => values.has(name),
    get: (name) => values.get(name),
  };
}

/**
 * A fresh installation with one registered owner. `logs()` returns everything
 * every process of this installation printed; `secrets` collects values that
 * must never appear there.
 */
export async function installation(t, settings = {}, options = {}) {
  await mkdir(temporary, { recursive: true });
  // Short: a Unix socket path inside it must fit in 104 bytes.
  const root = await mkdtemp(join(temporary, "at-"));
  const port = await reservePort();
  const host = options.host ?? "control.example.invalid";
  const origin =
    typeof options.origin === "function"
      ? options.origin(port)
      : (options.origin ?? "https://" + host);
  const email = "owner@example.invalid";
  const password = randomBytes(24).toString("hex");
  const env = {
    PATH: process.env.PATH,
    ATO_PUBLIC_ORIGIN: origin,
    ATO_DATA_DIR: join(root, "data"),
    PORT: String(port),
    ...(typeof settings === "function" ? settings(root) : settings),
  };
  const secrets = new Set([password]);
  let logs = "";
  // `shown` marks a command whose purpose is to print a secret to the
  // operator's terminal; its standard output is not a log.
  const cli = (args, input, overrides = {}, shown = false) =>
    new Promise((accept, reject) => {
      const child = spawn(process.execPath, [script, ...args], {
        env: { ...env, ...overrides },
        stdio: ["pipe", "pipe", "pipe"],
      });
      const result = { stdout: "", stderr: "" };
      child.stdout.on("data", (data) => (result.stdout += data));
      child.stderr.on("data", (data) => (result.stderr += data));
      child.once("error", reject);
      child.once("close", (status) => {
        logs += (shown ? "" : result.stdout) + result.stderr;
        accept({ ...result, status });
      });
      // An array is written one part at a time with a pause between, the way
      // `docker exec -i` over ssh delivers stdin: still open and not yet full
      // when the command starts reading.
      if (Array.isArray(input)) {
        (async () => {
          for (const part of input) {
            child.stdin.write(part);
            await new Promise((done) => setTimeout(done, 150));
          }
          child.stdin.end();
        })().catch(reject);
      } else child.stdin.end(input ?? "");
    });
  let server;
  async function stop() {
    if (!server || server.exitCode !== null || server.signalCode !== null) return;
    const ended = once(server, "exit");
    server.kill();
    await ended;
  }
  async function start(overrides = {}) {
    await stop();
    const child = spawn(process.execPath, [script], {
      env: { ...env, ...overrides },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let output = "";
    child.stderr.on("data", (data) => {
      logs += data;
      output += data;
    });
    const ready = new Promise((accept, reject) => {
      child.once("error", reject);
      child.once("exit", () => reject(new Error(output)));
      child.stdout.on("data", (data) => {
        logs += data;
        output += data;
        if (/listening on port/.test(output)) accept();
      });
    });
    server = child;
    await ready;
  }
  t.after(async () => {
    await stop();
    await rm(root, { recursive: true, force: true });
  });
  /**
   * One HTTP request. `via` chooses the connection: `{ socketPath }` for a
   * Unix socket or `{ localAddress }` to come from another loopback address.
   */
  const call = (method, path, body, headers = {}, via = {}) =>
    new Promise((accept, reject) => {
      const req = httpRequest(
        {
          ...(via.socketPath
            ? { socketPath: via.socketPath }
            : { host: "127.0.0.1", port, localAddress: via.localAddress }),
          path,
          method,
          headers: {
            host: origin.replace(/^https?:\/\//, ""),
            ...(method === "GET"
              ? {}
              : { origin, "content-type": "application/json" }),
            ...headers,
          },
        },
        (res) => {
          let text = "";
          res.setEncoding("utf8");
          res.on("data", (chunk) => (text += chunk));
          res.on("end", () => {
            let json = null;
            try {
              json = JSON.parse(text);
            } catch {}
            accept({ status: res.statusCode, headers: res.headers, text, json });
          });
        },
      );
      req.on("error", reject);
      req.end(body === undefined ? undefined : JSON.stringify(body));
    });
  function sql(statement, ...args) {
    const handle = new DatabaseSync(join(env.ATO_DATA_DIR, "coordinator.sqlite"));
    try {
      return handle.prepare(statement).all(...args);
    } finally {
      handle.close();
    }
  }
  const cookiePrefix = origin.startsWith("https://") ? "__Host-ato" : "ato-local";
  const created = await cli(["create-owner", email], password + "\n");
  assert.equal(created.status, 0, created.stderr);
  return {
    root,
    env,
    port,
    host,
    origin,
    email,
    password,
    secrets,
    cookiePrefix,
    cli,
    start,
    stop,
    call,
    sql,
    logs: () => logs,
    resetLimits: () => sql("DELETE FROM managed_cloud_mvp_rate_limits"),
    signedIn: async (cookie, via) =>
      (await call("GET", "/v1/runners", undefined, { cookie }, via)).status === 200,
    /**
     * A live management-MCP OAuth access token for one person, written
     * directly as the consent flow would have written it: a client, a
     * connection bound to this installation's resource, and an access token.
     * Tests that exercise a tool's behaviour rather than the authorization
     * flow use this to act as a person over /v1/mcp, which now accepts only
     * the OAuth access token.
     */
    mcpAccessToken(userId, { scopes = "apps:read apps:write instance_access:request instance_data:read instance_operations:execute" } = {}) {
      const access = "ato_mcp_at_" + randomBytes(32).toString("base64url");
      const clientId = "mcp_client_test_" + randomBytes(8).toString("hex");
      const connectionId = "mcp_conn_test_" + randomBytes(8).toString("hex");
      const timestamp = Math.floor(Date.now() / 1000);
      const tokenHash = createHash("sha256")
        .update(access)
        .digest("base64url");
      sql(
        "INSERT INTO mcp_oauth_clients(id,name,redirect_uris,auth_method,secret_hash,scopes,created_at) VALUES (?,?,'[\"http://127.0.0.1/callback\"]','none',NULL,?,?)",
        clientId,
        "Test AI",
        scopes,
        timestamp,
      );
      sql(
        "INSERT INTO mcp_oauth_connections(id,user_id,client_id,scopes,resource,created_at,expires_at) VALUES (?,?,?,?,?,?,?)",
        connectionId,
        userId,
        clientId,
        scopes,
        origin + "/v1/mcp",
        timestamp,
        timestamp + 86400,
      );
      sql(
        "INSERT INTO mcp_oauth_tokens(hash,connection_id,kind,expires_at) VALUES (?,?,'access',?)",
        tokenHash,
        connectionId,
        timestamp + 900,
      );
      return access;
    },
    /** The session cookie a response issued, as a `Cookie` header value. */
    sessionCookie(response) {
      const line = response.headers["set-cookie"]?.find((value) =>
        value.startsWith(cookiePrefix + ".session_token="),
      );
      if (!line) return undefined;
      const value = line.split(";")[0];
      secrets.add(decodeURIComponent(value.slice(value.indexOf("=") + 1)).split(".")[0]);
      return value;
    },
    /** Every value registered as secret must be absent from every log line. */
    assertNoSecretsLogged() {
      for (const secret of secrets)
        assert.ok(!logs.includes(secret), "a secret value reached the logs");
    },
  };
}
