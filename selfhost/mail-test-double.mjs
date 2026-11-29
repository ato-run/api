// Test doubles for the SMTP sender, shared by the sign-in and invitation
// tests: a CA and a certificate for localhost, and an in-process mail server
// the Coordinator submits to over loopback. Nothing here leaves this machine.
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer as createTcpServer } from "node:net";
import { createSecureContext, TLSSocket } from "node:tls";
import { readFile, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { join } from "node:path";

export function openssl(cwd, ...args) {
  const result = spawnSync("openssl", args, { cwd, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
}

/** A CA and a certificate for `localhost`, both created for this run only. */
export async function testAuthority(dir) {
  await writeFile(
    join(dir, "ca.cnf"),
    "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=Ato test CA\n[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
  );
  await writeFile(join(dir, "leaf.cnf"), "subjectAltName=DNS:localhost\n");
  openssl(dir, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
    "-keyout", "ca.key", "-out", "ca.pem", "-config", "ca.cnf");
  openssl(dir, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key",
    "-out", "leaf.csr", "-subj", "/CN=localhost");
  openssl(dir, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey",
    "ca.key", "-CAcreateserial", "-days", "2", "-out", "leaf.pem", "-extfile",
    "leaf.cnf");
  return {
    ca: join(dir, "ca.pem"),
    context: createSecureContext({
      key: await readFile(join(dir, "leaf.key")),
      cert: await readFile(join(dir, "leaf.pem")),
    }),
  };
}

/** An in-process mail server. Nothing here leaves the loopback interface. */
export async function fakeSmtp(context, { implicit, username, password }) {
  const state = { messages: [], logins: 0, plaintextCredentials: false };
  function serve(socket, secure) {
    let authenticated = false;
    let login;
    let message;
    let pending = "";
    const send = (line) => socket.write(line + "\r\n");
    const accept = (user, pass) => {
      if (!secure) state.plaintextCredentials = true;
      authenticated = user === username && pass === password;
      if (authenticated) state.logins += 1;
      send(authenticated ? "235 ok" : "535 authentication failed");
    };
    const decode = (value) => Buffer.from(value, "base64").toString("utf8");
    function handle(line) {
      if (message) {
        if (line === ".") {
          state.messages.push(message);
          message = undefined;
          send("250 queued");
        } else message.data += line.replace(/^\.\./, ".") + "\n";
        return;
      }
      if (login) {
        if (login.user === undefined) {
          login.user = decode(line);
          send("334 UGFzc3dvcmQ6");
        } else {
          accept(login.user, decode(line));
          login = undefined;
        }
        return;
      }
      const [verb, ...rest] = line.split(" ");
      const argument = rest.join(" ");
      switch (verb.toUpperCase()) {
        case "EHLO":
          send("250-localhost");
          if (!secure) send("250-STARTTLS");
          send("250 AUTH PLAIN LOGIN");
          break;
        case "STARTTLS": {
          send("220 go ahead");
          socket.removeAllListeners("data");
          const upgraded = new TLSSocket(socket, {
            isServer: true,
            secureContext: context,
          });
          upgraded.on("error", () => {});
          serve(upgraded, true);
          break;
        }
        case "AUTH":
          if (rest[0] === "PLAIN") {
            const [, user, pass] = decode(rest[1]).split("\0");
            accept(user, pass);
          } else {
            login = {};
            send("334 VXNlcm5hbWU6");
          }
          break;
        case "MAIL":
          if (!authenticated) send("530 authentication required");
          else {
            message = undefined;
            state.from = argument;
            send("250 ok");
          }
          break;
        case "RCPT":
          if (/<refused@/.test(argument)) send("550 no such mailbox");
          else {
            state.to = argument;
            send("250 ok");
          }
          break;
        case "DATA":
          message = { from: state.from, to: state.to, data: "" };
          send("354 end with a dot");
          break;
        case "QUIT":
          send("221 bye");
          socket.end();
          break;
        default:
          send("502 not implemented");
      }
    }
    socket.on("error", () => {});
    socket.on("data", (chunk) => {
      pending += chunk.toString("utf8");
      let end;
      while ((end = pending.indexOf("\r\n")) >= 0) {
        const line = pending.slice(0, end);
        pending = pending.slice(end + 2);
        handle(line);
      }
    });
    if (!secure || implicit) send("220 localhost ESMTP");
  }
  const server = createTcpServer((socket) => {
    if (!implicit) return serve(socket, false);
    const secured = new TLSSocket(socket, { isServer: true, secureContext: context });
    secured.on("error", () => {});
    secured.once("secure", () => serve(secured, true));
  });
  server.listen(0, "localhost");
  await once(server, "listening");
  return {
    state,
    port: server.address().port,
    async mail() {
      for (let attempt = 0; attempt < 100 && !state.messages.length; attempt++)
        await new Promise((done) => setTimeout(done, 20));
      return state.messages.shift();
    },
    close: () => new Promise((done) => server.close(done)),
  };
}
