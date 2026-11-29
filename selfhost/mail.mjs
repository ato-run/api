import { connect as connectTcp } from "node:net";
import { connect as connectTls, rootCertificates } from "node:tls";
import { randomBytes } from "node:crypto";
import { mailAddress } from "./auth-config.mjs";

/** A delivery failure. `kind` is safe to log; server text never is. */
export class MailError extends Error {
  constructor(kind) {
    super("Mail delivery failed: " + kind);
    this.kind = kind;
  }
}

const tlsFailures =
  /^(?:CERT_|UNABLE_TO_|DEPTH_ZERO_|SELF_SIGNED_|ERR_TLS_|ERR_SSL_|EPROTO|HOSTNAME_MISMATCH)/;

function failure(error) {
  if (error instanceof MailError) return error;
  const code = String(error?.code ?? "");
  if (tlsFailures.test(code)) return new MailError("tls_failed");
  return new MailError("connect_failed");
}

/**
 * Submit one plain-text message over SMTP. TLS is always verified against the
 * public roots plus the operator's optional CA, and credentials are sent only
 * after the TLS session is established.
 */
export async function sendMail(settings, { to, subject, text }, timeout = 20_000) {
  if (!mailAddress.test(to) || to.length > 254)
    throw new MailError("recipient_rejected");
  if (/[\r\n]/.test(subject)) throw new MailError("protocol");
  const secure = {
    host: settings.host,
    port: settings.port,
    servername: settings.host,
    rejectUnauthorized: true,
    minVersion: "TLSv1.2",
    ...(settings.ca ? { ca: [...rootCertificates, settings.ca] } : {}),
  };
  let socket;
  let buffer = "";
  let wake;
  let fault;
  const lines = [];
  let detach = () => {};
  function attach() {
    buffer = "";
    const current = socket;
    function read(chunk) {
      buffer += chunk;
      if (buffer.length > 65536) fault = new MailError("protocol");
      let end;
      while ((end = buffer.indexOf("\n")) >= 0) {
        lines.push(buffer.slice(0, end).replace(/\r$/, ""));
        buffer = buffer.slice(end + 1);
      }
      wake?.();
    }
    function closed() {
      fault ??= new MailError("connection_closed");
      wake?.();
    }
    current.setEncoding("latin1");
    current.on("data", read);
    current.on("close", closed);
    detach = () => {
      current.off("data", read);
      current.off("close", closed);
    };
  }
  function open(next, event) {
    socket = next;
    return new Promise((accept, reject) => {
      next.once(event, accept);
      next.on("error", (error) => {
        fault ??= failure(error);
        reject(fault);
        wake?.();
      });
    });
  }
  /** Read one reply; returns its code and the text after each code. */
  async function reply() {
    const text = [];
    for (;;) {
      while (!lines.length) {
        if (fault) throw fault;
        await new Promise((done) => (wake = done));
        wake = undefined;
      }
      const line = lines.shift();
      const match = /^(\d{3})([ -])(.*)$/.exec(line);
      if (!match) throw new MailError("protocol");
      text.push(match[3]);
      if (match[2] === " ") return { code: Number(match[1]), text };
    }
  }
  async function command(line, expected, kind) {
    socket.write(line + "\r\n");
    const answer = await reply();
    if (answer.code !== expected) throw new MailError(kind);
    return answer;
  }
  const name = settings.from.split("@")[1];
  async function deliver() {
    if (settings.tls === "implicit") {
      await open(connectTls(secure), "secureConnect");
    } else {
      await open(
        connectTcp({ host: settings.host, port: settings.port }),
        "connect",
      );
    }
    attach();
    if ((await reply()).code !== 220) throw new MailError("protocol");
    let hello = await command("EHLO " + name, 250, "protocol");
    if (settings.tls === "starttls") {
      if (!hello.text.some((item) => item.toUpperCase() === "STARTTLS"))
        throw new MailError("tls_failed");
      await command("STARTTLS", 220, "tls_failed");
      // Anything buffered before the handshake was not authenticated.
      if (lines.length || buffer) throw new MailError("protocol");
      detach();
      await open(
        connectTls({ ...secure, socket, host: undefined, port: undefined }),
        "secureConnect",
      );
      attach();
      hello = await command("EHLO " + name, 250, "protocol");
    }
    const mechanisms = hello.text
      .map((item) => item.toUpperCase().split(/[ =]+/))
      .find((item) => item[0] === "AUTH");
    const encode = (value) => Buffer.from(value, "utf8").toString("base64");
    if (mechanisms?.includes("PLAIN")) {
      await command(
        "AUTH PLAIN " + encode(`\0${settings.username}\0${settings.password}`),
        235,
        "auth_failed",
      );
    } else if (mechanisms?.includes("LOGIN")) {
      await command("AUTH LOGIN", 334, "auth_failed");
      await command(encode(settings.username), 334, "auth_failed");
      await command(encode(settings.password), 235, "auth_failed");
    } else {
      throw new MailError("auth_unsupported");
    }
    await command(`MAIL FROM:<${settings.from}>`, 250, "sender_rejected");
    await command(`RCPT TO:<${to}>`, 250, "recipient_rejected");
    await command("DATA", 354, "message_rejected");
    const body = text
      .replace(/\r?\n/g, "\r\n")
      .replace(/^\./gm, "..");
    await command(
      [
        `From: Ato <${settings.from}>`,
        `To: <${to}>`,
        `Subject: ${subject}`,
        `Date: ${new Date().toUTCString().replace("GMT", "+0000")}`,
        `Message-ID: <${randomBytes(16).toString("hex")}@${name}>`,
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: 8bit",
        "Auto-Submitted: auto-generated",
        "",
        body,
        ".",
      ].join("\r\n"),
      250,
      "message_rejected",
    );
    socket.write("QUIT\r\n");
  }
  let timer;
  try {
    await Promise.race([
      deliver(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new MailError("timeout")), timeout);
      }),
    ]);
  } catch (error) {
    throw failure(error);
  } finally {
    clearTimeout(timer);
    socket?.destroy();
  }
}
