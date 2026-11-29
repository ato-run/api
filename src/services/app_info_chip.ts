/**
 * The Ato "App info" chip on a Public App.
 *
 * A Public link opens straight into the App with no landing page, so the only
 * place a visitor can see what they are in — whose App, shared or separate,
 * temporary rather than installed — is on the App itself. The chip is small,
 * fixed to the top-right safe area, and opens a sheet on demand; it is App
 * info, not a consent step, and it never blocks the App.
 *
 * Public is free and carries the chip. Hiding it is the paid capability: the
 * link must have been minted with `hide_ato_branding`, AND its creator must
 * still hold a paid entitlement when the App is served, so a lapsed plan
 * brings the chip back rather than keeping a free white-label forever.
 *
 * Presentation only. Nothing here grants, extends or reads App authority; the
 * chip is resolved strictly after the Public authority gate in app_proxy.
 * An Ato app window provides its own Info control. A verified parent-window
 * acknowledgement suppresses this duplicate only inside that frame.
 */

import { eq } from "drizzle-orm";

import type { Database } from "../db";
import { user as userTable } from "../db/schema";
import { platformPorts } from "../core/platform_ports";
import type { GuestInviteAppAuthority } from "./guest_app_view";

export const APP_INFO_CHIP_BRIDGE_PATH = "__ato/app-info-chip-v1.js";
export const APP_INFO_PATH = "/__ato/app-info";

export interface PublicAppInfo {
  appName: string;
  creatorName: string;
  mode: "separate_copy" | "shared_instance";
  openUrl: string;
}

/** Whether this Public view shows the Ato chip. */
export async function publicViewShowsAtoChip(
  db: Database,
  authority: GuestInviteAppAuthority,
): Promise<boolean> {
  if (!authority.inviteHidesAtoBranding) return true;
  return (
    (await platformPorts().entitlements.activePlan(
      db,
      authority.inviteCreatedByUserId,
    )) === null
  );
}

/** First name only, never an email — the same rule as the invite preview. */
async function creatorNameOf(db: Database, userId: string): Promise<string> {
  const [row] = await db
    .select({ name: userTable.name })
    .from(userTable)
    .where(eq(userTable.id, userId))
    .limit(1);
  const name = (row?.name ?? "").trim();
  return name ? name.split(/\s+/)[0] : "Someone";
}

export async function resolvePublicAppInfo(
  db: Database,
  params: {
    authority: GuestInviteAppAuthority;
    appName: string;
    atoOrigin: string;
  },
): Promise<PublicAppInfo> {
  return {
    appName: params.appName,
    creatorName: await creatorNameOf(
      db,
      params.authority.inviteCreatedByUserId,
    ),
    mode:
      params.authority.inviteMode === "separate_copy"
        ? "separate_copy"
        : "shared_instance",
    openUrl: `${params.atoOrigin.replace(/\/+$/, "")}/`,
  };
}

/**
 * The chip itself. Rendered in a closed shadow root so an App's CSS cannot
 * restyle it and its styles cannot leak into the App. Data comes from the
 * same-origin, authority-gated JSON endpoint, never from inline HTML, so no
 * App-provided CSP has to allow inline script.
 */
export const APP_INFO_CHIP_BRIDGE_JS = String.raw`
(function () {
  "use strict";
  if (window.__atoAppInfoChip) return;
  window.__atoAppInfoChip = true;
  var shellOrigins = [];
  var inAtoFrame = false;
  var frameTimer = null;
  function frameResult(event) {
    if (event.source !== window.parent || shellOrigins.indexOf(event.origin) === -1) return;
    if (!event.data || event.data.type !== "ato:app-info:frame-result" || event.data.embedded !== true) return;
    inAtoFrame = true;
    clearTimeout(frameTimer);
    window.removeEventListener("message", frameResult);
    var host = document.querySelector("ato-app-info");
    if (host) host.remove();
  }

  var CSS = [
    ":host{all:initial}",
    ".chip{position:fixed;top:calc(env(safe-area-inset-top,0px) + 10px);right:calc(env(safe-area-inset-right,0px) + 10px);z-index:2147483646;display:inline-flex;align-items:center;gap:6px;box-sizing:border-box;min-height:44px;min-width:44px;padding:8px 12px;border:1px solid rgba(15,23,42,.12);border-radius:999px;background:rgba(255,255,255,.92);color:#0f172a;font:600 12px/1.2 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;box-shadow:0 2px 8px rgba(15,23,42,.12);cursor:pointer}",
    ".brand{display:inline-flex;align-items:center;gap:2px}",
    ".brand .icon{display:block;width:18px;height:18px;object-fit:contain}",
    ".brand .word{display:block;width:auto;height:15px;transform:translateY(-.6px)}",
    ".chip span{color:#475569;font-weight:500}",
    ".scrim{position:fixed;inset:0;z-index:2147483646;background:rgba(15,23,42,.36)}",
    ".sheet{position:fixed;left:0;right:0;bottom:0;z-index:2147483647;box-sizing:border-box;max-width:480px;margin:0 auto;padding:20px 20px calc(env(safe-area-inset-bottom,0px) + 20px);border-radius:18px 18px 0 0;background:#fff;color:#0f172a;font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;box-shadow:0 -12px 40px rgba(15,23,42,.2)}",
    ".sheet h2{margin:0 0 12px;font-size:17px;font-weight:700;overflow-wrap:anywhere}",
    ".sheet dl{display:grid;grid-template-columns:auto 1fr;gap:6px 14px;margin:0 0 12px}",
    ".sheet dt{color:#64748b}",
    ".sheet dd{margin:0;font-weight:600;overflow-wrap:anywhere}",
    ".sheet p{margin:0 0 8px;color:#334155}",
    ".actions{display:flex;justify-content:flex-end;gap:10px;margin-top:14px}",
    ".actions a,.actions button{box-sizing:border-box;min-height:44px;display:inline-flex;align-items:center;padding:8px 14px;border-radius:10px;font-family:inherit;font-size:14px;font-weight:600;line-height:1.2;cursor:pointer;text-decoration:none}",
    ".actions a{border:1px solid rgba(15,23,42,.14);color:#0f172a;background:#fff}",
    ".actions button{border:0;color:#fff;background:#0f172a}"
  ].join("");

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function mount(info) {
    if (inAtoFrame) return;
    var host = document.createElement("ato-app-info");
    var root = host.attachShadow({ mode: "closed" });
    var style = el("style");
    style.textContent = CSS;
    root.appendChild(style);

    var chip = el("button", "chip");
    chip.type = "button";
    chip.setAttribute("aria-haspopup", "dialog");
    // Same mark as the PWA header: the icon, then the Outfit wordmark.
    var brand = el("span", "brand");
    var icon = el("img", "icon");
    icon.src = "/__ato/brand/ato-icon-v1.png";
    icon.alt = "";
    var word = el("img", "word");
    word.src = "/__ato/brand/ato-wordmark-v1.svg";
    word.alt = "ato";
    brand.appendChild(icon);
    brand.appendChild(word);
    chip.appendChild(brand);
    chip.appendChild(document.createTextNode("\u00b7"));
    chip.appendChild(el("span", "", "App info"));
    root.appendChild(chip);

    var scrim = null;
    var sheet = null;
    function close() {
      if (scrim) root.removeChild(scrim);
      if (sheet) root.removeChild(sheet);
      scrim = sheet = null;
      chip.focus();
    }
    function open() {
      if (sheet) return;
      var shared = info.mode === "shared_instance";
      scrim = el("div", "scrim");
      scrim.addEventListener("click", close);
      sheet = el("div", "sheet");
      sheet.setAttribute("role", "dialog");
      sheet.setAttribute("aria-modal", "true");
      sheet.setAttribute("aria-label", "App info");
      sheet.appendChild(el("h2", "", info.appName));
      var facts = el("dl");
      [
        ["Creator", info.creatorName],
        ["Use", shared ? "Use together" : "Use separately"],
        ["Access", "Public"]
      ].forEach(function (pair) {
        facts.appendChild(el("dt", "", pair[0]));
        facts.appendChild(el("dd", "", pair[1]));
      });
      sheet.appendChild(facts);
      sheet.appendChild(
        el(
          "p",
          "",
          shared
            ? "Changes are shared with everyone using this app."
            : "Your data is separate from other people using this link."
        )
      );
      sheet.appendChild(
        el(
          "p",
          "",
          "This is temporary access through a link. The app is not installed and ends when the link expires or is revoked."
        )
      );
      var actions = el("div", "actions");
      var link = el("a", "", "Open in ato.run");
      link.href = info.openUrl;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      actions.appendChild(link);
      var done = el("button", "", "Close");
      done.type = "button";
      done.addEventListener("click", close);
      actions.appendChild(done);
      sheet.appendChild(actions);
      root.appendChild(scrim);
      root.appendChild(sheet);
      done.focus();
    }
    chip.addEventListener("click", open);
    root.addEventListener("keydown", function (event) {
      if (event.key === "Escape") close();
    });
    (document.body || document.documentElement).appendChild(host);
  }

  function start() {
    fetch("/__ato/app-info", { credentials: "same-origin", cache: "no-store" })
      .then(function (response) {
        return response.ok ? response.json() : null;
      })
      .then(function (info) {
        if (info && typeof info.appName === "string") mount(info);
      })
      .catch(function () {});
  }

  function ready() {
    if (window.parent === window) { start(); return; }
    window.addEventListener("message", frameResult);
    var origin = null;
    try {
      origin = new URL(document.referrer).origin;
    } catch (_) {}
    if (!origin && typeof location !== "undefined" && location.ancestorOrigins) origin = location.ancestorOrigins[0];
    if (shellOrigins.indexOf(origin) !== -1)
      window.parent.postMessage({ type: "ato:app-info:frame-check" }, origin);
    // Unknown embedders keep the public chip. A late verified reply also
    // removes it and prevents an in-flight metadata response from mounting it.
    frameTimer = setTimeout(function () { if (!inAtoFrame) start(); }, 250);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", ready);
  else ready();
})();
`;

export function appInfoChipBridgeJs(shellOrigins: string[]): string {
  return APP_INFO_CHIP_BRIDGE_JS.replace(
    "var shellOrigins = [];",
    `var shellOrigins = ${JSON.stringify(shellOrigins)};`,
  );
}

const CHIP_TAG = `<script src="/${APP_INFO_CHIP_BRIDGE_PATH}" defer></script>`;

/** Append once, at the end of the document, after the App's own markup. */
export function injectAppInfoChip(html: string): string {
  if (html.includes(APP_INFO_CHIP_BRIDGE_PATH)) return html;
  const lower = html.toLowerCase();
  const body = lower.lastIndexOf("</body>");
  const at = body !== -1 ? body : html.length;
  return html.slice(0, at) + CHIP_TAG + html.slice(at);
}
