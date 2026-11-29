/**
 * Sliding Public-link authority refresh, independent of App data/Presence.
 *
 * Both Static and process-backed Apps receive this tiny bridge. The endpoint
 * only extends the host cookie after revalidating the same live Invite; it
 * never creates membership or changes App state.
 */
export const APP_VIEW_REFRESH_BRIDGE_PATH = "__ato/app-view-refresh-v1.js";

export const APP_VIEW_REFRESH_BRIDGE_JS = String.raw`
(function () {
  "use strict";
  var REFRESH_PATH = "/__ato/app-view/refresh";
  var REFRESH_MS = 20 * 60 * 1000;
  function refresh() {
    try {
      fetch(REFRESH_PATH, {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store"
      }).catch(function () {});
    } catch (e) {}
  }
  refresh();
  setInterval(refresh, REFRESH_MS);
})();
`;

const BRIDGE_TAG = `<script src="/${APP_VIEW_REFRESH_BRIDGE_PATH}" defer></script>`;

/** Insert before App scripts, once, without depending on any other bridge. */
export function injectAppViewRefresh(html: string): string {
  if (html.includes(APP_VIEW_REFRESH_BRIDGE_PATH)) return html;
  const lower = html.toLowerCase();
  const script = lower.indexOf("<script");
  const head = lower.indexOf("</head>");
  const at = script !== -1 ? script : head !== -1 ? head : 0;
  return html.slice(0, at) + BRIDGE_TAG + html.slice(at);
}
