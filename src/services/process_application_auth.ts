/** App input, never an Ato identity or permission. Consumed only after the
 * instance access check, and stripped before every upstream dial. */
export const APPLICATION_AUTH_HEADER = "x-ato-application-authorization";

export function processApplicationAuthorization(
  request: Request,
): string | null {
  const url = new URL(request.url);
  const origin = request.headers.get("origin");
  if (
    origin !== url.origin &&
    !(
      origin === null && request.headers.get("sec-fetch-site") === "same-origin"
    )
  )
    return null;
  const value = request.headers.get(APPLICATION_AUTH_HEADER);
  return value &&
    value.length <= 8192 &&
    /^[A-Za-z][A-Za-z0-9_-]* [^\r\n]+$/.test(value)
    ? value
    : null;
}

/** Keep ordinary Authorization reserved for Ato. App scripts use an explicit
 * per-request payload channel. Cross-origin/control requests stay untouched. */
export const PROCESS_APPLICATION_AUTH_JS = `(()=>{"use strict";
const channel="${APPLICATION_AUTH_HEADER}";
const eligible=(input)=>{try{const u=new URL(input,location.href);return u.origin===location.origin&&!u.pathname.startsWith("/__ato/")}catch{return false}};
const originalFetch=window.fetch;
window.fetch=function(input,init){const url=input instanceof Request?input.url:String(input);if(!eligible(url))return originalFetch.call(this,input,init);const headers=new Headers(init&&init.headers!==undefined?init.headers:input instanceof Request?input.headers:undefined);const value=headers.get("authorization");if(value===null)return originalFetch.call(this,input,init);headers.delete("authorization");headers.set(channel,value);return originalFetch.call(this,input,{...init,headers})};
if(window.XMLHttpRequest){const urls=new WeakMap();const proto=window.XMLHttpRequest.prototype;const open=proto.open;const set=proto.setRequestHeader;proto.open=function(method,url,...rest){urls.set(this,eligible(String(url)));return open.call(this,method,url,...rest)};proto.setRequestHeader=function(name,value){return set.call(this,urls.get(this)&&String(name).toLowerCase()==="authorization"?channel:name,value)}}
})();`;

export function injectProcessApplicationAuth(html: string): string {
  const script = `<script data-ato-process-application-auth>${PROCESS_APPLICATION_AUTH_JS}</script>`;
  return /<head\b[^>]*>/i.test(html)
    ? html.replace(/<head\b[^>]*>/i, (head) => head + script)
    : script + html;
}
