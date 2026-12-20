// Site-wide login gate. Every page (homework, notes, tutes) needs a student
// to be logged in. The login sets the hw_session cookie (see
// netlify/functions/homework.mjs); this checks its signature and expiry with
// the same key, derived from HOMEWORK_PUBLISH_KEY. No valid cookie: off to
// /login, which comes back to the page afterwards.
//
// Left open: the login page, the API (it checks for itself), the teacher's
// admin page (it has its own password), and the site's static assets.

const COOKIE = "hw_session";
const enc = new TextEncoder();

const b64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function hmac(keyBytes, text) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return crypto.subtle.sign("HMAC", key, enc.encode(text));
}

async function validUser(token, publishKey) {
  const [body, sig] = String(token || "").split(".");
  if (!body || !sig) return null;
  const tokenKey = await hmac(enc.encode(publishKey), "homework-token-v1");
  const want = b64url(await hmac(tokenKey, body));
  if (want.length !== sig.length) return null;
  let diff = 0;
  for (let i = 0; i < want.length; i++) diff |= want.charCodeAt(i) ^ sig.charCodeAt(i);
  if (diff) return null;
  try {
    const t = JSON.parse(atob(body.replace(/-/g, "+").replace(/_/g, "/")));
    return t && t.u && t.u !== "~admin" && t.exp > Date.now() ? t.u : null;
  } catch {
    return null;
  }
}

export default async (req, context) => {
  const key = Netlify.env.get("HOMEWORK_PUBLISH_KEY") || "";
  const m = new RegExp("(?:^|;\\s*)" + COOKIE + "=([^;]+)").exec(req.headers.get("cookie") || "");
  if (key && m && (await validUser(m[1], key))) return context.next();
  const url = new URL(req.url);
  const next = url.pathname + url.search;
  const to = new URL("/login", url);
  if (next !== "/") to.searchParams.set("next", next);
  return new Response(null, { status: 302, headers: { location: to.pathname + to.search, "cache-control": "no-store" } });
};

export const config = {
  path: "/*",
  excludedPath: [
    "/login", "/login/",
    "/api/*",
    "/homework/admin", "/homework/admin/",
    "/_astro/*",
    "/favicon.ico", "/favicon.svg",
  ],
};
