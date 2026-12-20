// Student homework: login, "my homework", tick done, and the two calls
// Class Tracker makes (publish the homework, read back the ticks).
//
// Storage is Netlify Blobs, store "homework":
//   data            { publishedAt, students: { <username>: { name, salt, hash, iterations, items: [...] } } }
//   ticks/<user>    { <itemId>: "<ISO time ticked>" }
//   fails/<user>    { count, since }   failed-login counter
//
// One secret, the HOMEWORK_PUBLISH_KEY environment variable, set in Netlify by
// hand. Class Tracker sends it to publish; login tokens are signed with a key
// derived from it. Passwords arrive already hashed (PBKDF2-SHA256), so the
// site never holds a real password.

import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

export const config = { path: "/api/hw/*" };

const TOKEN_HOURS = 24 * 30;          // stay logged in for 30 days
const MAX_FAILS = 10;                 // failed logins allowed ...
const FAIL_WINDOW_MS = 15 * 60e3;     // ... per 15 minutes, per username

const store = () => getStore({ name: "homework", consistency: "strong" });

const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
});

const publishKey = () => process.env.HOMEWORK_PUBLISH_KEY || "";
const normUser = u => String(u || "").trim().toLowerCase();

function sameText(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

const tokenKey = () => crypto.createHmac("sha256", publishKey()).update("homework-token-v1").digest();

const ADMIN = "~admin";               // not a valid student username, so it can't clash

function makeToken(username) {
  const hours = username === ADMIN ? 12 : TOKEN_HOURS;
  const body = Buffer.from(JSON.stringify({ u: username, exp: Date.now() + hours * 3600e3 })).toString("base64url");
  const sig = crypto.createHmac("sha256", tokenKey()).update(body).digest("base64url");
  return body + "." + sig;
}

// The student's session lives in an HttpOnly cookie, so the site-wide gate
// (netlify/edge-functions/gate.js) can check it on every page. The admin page
// still sends its token as a Bearer header.
const COOKIE = "hw_session";
const sessionCookie = (token, maxAge) =>
  `${COOKIE}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;

function readToken(req) {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.get("authorization") || "");
  const c = new RegExp("(?:^|;\\s*)" + COOKIE + "=([^;]+)").exec(req.headers.get("cookie") || "");
  const raw = m ? m[1] : c ? c[1] : "";
  if (!raw) return null;
  const [body, sig] = raw.split(".");
  if (!body || !sig) return null;
  const want = crypto.createHmac("sha256", tokenKey()).update(body).digest("base64url");
  if (!sameText(sig, want)) return null;
  try {
    const t = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    return t && t.u && t.exp > Date.now() ? t.u : null;
  } catch { return null; }
}

function checkPassword(student, password) {
  if (!student || !student.salt || !student.hash) return false;
  const got = crypto.pbkdf2Sync(String(password), student.salt, student.iterations || 210000, 32, "sha256").toString("hex");
  return sameText(got, student.hash);
}

async function readData(s) {
  return (await s.get("data", { type: "json" })) || { publishedAt: null, students: {} };
}

// ---------------------------------------------------------------- handlers

async function login(req, s) {
  const { username, password } = (await req.json().catch(() => ({}))) || {};
  const u = normUser(username);
  if (!u || !password) return json({ error: "Enter your username and password." }, 400);

  const failKey = "fails/" + u;
  const fails = (await s.get(failKey, { type: "json" })) || { count: 0, since: Date.now() };
  if (Date.now() - fails.since > FAIL_WINDOW_MS) { fails.count = 0; fails.since = Date.now(); }
  if (fails.count >= MAX_FAILS) return json({ error: "Too many tries. Wait 15 minutes and try again." }, 429);

  const data = await readData(s);
  const student = data.students[u];
  if (!checkPassword(student, password)) {
    fails.count += 1;
    await s.setJSON(failKey, fails);
    await new Promise(r => setTimeout(r, 400));
    return json({ error: "That username and password don’t match. Check them with your teacher." }, 401);
  }
  if (fails.count) await s.delete(failKey);
  const res = json({ ok: true, name: student.name });
  res.headers.append("set-cookie", sessionCookie(makeToken(u), TOKEN_HOURS * 3600));
  return res;
}

function logout() {
  const res = json({ ok: true });
  res.headers.append("set-cookie", sessionCookie("", 0));
  return res;
}

// The teacher's view: every student, their homework and what they've ticked.
// Its password is set in Class Tracker (Website settings) and published as a
// hash, like the students' passwords.
async function adminLogin(req, s) {
  const { password } = (await req.json().catch(() => ({}))) || {};
  const failKey = "fails/" + ADMIN;
  const fails = (await s.get(failKey, { type: "json" })) || { count: 0, since: Date.now() };
  if (Date.now() - fails.since > FAIL_WINDOW_MS) { fails.count = 0; fails.since = Date.now(); }
  if (fails.count >= MAX_FAILS) return json({ error: "Too many tries. Wait 15 minutes and try again." }, 429);
  const data = await readData(s);
  if (!data.admin || !password || !checkPassword(data.admin, password)) {
    fails.count += 1;
    await s.setJSON(failKey, fails);
    await new Promise(r => setTimeout(r, 400));
    return json({ error: data.admin ? "Wrong password." : "No admin password yet. Set one in Class Tracker → Website, then publish." }, 401);
  }
  if (fails.count) await s.delete(failKey);
  return json({ token: makeToken(ADMIN) });
}

async function adminView(req, s) {
  if (readToken(req) !== ADMIN) return json({ error: "Please log in again." }, 401);
  const data = await readData(s);
  const students = [];
  for (const [username, st] of Object.entries(data.students).sort((a, b) => a[1].name.localeCompare(b[1].name))) {
    const ticks = (await s.get("ticks/" + username, { type: "json" })) || {};
    students.push({ username, name: st.name, items: (st.items || []).map(x => ({ ...x, done: !!ticks[x.id], doneAt: ticks[x.id] || null })) });
  }
  return json({ publishedAt: data.publishedAt, students });
}

async function me(req, s) {
  const u = readToken(req);
  if (!u || u === ADMIN) return json({ error: "Please log in again." }, 401);
  const data = await readData(s);
  const student = data.students[u];
  if (!student) return json({ error: "Please log in again." }, 401);
  const ticks = (await s.get("ticks/" + u, { type: "json" })) || {};
  const items = (student.items || []).map(x => ({ ...x, done: !!ticks[x.id], doneAt: ticks[x.id] || null }));
  return json({ name: student.name, publishedAt: data.publishedAt, items });
}

async function tick(req, s) {
  const u = readToken(req);
  if (!u || u === ADMIN) return json({ error: "Please log in again." }, 401);
  const { id, done } = (await req.json().catch(() => ({}))) || {};
  const data = await readData(s);
  const student = data.students[u];
  if (!student || !(student.items || []).some(x => x.id === id)) return json({ error: "That homework isn’t on your list." }, 404);
  const key = "ticks/" + u;
  const ticks = (await s.get(key, { type: "json" })) || {};
  if (done) ticks[id] = new Date().toISOString(); else delete ticks[id];
  await s.setJSON(key, ticks);
  return json({ ok: true, done: !!done, doneAt: ticks[id] || null });
}

function teacherOnly(req) {
  const key = publishKey();
  return key.length >= 24 && sameText(req.headers.get("x-publish-key") || "", key);
}

async function publish(req, s) {
  if (!teacherOnly(req)) return json({ error: "Wrong or missing publish key." }, 403);
  const body = (await req.json().catch(() => null)) || {};
  if (!Array.isArray(body.students)) return json({ error: "Expected a list of students." }, 400);
  const students = {};
  for (const x of body.students) {
    const u = normUser(x.username);
    if (!u || !x.salt || !x.hash) continue;
    students[u] = {
      name: String(x.name || u).slice(0, 80),
      salt: String(x.salt), hash: String(x.hash), iterations: Number(x.iterations) || 210000,
      items: (Array.isArray(x.items) ? x.items : []).slice(0, 500).map(i => ({
        id: String(i.id), title: String(i.title || "").slice(0, 300), className: String(i.className || "").slice(0, 120),
        setOn: String(i.setOn || ""), dueOn: String(i.dueOn || ""), forYou: !!i.forYou,
      })),
    };
  }
  const a = body.admin;
  const admin = a && a.salt && a.hash ? { salt: String(a.salt), hash: String(a.hash), iterations: Number(a.iterations) || 210000 } : null;
  const publishedAt = new Date().toISOString();
  await s.setJSON("data", { publishedAt, students, admin });
  return json({ ok: true, publishedAt, students: Object.keys(students).length });
}

async function allTicks(req, s) {
  if (!teacherOnly(req)) return json({ error: "Wrong or missing publish key." }, 403);
  const { blobs } = await s.list({ prefix: "ticks/" });
  const out = {};
  for (const b of blobs) out[b.key.slice("ticks/".length)] = (await s.get(b.key, { type: "json" })) || {};
  return json({ ticks: out });
}

export default async (req) => {
  if (!publishKey()) return json({ error: "The homework page isn’t set up yet (no publish key)." }, 503);
  const route = new URL(req.url).pathname.replace(/^\/api\/hw\/?/, "").replace(/\/$/, "");
  const s = store();
  try {
    if (req.method === "POST" && route === "login") return await login(req, s);
    if (req.method === "POST" && route === "logout") return logout();
    if (req.method === "GET" && route === "me") return await me(req, s);
    if (req.method === "POST" && route === "tick") return await tick(req, s);
    if (req.method === "POST" && route === "publish") return await publish(req, s);
    if (req.method === "GET" && route === "ticks") return await allTicks(req, s);
    if (req.method === "POST" && route === "admin/login") return await adminLogin(req, s);
    if (req.method === "GET" && route === "admin") return await adminView(req, s);
    return json({ error: "Not found." }, 404);
  } catch (e) {
    console.error(e);
    return json({ error: "Something went wrong. Try again in a minute." }, 500);
  }
};
