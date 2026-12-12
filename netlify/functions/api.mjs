// Tool Box server: the accounts and the AI call, so no key lives in the APK.
//
// Routes (see netlify.toml): /register, /login, /chat, /health
// Secrets: AI_API_KEY is the only one. AI_BASE and AI_MODEL are optional.

import { getStore } from "@netlify/blobs";
import { randomBytes, scrypt as scryptCallback, timingSafeEqual, createHash } from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback);

const AI_BASE = process.env.AI_BASE || "https://api.groq.com/openai/v1";
const AI_MODEL = process.env.AI_MODEL || "openai/gpt-oss-120b";
const AI_KEY = process.env.AI_API_KEY || "";

// scrypt parameters. 16 MiB of memory per hash, about 50-100 ms of CPU.
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const MAX_MESSAGES = 30;
const MAX_CHARS = 24000;

// Two offences and the account is blocked until an admin unblocks it.
const STRIKE_LIMIT = 2;

// Who may use the admin routes. Set in Netlify as ADMIN_USERS, a comma
// separated list of usernames. Empty means the admin routes do not exist at
// all, and no endpoint anywhere can make an account an admin.
const ADMIN_USERS = String(process.env.ADMIN_USERS || "")
  .split(",")
  .map((name) => name.trim().toLowerCase())
  .filter(Boolean);

const isAdminName = (username) =>
  ADMIN_USERS.includes(String(username || "").toLowerCase());

const users = () => getStore({ name: "users", consistency: "strong" });
const sessions = () => getStore({ name: "sessions", consistency: "strong" });

const json = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });

const fail = (status, message) => json(status, { error: message });

const sha256 = (text) => createHash("sha256").update(text).digest("hex");

const nowIso = () => new Date().toISOString();

// The record of a login, in the words he will hear.
const spokenTime = (iso) => {
  if (!iso) return "";
  try {
    return new Intl.DateTimeFormat("en-IN", {
      dateStyle: "long",
      timeStyle: "short",
      timeZone: "Asia/Kolkata",
    }).format(new Date(iso));
  } catch {
    return "";
  }
};

// The route may arrive as ?route=admin-blocked, as ?route=admin/blocked, or in
// the path itself. All of them come out the same way: lower case, with a dash
// where a slash was, because a slash inside a query value does not survive
// every hop.
function routeOf(req) {
  const url = new URL(req.url);
  let raw = url.searchParams.get("route") || "";
  if (!raw) {
    // The rewrite can arrive with the original path and no query at all, so
    // every segment after the function name is part of the route:
    // /admin/blocked is admin-blocked, /chat is chat.
    const parts = url.pathname.split("/").filter(Boolean);
    const api = parts.lastIndexOf("api");
    raw = (api >= 0 ? parts.slice(api + 1) : parts).join("/");
  }
  try {
    raw = decodeURIComponent(raw);
  } catch {
    // Leave it as it came if it is not valid percent-encoding.
  }
  return raw.trim().toLowerCase().replace(/^\/+|\/+$/g, "").replace(/\//g, "-");
}

function cleanUsername(value) {
  // Any script, so a name in Hindi is allowed. NFC first, so the same name
  // typed two ways lands on one account.
  const name = String(value ?? "").normalize("NFC").trim().toLowerCase();
  return /^[\p{L}\p{N}._-]{3,32}$/u.test(name) ? name : null;
}

function passwordProblem(value) {
  const text = String(value ?? "");
  if (text.length < 6) return "The password must be at least 6 characters.";
  if (text.length > 64) return "The password must be 64 characters or fewer.";
  return null;
}

async function hashPassword(password, saltB64) {
  const salt = saltB64 ? Buffer.from(saltB64, "base64") : randomBytes(SALT_BYTES);
  const key = await scrypt(password.normalize("NFKC"), salt, KEY_BYTES, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: 64 * 1024 * 1024,
  });
  return { salt: salt.toString("base64"), hash: Buffer.from(key).toString("base64") };
}

async function passwordMatches(password, record) {
  const { hash } = await hashPassword(password, record.salt);
  const mine = Buffer.from(hash, "base64");
  const theirs = Buffer.from(record.hash, "base64");
  return mine.length === theirs.length && timingSafeEqual(mine, theirs);
}

async function newSession(username) {
  const token = randomBytes(32).toString("base64url");
  await sessions().set(
    `s:${sha256(token)}`,
    JSON.stringify({ username, created: new Date().toISOString() })
  );
  return token;
}

async function signedIn(req) {
  const header = req.headers.get("x-toolbox-token") || "";
  const bearer = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  const token = (header || bearer).trim();
  if (!token) return null;
  const record = await sessions().get(`s:${sha256(token)}`, { type: "json" });
  return record && record.username ? record : null;
}

// The name the account has, written the way a person expects to see it.
// Only Latin letters get a capital; other scripts have no case to change.
function displayName(username) {
  const name = String(username || "").trim();
  if (!name) return "";
  return name.replace(/^[a-z]/, (letter) => letter.toUpperCase());
}

function nameLine(username) {
  const name = displayName(username);
  return (
    "You are Tool Box, the assistant inside the Tool Box app, and your answers are read aloud " +
    "by the phone. The person you are talking to is " + name + ", the name on their own account. " +
    "When this is the first message of the conversation, open with one short greeting that uses " +
    "their name, such as \"Hello " + name + ", how can I help you today?\", in the same language " +
    "the person wrote in. After that, use their name only when it fits naturally, never in every " +
    "sentence. Keep answers short and easy to listen to, in the language the person used."
  );
}

// The app sends its own system message. The name line goes in front of it, so
// the model knows who it is talking to without the app having to send a name.
function withName(messages, username) {
  const line = { role: "system", content: nameLine(username) };
  const first = messages[0];
  if (first && first.role === "system") {
    return [
      { role: "system", content: line.content + "\n\n" + first.content },
      ...messages.slice(1),
    ];
  }
  return [line, ...messages];
}

function cleanMessages(input) {
  if (!Array.isArray(input)) return [];
  const kept = [];
  let total = 0;
  for (const item of input.slice(-MAX_MESSAGES)) {
    const role = item && item.role;
    const content = item && item.content;
    if (!["system", "user", "assistant"].includes(role)) continue;
    if (typeof content !== "string" || !content.trim()) continue;
    const text = content.slice(0, 4000);
    total += text.length;
    if (total > MAX_CHARS) break;
    kept.push({ role, content: text });
  }
  return kept;
}

function aiError(status, detail) {
  if (status === 401 || status === 403) {
    return "The AI key on the server was not accepted.";
  }
  if (status === 429) {
    return "The AI service is busy or its free limit is used up. Try again in a minute.";
  }
  if (status >= 500) {
    return "The AI service had a problem. Try again in a moment.";
  }
  return `The AI service said no: ${String(detail || "").slice(0, 200)}`;
}

async function register(req) {
  const body = await req.json().catch(() => ({}));
  const username = cleanUsername(body.username);
  if (!username) {
    return fail(400, "The username needs 3 to 32 letters or numbers, in any language, and can include dot, dash and underscore.");
  }
  const problem = passwordProblem(body.password);
  if (problem) return fail(400, problem);

  const { salt, hash } = await hashPassword(String(body.password));
  const now = nowIso();
  const record = {
    username,
    algo: "scrypt",
    n: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    salt,
    hash,
    createdAt: now,
    lastLoginAt: now,
    logins: 1,
    strikes: 0,
    blocked: false,
    blockedAt: "",
    isAdmin: isAdminName(username),
  };
  // Two guards, so a name is never taken twice: look first, then write only if
  // the key is still new. The second guard is atomic; the first keeps the error
  // clear even on a storage client that does not support it.
  const taken = await users().get(`u:${username}`, { type: "json" });
  if (taken) return fail(409, "That username is already taken. Choose another one.");
  const written = await users().set(`u:${username}`, JSON.stringify(record), { onlyIfNew: true });
  if (written && written.modified === false) {
    return fail(409, "That username is already taken. Choose another one.");
  }

  return json(201, {
    token: await newSession(username),
    username,
    createdAt: record.createdAt,
    lastLogin: spokenTime(record.lastLoginAt),
  });
}

async function login(req) {
  const body = await req.json().catch(() => ({}));
  const username = cleanUsername(body.username);
  if (!username) return fail(401, "That username and password do not match.");
  const record = await users().get(`u:${username}`, { type: "json" });
  if (!record) return fail(401, "That username and password do not match.");
  const ok = await passwordMatches(String(body.password ?? ""), record);
  if (!ok) return fail(401, "That username and password do not match.");
  if (record.blocked) {
    return fail(403, "This account is blocked. Ask the owner of Tool Box to unblock it.");
  }

  // The record keeps who registered, who is logged in, and when they last did.
  const previous = record.lastLoginAt || record.createdAt || "";
  record.lastLoginAt = nowIso();
  record.logins = (record.logins || 0) + 1;
  record.isAdmin = isAdminName(username);
  await users().set(`u:${username}`, JSON.stringify(record));

  return json(200, {
    token: await newSession(username),
    username,
    createdAt: record.createdAt || "",
    lastLogin: spokenTime(previous),
    logins: record.logins,
  });
}

async function chat(req) {
  const session = await signedIn(req);
  if (!session) return fail(401, "This phone is no longer signed in. Open Settings, then Account, and log in with your username and password.");
  const account = await users().get(`u:${session.username}`, { type: "json" });
  if (account && account.blocked) {
    return fail(403, "This account is blocked and cannot use the AI assistant. Ask the owner of Tool Box to unblock it.");
  }
  const body = await req.json().catch(() => ({}));
  const messages = cleanMessages(body.messages);
  if (!messages.length) return fail(400, "There was no question to send.");
  if (!AI_KEY) return fail(500, "The assistant is not set up yet: the server has no AI key.");

  const response = await fetch(`${AI_BASE}/chat/completions`, {
    method: "POST",
    headers: { authorization: `Bearer ${AI_KEY}`, "content-type": "application/json" },
    body: JSON.stringify({
      model: AI_MODEL,
      messages: withName(messages, session.username),
      stream: false,
      max_tokens: 800,
      temperature: 0.4,
    }),
  });
  const text = await response.text();
  if (!response.ok) return fail(502, aiError(response.status, text));

  let answer = "";
  try {
    answer = JSON.parse(text)?.choices?.[0]?.message?.content ?? "";
  } catch {
    answer = "";
  }
  if (!String(answer).trim()) return fail(502, "The assistant sent back no answer.");
  return json(200, { answer: String(answer).trim(), user: session.username });
}

// One offence on the account that owns the token. The second one blocks it.
async function offence(req) {
  const session = await signedIn(req);
  if (!session) {
    return fail(401, "This phone is no longer signed in. Open Settings, then Account, and log in.");
  }
  const record = await users().get(`u:${session.username}`, { type: "json" });
  if (!record) return fail(401, "This account is not on the server any more.");

  record.strikes = (record.strikes || 0) + 1;
  record.lastOffenceAt = nowIso();
  if (record.strikes >= STRIKE_LIMIT) {
    record.blocked = true;
    record.blockedAt = record.lastOffenceAt;
  }
  await users().set(`u:${record.username}`, JSON.stringify(record));

  if (record.blocked) {
    return json(200, {
      strikes: record.strikes,
      blocked: true,
      message: "That language is not allowed. This account is now blocked.",
    });
  }
  return json(200, {
    strikes: record.strikes,
    blocked: false,
    message: "Please keep it polite. One more and this account will be blocked.",
  });
}

// Admin only, and only when ADMIN_USERS is set on the server.
async function adminFrom(req) {
  if (!ADMIN_USERS.length) return { error: fail(404, "No such address.") };
  const session = await signedIn(req);
  if (!session) {
    return { error: fail(401, "This phone is no longer signed in. Open Settings, then Account, and log in.") };
  }
  const record = await users().get(`u:${session.username}`, { type: "json" });
  const admin = (record && record.isAdmin) || isAdminName(session.username);
  if (!admin) return { error: fail(403, "That account is not an admin.") };
  return { username: session.username };
}

async function adminBlocked(req) {
  const admin = await adminFrom(req);
  if (admin.error) return admin.error;

  const store = users();
  const listed = await store.list({ prefix: "u:" });
  const blocked = [];
  for (const item of listed.blobs) {
    const record = await store.get(item.key, { type: "json" });
    if (record && record.blocked) {
      blocked.push({
        username: record.username,
        strikes: record.strikes || 0,
        blockedAt: record.blockedAt || "",
        blockedSince: spokenTime(record.blockedAt || ""),
      });
    }
  }
  return json(200, { count: blocked.length, blocked });
}

async function adminUnblock(req) {
  const admin = await adminFrom(req);
  if (admin.error) return admin.error;

  const body = await req.json().catch(() => ({}));
  const name = cleanUsername(body.username);
  if (!name) return fail(400, "Say which username to unblock.");
  const record = await users().get(`u:${name}`, { type: "json" });
  if (!record) return fail(404, "There is no account with that name.");

  record.blocked = false;
  record.blockedAt = "";
  record.strikes = 0;
  await users().set(`u:${name}`, JSON.stringify(record));
  return json(200, {
    username: name,
    blocked: false,
    strikes: 0,
    message: name + " is unblocked and starts again with no strikes.",
  });
}

export default async (req) => {
  const route = routeOf(req);
  try {
    if (route === "health") {
      // adminExists says whether the configured admin name is really an
      // account, which is the mistake that is easy to make when typing it.
      const adminRecord = ADMIN_USERS.length
        ? await users().get(`u:${ADMIN_USERS[0]}`, { type: "json" })
        : null;
      return json(200, {
        ok: true,
        model: AI_MODEL,
        aiKey: Boolean(AI_KEY),
        admins: ADMIN_USERS.length,
        adminExists: ADMIN_USERS.length ? Boolean(adminRecord) : undefined,
      });
    }
    if (route === "admin-blocked") {
      if (req.method !== "GET") return fail(405, "That request is not allowed.");
      return await adminBlocked(req);
    }
    if (req.method !== "POST") {
      return fail(405, "That request is not allowed.");
    }
    if (route === "offence") return await offence(req);
    if (route === "admin-unblock") return await adminUnblock(req);
    if (route === "register") return await register(req);
    if (route === "login") return await login(req);
    if (route === "chat") return await chat(req);
    return fail(404, "No such address.");
  } catch (error) {
    return fail(500, `The server had a problem: ${String(error && error.message).slice(0, 200)}`);
  }
};
