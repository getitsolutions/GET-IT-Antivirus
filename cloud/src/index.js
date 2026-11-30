// Mobisafe Cloud — Cloudflare Worker + D1
//
// Public API used by the Mobisafe app (no personal data is ever sent):
//   GET  /v1/health
//   GET  /v1/rules?v=<version>            scam phrases, fake-bank brands, remote-control apps… (merged into the app)
//   GET  /v1/signatures?since=<cursor>    new malware SHA-256 hashes since the app's last sync
//   POST /v1/check-url   {urls:[...]}     known phishing / malware links
//   POST /v1/check-hash  {hashes:[...]}   known malware files / APKs
//   POST /v1/stats       {device, counts} anonymous "threats blocked" counters
//   GET  /v1/app-version                  latest Mobisafe APK (for in-app updates)
//
// Admin (Authorization: Bearer <ADMIN_TOKEN>):
//   GET  /admin                           admin web page
//   GET  /admin/api/summary
//   GET  /admin/api/rules?kind=
//   POST /admin/api/rules                 {kind, value, extra}
//   POST /admin/api/rules/disable         {kind, value}
//   POST /admin/api/hashes                {hashes:[...], name}
//   POST /admin/api/refresh-feeds
//   POST /admin/api/app-version           {versionCode, versionName, apkUrl, notes}  (manual override)
//
// Cron (wrangler.toml): every 6 hours pulls fresh threat feeds (MalwareBazaar, URLhaus, OpenPhish).

import { ADMIN_HTML } from "./admin.js";

export const RULE_KINDS = [
  "phrase", "brand", "official", "shortener", "risky_tld",
  "remote_app", "mirror_app", "modded_whatsapp", "scam_word", "trusted_store",
];

// Big shared hosting sites: a single bad file there must not flag the whole site.
const SHARED_HOSTS = new Set([
  "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gist.github.com",
  "drive.google.com", "docs.google.com", "storage.googleapis.com", "googleusercontent.com",
  "dropbox.com", "dl.dropboxusercontent.com", "onedrive.live.com", "1drv.ms", "mediafire.com",
  "cdn.discordapp.com", "discord.com", "t.me", "telegram.org", "bit.ly", "tinyurl.com",
  "pastebin.com", "bitbucket.org", "gitlab.com", "sourceforge.net", "archive.org", "mega.nz",
  "whatsapp.com", "wa.me", "facebook.com", "instagram.com", "youtube.com", "youtu.be", "google.com",
]);

const FEEDS = {
  malwarebazaar: "https://bazaar.abuse.ch/export/txt/sha256/recent/",
  urlhaus: "https://urlhaus.abuse.ch/downloads/text_recent/",
  openphish: "https://openphish.com/feed.txt",
};

const DAY = 24 * 60 * 60 * 1000;
const SHA256 = /^[a-f0-9]{64}$/;

// ---------------------------------------------------------------- helpers

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-allow-headers": "content-type, authorization",
      "cache-control": "no-store",
      ...extra,
    },
  });
}

const bad = (msg, status = 400) => json({ error: msg }, status);

async function body(request, maxBytes = 200_000) {
  const text = await request.text();
  if (text.length > maxBytes) throw new HttpError(413, "Request too large");
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    throw new HttpError(400, "Body must be JSON");
  }
}

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function hostOf(url) {
  try {
    const u = new URL(/^[a-z]+:\/\//i.test(url) ? url : "http://" + url);
    return u.hostname.toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
  } catch {
    return null;
  }
}

export function normUrl(url) {
  try {
    const u = new URL(/^[a-z]+:\/\//i.test(url) ? url : "http://" + url);
    u.hash = "";
    let s = u.toString().toLowerCase();
    s = s.replace(/^https?:\/\//, "").replace(/^www\./, "");
    return s.replace(/\/$/, "");
  } catch {
    return null;
  }
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function isAdmin(request, env) {
  const h = request.headers.get("authorization") || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  return !!env.ADMIN_TOKEN && env.ADMIN_TOKEN.length >= 12 && timingSafeEqual(token, env.ADMIN_TOKEN);
}

async function getMeta(env, key) {
  const row = await env.DB.prepare("SELECT value FROM meta WHERE key = ?").bind(key).first();
  return row ? row.value : null;
}

async function setMeta(env, key, value) {
  await env.DB.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
    .bind(key, String(value)).run();
}

async function runBatches(env, statements, size = 80) {
  for (let i = 0; i < statements.length; i += size) {
    await env.DB.batch(statements.slice(i, i + size));
  }
}

// ---------------------------------------------------------------- public API

export async function getRules(env, clientVersion) {
  const v = await env.DB.prepare("SELECT COALESCE(MAX(updated_at), 0) AS v FROM rules").first();
  const version = Number(v.v || 0);
  if (clientVersion && Number(clientVersion) === version) return { version, unchanged: true };
  const { results } = await env.DB.prepare("SELECT kind, value, extra, active FROM rules ORDER BY id").all();
  const rules = {};
  const disabled = {};
  for (const k of RULE_KINDS) { rules[k] = []; disabled[k] = []; }
  for (const r of results) {
    if (!rules[r.kind]) continue;
    if (r.active) rules[r.kind].push(r.extra ? { v: r.value, x: r.extra } : { v: r.value });
    else disabled[r.kind].push(r.value);
  }
  return { version, rules, disabled };
}

export async function getSignatures(env, since, limit = 20000) {
  const cursor = Math.max(0, Number(since) || 0);
  // A brand-new phone gets the last 30 days; after that only what is new.
  const cutoff = cursor === 0 ? Date.now() - 30 * DAY : 0;
  const { results } = await env.DB.prepare(
    "SELECT rowid AS id, sha256 FROM hashes WHERE rowid > ? AND added_at >= ? ORDER BY rowid LIMIT ?"
  ).bind(cursor, cutoff, limit).all();
  const next = results.length ? results[results.length - 1].id : cursor;
  return { hashes: results.map((r) => r.sha256), next, more: results.length === limit };
}

export async function checkUrls(env, urls) {
  const list = (Array.isArray(urls) ? urls : []).slice(0, 25).map(String);
  const out = [];
  const gsb = env.GSB_API_KEY ? await safeBrowsing(env, list) : new Map();
  for (const url of list) {
    const n = normUrl(url);
    const host = hostOf(url);
    const reasons = [];
    if (n) {
      const exact = await env.DB.prepare("SELECT source FROM bad_urls WHERE url = ?").bind(n).first();
      if (exact) reasons.push(`Known ${exact.source === "openphish" ? "phishing" : "malware"} link (${exact.source})`);
    }
    if (!reasons.length && host && !SHARED_HOSTS.has(host)) {
      const byHost = await env.DB.prepare("SELECT source FROM bad_urls WHERE host = ? LIMIT 1").bind(host).first();
      if (byHost) reasons.push(`Website ${host} is listed for ${byHost.source === "openphish" ? "phishing" : "spreading malware"} (${byHost.source})`);
    }
    if (gsb.has(url)) reasons.push(`Google Safe Browsing: ${gsb.get(url)}`);
    out.push({ url, verdict: reasons.length ? "malicious" : "unknown", reasons });
  }
  return { results: out };
}

async function safeBrowsing(env, urls) {
  const found = new Map();
  try {
    const res = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${env.GSB_API_KEY}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client: { clientId: "mobisafe", clientVersion: "1.0" },
        threatInfo: {
          threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: urls.map((url) => ({ url })),
        },
      }),
    });
    if (res.ok) {
      const data = await res.json();
      for (const m of data.matches || []) {
        found.set(m.threat.url, m.threatType.replace(/_/g, " ").toLowerCase());
      }
    }
  } catch { /* lookup is best effort */ }
  return found;
}

export async function checkHashes(env, hashes) {
  const list = (Array.isArray(hashes) ? hashes : [])
    .map((h) => String(h).toLowerCase()).filter((h) => SHA256.test(h)).slice(0, 50);
  const out = [];
  for (const h of list) {
    let row = await env.DB.prepare("SELECT source, name FROM hashes WHERE sha256 = ?").bind(h).first();
    if (!row && env.ABUSECH_AUTH_KEY) row = await malwareBazaarLookup(env, h);
    out.push(row ? { sha256: h, verdict: "malicious", source: row.source, name: row.name || null }
                 : { sha256: h, verdict: "unknown" });
  }
  return { results: out };
}

async function malwareBazaarLookup(env, sha) {
  try {
    const res = await fetch("https://mb-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Auth-Key": env.ABUSECH_AUTH_KEY, "content-type": "application/x-www-form-urlencoded" },
      body: `query=get_info&hash=${sha}`,
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (data.query_status !== "ok" || !data.data || !data.data.length) return null;
    const name = data.data[0].signature || data.data[0].file_name || null;
    await env.DB.prepare("INSERT OR IGNORE INTO hashes (sha256, source, name, added_at) VALUES (?, 'malwarebazaar', ?, ?)")
      .bind(sha, name, Date.now()).run();
    return { source: "malwarebazaar", name };
  } catch {
    return null;
  }
}

const STAT_KINDS = new Set(["file_blocked", "message_alarm", "app_alarm", "link_alarm", "scan"]);

export async function recordStats(env, payload) {
  const device = String(payload.device || "");
  if (!/^[a-f0-9-]{36}$/i.test(device)) throw new HttpError(400, "Bad device id");
  const day = new Date().toISOString().slice(0, 10);
  const stmts = [
    env.DB.prepare("INSERT INTO devices (device, last_seen) VALUES (?, ?) ON CONFLICT(device) DO UPDATE SET last_seen = excluded.last_seen")
      .bind(device, Date.now()),
  ];
  for (const [kind, n] of Object.entries(payload.counts || {})) {
    const count = Math.min(10_000, Math.max(0, Math.floor(Number(n) || 0)));
    if (!STAT_KINDS.has(kind) || count === 0) continue;
    stmts.push(env.DB.prepare(
      "INSERT INTO stats (day, kind, count) VALUES (?, ?, ?) ON CONFLICT(day, kind) DO UPDATE SET count = count + excluded.count"
    ).bind(day, kind, count));
  }
  await env.DB.batch(stmts);
  return { ok: true };
}

export async function appVersion(env) {
  const manual = await getMeta(env, "app_version");
  if (manual) return JSON.parse(manual);
  const cached = await getMeta(env, "app_version_cache");
  if (cached) {
    const c = JSON.parse(cached);
    if (Date.now() - c.at < 30 * 60 * 1000) return c.data;
  }
  if (!env.GITHUB_REPO) return { versionCode: 0 };
  try {
    const res = await fetch(`https://api.github.com/repos/${env.GITHUB_REPO}/releases/latest`, {
      headers: { "user-agent": "mobisafe-cloud", accept: "application/vnd.github+json" },
    });
    if (!res.ok) return { versionCode: 0 };
    const rel = await res.json();
    const m = /(\d+)$/.exec(rel.tag_name || "");
    const asset = (rel.assets || []).find((a) => /\.apk$/i.test(a.name));
    const data = {
      versionCode: m ? Number(m[1]) : 0,
      versionName: rel.name || rel.tag_name,
      apkUrl: asset ? asset.browser_download_url : null,
      notes: (rel.body || "").slice(0, 500),
      published: rel.published_at,
    };
    await setMeta(env, "app_version_cache", JSON.stringify({ at: Date.now(), data }));
    return data;
  } catch {
    return { versionCode: 0 };
  }
}

// ---------------------------------------------------------------- threat feeds

async function fetchText(env, url) {
  const headers = { "user-agent": "mobisafe-cloud" };
  if (env.ABUSECH_AUTH_KEY && url.includes("abuse.ch")) headers["Auth-Key"] = env.ABUSECH_AUTH_KEY;
  const res = await fetch(url, { headers });
  if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
  return res.text();
}

export function parseHashLines(text) {
  const out = new Set();
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("#")) continue;
    const m = line.toLowerCase().match(/\b[a-f0-9]{64}\b/);
    if (m) out.add(m[0]);
  }
  return [...out];
}

export function parseUrlLines(text) {
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const url = normUrl(t);
    const host = hostOf(t);
    if (url && host) out.push({ url, host });
  }
  return out;
}

export async function updateFeeds(env) {
  const report = {};
  const now = Date.now();

  try {
    const hashes = parseHashLines(await fetchText(env, FEEDS.malwarebazaar));
    await runBatches(env, hashes.map((h) =>
      env.DB.prepare("INSERT OR IGNORE INTO hashes (sha256, source, name, added_at) VALUES (?, 'malwarebazaar', NULL, ?)").bind(h, now)));
    report.malwarebazaar = hashes.length;
  } catch (e) { report.malwarebazaar = `error: ${e.message}`; }

  for (const feed of ["urlhaus", "openphish"]) {
    try {
      const urls = parseUrlLines(await fetchText(env, FEEDS[feed])).slice(0, 20000);
      await runBatches(env, urls.map((u) =>
        env.DB.prepare("INSERT INTO bad_urls (url, host, source, added_at) VALUES (?, ?, ?, ?) ON CONFLICT(url) DO UPDATE SET added_at = excluded.added_at")
          .bind(u.url, u.host, feed, now)));
      report[feed] = urls.length;
    } catch (e) { report[feed] = `error: ${e.message}`; }
  }

  // Phishing links die quickly: keep 45 days of them.
  await env.DB.prepare("DELETE FROM bad_urls WHERE added_at < ? AND source != 'admin'").bind(now - 45 * DAY).run();
  await setMeta(env, "feeds_updated", JSON.stringify({ at: now, report }));
  return report;
}

// ---------------------------------------------------------------- admin

async function adminSummary(env) {
  const one = async (sql, ...args) => (await env.DB.prepare(sql).bind(...args).first()) || {};
  const since30 = new Date(Date.now() - 30 * DAY).toISOString().slice(0, 10);
  const stats = await env.DB.prepare("SELECT day, kind, count FROM stats WHERE day >= ? ORDER BY day").bind(since30).all();
  return {
    hashes: (await one("SELECT COUNT(*) AS n FROM hashes")).n,
    hashes7d: (await one("SELECT COUNT(*) AS n FROM hashes WHERE added_at > ?", Date.now() - 7 * DAY)).n,
    badUrls: (await one("SELECT COUNT(*) AS n FROM bad_urls")).n,
    rules: (await one("SELECT COUNT(*) AS n FROM rules WHERE active = 1")).n,
    devices7d: (await one("SELECT COUNT(*) AS n FROM devices WHERE last_seen > ?", Date.now() - 7 * DAY)).n,
    feeds: JSON.parse((await getMeta(env, "feeds_updated")) || "null"),
    appVersion: await appVersion(env),
    stats: stats.results,
  };
}

async function adminRules(env, kind) {
  const q = kind
    ? env.DB.prepare("SELECT kind, value, extra, active, updated_at FROM rules WHERE kind = ? ORDER BY updated_at DESC LIMIT 500").bind(kind)
    : env.DB.prepare("SELECT kind, value, extra, active, updated_at FROM rules ORDER BY updated_at DESC LIMIT 500");
  return { rules: (await q.all()).results };
}

async function upsertRule(env, b, active) {
  const kind = String(b.kind || "");
  const value = String(b.value || "").trim().toLowerCase();
  if (!RULE_KINDS.includes(kind)) throw new HttpError(400, `kind must be one of ${RULE_KINDS.join(", ")}`);
  if (!value || value.length > 200) throw new HttpError(400, "value is required (max 200 characters)");
  const extra = b.extra == null || b.extra === "" ? null : String(b.extra).slice(0, 200);
  await env.DB.prepare(
    "INSERT INTO rules (kind, value, extra, active, updated_at) VALUES (?, ?, ?, ?, ?) " +
    "ON CONFLICT(kind, value) DO UPDATE SET extra = COALESCE(excluded.extra, rules.extra), active = excluded.active, updated_at = excluded.updated_at"
  ).bind(kind, value, extra, active ? 1 : 0, Date.now()).run();
  return { ok: true };
}

async function adminAddHashes(env, b) {
  const list = (Array.isArray(b.hashes) ? b.hashes : String(b.hashes || "").split(/[\s,]+/))
    .map((h) => String(h).toLowerCase().trim()).filter((h) => SHA256.test(h)).slice(0, 5000);
  const name = b.name ? String(b.name).slice(0, 120) : null;
  const now = Date.now();
  await runBatches(env, list.map((h) =>
    env.DB.prepare("INSERT INTO hashes (sha256, source, name, added_at) VALUES (?, 'admin', ?, ?) ON CONFLICT(sha256) DO UPDATE SET name = COALESCE(excluded.name, hashes.name)")
      .bind(h, name, now)));
  return { added: list.length };
}

// ---------------------------------------------------------------- router

export async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method;

  if (method === "OPTIONS") return json({}, 204);

  if (path === "/" || path === "/v1/health") {
    return json({ ok: true, service: "Mobisafe Cloud", time: new Date().toISOString() });
  }
  if (path === "/v1/rules" && method === "GET") return json(await getRules(env, url.searchParams.get("v")));
  if (path === "/v1/signatures" && method === "GET") return json(await getSignatures(env, url.searchParams.get("since")));
  if (path === "/v1/check-url" && method === "POST") return json(await checkUrls(env, (await body(request)).urls));
  if (path === "/v1/check-hash" && method === "POST") return json(await checkHashes(env, (await body(request)).hashes));
  if (path === "/v1/stats" && method === "POST") return json(await recordStats(env, await body(request, 5000)));
  if (path === "/v1/app-version" && method === "GET") return json(await appVersion(env));

  if (path === "/admin" && method === "GET") {
    return new Response(ADMIN_HTML, {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "x-frame-options": "DENY",
        "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'",
      },
    });
  }
  if (path.startsWith("/admin/api/")) {
    if (!isAdmin(request, env)) return bad("Wrong or missing admin token", 401);
    const sub = path.slice("/admin/api/".length);
    if (sub === "summary" && method === "GET") return json(await adminSummary(env));
    if (sub === "rules" && method === "GET") return json(await adminRules(env, url.searchParams.get("kind")));
    if (sub === "rules" && method === "POST") return json(await upsertRule(env, await body(request), true));
    if (sub === "rules/disable" && method === "POST") return json(await upsertRule(env, await body(request), false));
    if (sub === "hashes" && method === "POST") return json(await adminAddHashes(env, await body(request, 1_000_000)));
    if (sub === "refresh-feeds" && method === "POST") return json(await updateFeeds(env));
    if (sub === "app-version" && method === "POST") {
      const b = await body(request);
      if (b.clear) await env.DB.prepare("DELETE FROM meta WHERE key = 'app_version'").run();
      else {
        if (!Number.isInteger(b.versionCode) || !/^https:\/\//.test(b.apkUrl || "")) throw new HttpError(400, "versionCode (number) and https apkUrl are required");
        await setMeta(env, "app_version", JSON.stringify({
          versionCode: b.versionCode, versionName: String(b.versionName || b.versionCode),
          apkUrl: b.apkUrl, notes: String(b.notes || "").slice(0, 500),
        }));
      }
      return json({ ok: true });
    }
  }
  return bad("Not found", 404);
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (e) {
      if (e instanceof HttpError) return bad(e.message, e.status);
      console.error(e);
      return bad("Server error", 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(updateFeeds(env));
  },
};
