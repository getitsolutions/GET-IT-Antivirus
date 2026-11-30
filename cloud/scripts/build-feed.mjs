// Builds the Mobisafe threat feed that every phone downloads (runs on GitHub every 6 hours).
//
//   node build-feed.mjs <cloudDir> <previousFeedDir> <outDir>
//
// Output files (served from the repo's "threat-feed" branch):
//   rules.json       detection rules (from cloud/seed-rules.json), same format as Mobisafe Cloud /v1/rules
//   signatures.txt   SHA-256 of recent malware (MalwareBazaar), newest 60,000 kept
//   bad_hosts.txt    websites currently spreading malware or phishing (URLhaus, OpenPhish)
//   meta.json        versions and counts, so phones only download what changed
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";

const [cloudDir = "cloud", prevDir = "feed", outDir = "out"] = process.argv.slice(2);
const MAX_SIGS = 60_000;
const MAX_HOSTS = 50_000;

const SHARED_HOSTS = new Set([
  "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gist.github.com",
  "drive.google.com", "docs.google.com", "storage.googleapis.com", "googleusercontent.com",
  "dropbox.com", "dl.dropboxusercontent.com", "onedrive.live.com", "1drv.ms", "mediafire.com",
  "cdn.discordapp.com", "discord.com", "t.me", "telegram.org", "bit.ly", "tinyurl.com",
  "pastebin.com", "bitbucket.org", "gitlab.com", "sourceforge.net", "archive.org", "mega.nz",
  "whatsapp.com", "wa.me", "facebook.com", "instagram.com", "youtube.com", "youtu.be", "google.com",
  "sites.google.com", "forms.gle", "linktr.ee", "ipfs.io", "web.app", "firebaseapp.com", "pages.dev",
  "workers.dev", "netlify.app", "vercel.app", "github.io", "weebly.com", "wixsite.com", "blogspot.com",
]);

const FEEDS = {
  malwarebazaar: "https://bazaar.abuse.ch/export/txt/sha256/recent/",
  urlhaus: "https://urlhaus.abuse.ch/downloads/text_recent/",
  openphish: "https://openphish.com/feed.txt",
};

const sha = (s) => createHash("sha256").update(s).digest("hex").slice(0, 16);
const read = (p, d = "") => (existsSync(p) ? readFileSync(p, "utf8") : d);
const lines = (s) => s.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));

export function hostOf(url) {
  try {
    const u = new URL(/^[a-z]+:\/\//i.test(url) ? url : "http://" + url);
    return u.hostname.toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
  } catch {
    return null;
  }
}

async function fetchText(url) {
  if (process.env.FEED_FIXTURES) {
    const name = Object.entries(FEEDS).find(([, u]) => u === url)[0];
    return read(join(process.env.FEED_FIXTURES, name + ".txt"));
  }
  const headers = { "user-agent": "mobisafe-feed" };
  if (process.env.ABUSECH_AUTH_KEY && url.includes("abuse.ch")) headers["Auth-Key"] = process.env.ABUSECH_AUTH_KEY;
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(60_000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
}

function buildRules(seed) {
  const rules = {};
  const disabled = {};
  for (const [kind, val] of Object.entries(seed)) {
    if (kind === "disabled") continue;
    const list = (rules[kind] = []);
    if (Array.isArray(val)) val.forEach((v) => list.push({ v: String(v).toLowerCase() }));
    else for (const [k, v] of Object.entries(val)) {
      if (Array.isArray(v)) v.forEach((p) => list.push({ v: String(p).toLowerCase(), x: k })); // phrase: category -> phrases
      else list.push({ v: String(k).toLowerCase(), x: String(v) });                        // apps: package -> label
    }
  }
  for (const [kind, vals] of Object.entries(seed.disabled || {})) disabled[kind] = vals.map((v) => String(v).toLowerCase());
  return { rules, disabled };
}

async function main() {
  mkdirSync(outDir, { recursive: true });
  const prevMeta = JSON.parse(read(join(prevDir, "meta.json"), "{}"));
  const sources = {};

  // 1. Rules
  const { rules, disabled } = buildRules(JSON.parse(read(join(cloudDir, "seed-rules.json"))));
  const rulesBody = JSON.stringify({ rules, disabled });
  const rulesHash = sha(rulesBody);
  const rulesVersion = prevMeta.rulesHash === rulesHash ? prevMeta.rulesVersion : Date.now();
  writeFileSync(join(outDir, "rules.json"), JSON.stringify({ version: rulesVersion, rules, disabled }));

  // 2. Malware signatures: keep the old ones, add the new ones, keep the newest MAX_SIGS
  const sigs = lines(read(join(prevDir, "signatures.txt"))).filter((h) => /^[a-f0-9]{64}$/.test(h));
  const seen = new Set(sigs);
  try {
    let added = 0;
    for (const l of lines(await fetchText(FEEDS.malwarebazaar))) {
      const m = l.toLowerCase().match(/\b[a-f0-9]{64}\b/);
      if (m && !seen.has(m[0])) { seen.add(m[0]); sigs.push(m[0]); added++; }
    }
    sources.malwarebazaar = `+${added}`;
  } catch (e) { sources.malwarebazaar = `error: ${e.message}`; }
  // abuse.ch retired its open download files: with a free key (auth.abuse.ch) use their API instead
  if (process.env.ABUSECH_AUTH_KEY && !String(sources.malwarebazaar).startsWith("+")) {
    try {
      const res = await fetch("https://mb-api.abuse.ch/api/v1/", {
        method: "POST",
        headers: { "Auth-Key": process.env.ABUSECH_AUTH_KEY, "content-type": "application/x-www-form-urlencoded" },
        body: "query=get_recent&selector=time",
        signal: AbortSignal.timeout(60_000),
      });
      const data = await res.json();
      let added = 0;
      for (const d of data.data || []) {
        const h = String(d.sha256_hash || "").toLowerCase();
        if (/^[a-f0-9]{64}$/.test(h) && !seen.has(h)) { seen.add(h); sigs.push(h); added++; }
      }
      sources.malwarebazaar = `+${added} (API, ${data.query_status})`;
    } catch (e) { sources.malwarebazaar += `; API error: ${e.message}`; }
  }
  // Admin-added hashes (cloud/extra-hashes.txt) are always included
  for (const l of lines(read(join(cloudDir, "extra-hashes.txt")))) {
    const h = l.toLowerCase().split(/[\s,]/)[0];
    if (/^[a-f0-9]{64}$/.test(h) && !seen.has(h)) { seen.add(h); sigs.push(h); }
  }
  const sigOut = sigs.slice(-MAX_SIGS);
  const sigText = sigOut.join("\n") + "\n";
  writeFileSync(join(outDir, "signatures.txt"), sigText);

  // 3. Bad websites: fresh lists first, then recent previous ones, minus big shared sites
  const fresh = [];
  for (const feed of ["openphish", "urlhaus"]) {
    try {
      let n = 0;
      for (const l of lines(await fetchText(FEEDS[feed]))) {
        const h = hostOf(l);
        if (h && h.includes(".") && !SHARED_HOSTS.has(h)) { fresh.push(h); n++; }
      }
      sources[feed] = `${n} links`;
    } catch (e) { sources[feed] = `error: ${e.message}`; }
  }
  if (process.env.ABUSECH_AUTH_KEY && !String(sources.urlhaus).endsWith("links")) {
    try {
      const res = await fetch("https://urlhaus-api.abuse.ch/v1/urls/recent/", {
        headers: { "Auth-Key": process.env.ABUSECH_AUTH_KEY }, signal: AbortSignal.timeout(60_000),
      });
      const data = await res.json();
      let n = 0;
      for (const u of data.urls || []) {
        const h = hostOf(u.url || "");
        if (h && h.includes(".") && !SHARED_HOSTS.has(h)) { fresh.push(h); n++; }
      }
      sources.urlhaus = `${n} links (API, ${data.query_status})`;
    } catch (e) { sources.urlhaus += `; API error: ${e.message}`; }
  }
  for (const l of lines(read(join(cloudDir, "extra-bad-hosts.txt")))) fresh.push(l.toLowerCase());
  const hosts = [...new Set([...fresh, ...lines(read(join(prevDir, "bad_hosts.txt")))])]
    .filter((h) => !SHARED_HOSTS.has(h)).slice(0, MAX_HOSTS);
  const hostText = hosts.join("\n") + "\n";
  writeFileSync(join(outDir, "bad_hosts.txt"), hostText);

  const meta = {
    updated: new Date().toISOString(),
    rulesVersion, rulesHash,
    signaturesVersion: sha(sigText), signatures: sigOut.length,
    hostsVersion: sha(hostText), badHosts: hosts.length,
    sources,
  };
  writeFileSync(join(outDir, "meta.json"), JSON.stringify(meta, null, 2));
  writeFileSync(join(outDir, "README.md"),
    `# Mobisafe threat feed\n\nUpdated automatically every 6 hours. Last update: ${meta.updated}\n\n` +
    `- ${meta.signatures} malware signatures\n- ${meta.badHosts} dangerous websites\n- rules version ${rulesVersion}\n\nSources: ${JSON.stringify(sources)}\n`);
  console.log(JSON.stringify(meta, null, 2));
}

main().catch((e) => { console.error(e); process.exit(1); });
