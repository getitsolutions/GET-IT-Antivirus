// Runs the Worker against a real SQLite database (Node's built-in node:sqlite) that mimics Cloudflare D1.
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import worker, { updateFeeds } from "../src/index.js";

class Stmt {
  constructor(db, sql) { this.db = db; this.sql = sql; this.args = []; }
  bind(...a) { this.args = a; return this; }
  async first() { return this.db.prepare(this.sql).get(...this.args) ?? null; }
  async all() { return { results: this.db.prepare(this.sql).all(...this.args) }; }
  async run() { this.db.prepare(this.sql).run(...this.args); return { success: true }; }
}
class D1 {
  constructor() { this.db = new DatabaseSync(":memory:"); }
  prepare(sql) { return new Stmt(this.db, sql); }
  async batch(list) { this.db.exec("BEGIN"); try { for (const s of list) await s.run(); this.db.exec("COMMIT"); } catch (e) { this.db.exec("ROLLBACK"); throw e; } }
  exec(sql) { this.db.exec(sql); }
}

const DB = new D1();
DB.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
DB.exec(readFileSync(new URL("../seed.sql", import.meta.url), "utf8"));
const env = { DB, ADMIN_TOKEN: "test-admin-token-123", GITHUB_REPO: "" };

// fake network for the threat feeds
const EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
globalThis.fetch = async (url) => {
  url = String(url);
  if (url.includes("bazaar")) return new Response(`# header\n${EICAR}\n${"a".repeat(64)}\n`);
  if (url.includes("urlhaus")) return new Response("# x\nhttp://evil-loader.example/payload.apk\nhttps://github.com/someone/bad/raw/x.apk\n");
  if (url.includes("openphish")) return new Response("https://sbi-kyc-verify.top/login\n");
  return new Response("not found", { status: 404 });
};

const call = async (method, path, data, token) => {
  const headers = { "content-type": "application/json" };
  if (token) headers.authorization = "Bearer " + token;
  const res = await worker.fetch(new Request("https://cloud.test" + path, { method, headers, body: data ? JSON.stringify(data) : undefined }), env);
  const text = await res.text();
  let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: res.status, body: j };
};

let r = await call("GET", "/v1/health");
assert.equal(r.body.ok, true);

r = await call("GET", "/v1/rules");
assert.ok(r.body.rules.phrase.length > 50, "seeded phrases");
assert.ok(r.body.rules.remote_app.some((x) => x.v === "com.anydesk.anydeskandroid" && x.x === "AnyDesk"));
const v1 = r.body.version;
r = await call("GET", "/v1/rules?v=" + v1);
assert.equal(r.body.unchanged, true);

// admin auth
r = await call("GET", "/admin/api/summary");
assert.equal(r.status, 401);
r = await call("GET", "/admin/api/summary", null, "wrong-token-xxxxxx");
assert.equal(r.status, 401);

// feeds
const report = await updateFeeds(env);
assert.equal(report.malwarebazaar, 2);
assert.equal(report.urlhaus, 2);
assert.equal(report.openphish, 1);

// signatures paging
r = await call("GET", "/v1/signatures?since=0");
assert.equal(r.body.hashes.length, 2);
const cursor = r.body.next;
r = await call("GET", "/v1/signatures?since=" + cursor);
assert.equal(r.body.hashes.length, 0);

// hash check
r = await call("POST", "/v1/check-hash", { hashes: [EICAR, "b".repeat(64), "not-a-hash"] });
assert.equal(r.body.results.length, 2);
assert.equal(r.body.results[0].verdict, "malicious");
assert.equal(r.body.results[1].verdict, "unknown");

// url check: exact, host, shared-host protection, clean
r = await call("POST", "/v1/check-url", { urls: [
  "https://sbi-kyc-verify.top/login", "http://evil-loader.example/other", "https://github.com/someone/good", "https://www.onlinesbi.sbi/",
] });
const v = r.body.results.map((x) => x.verdict);
assert.deepEqual(v, ["malicious", "malicious", "unknown", "unknown"]);

// admin: add rule, disable rule, rules version moves
r = await call("POST", "/admin/api/rules", { kind: "phrase", value: "Electricity Bill Pending Today", extra: "bill / challan threat" }, env.ADMIN_TOKEN);
assert.equal(r.body.ok, true);
r = await call("POST", "/admin/api/rules/disable", { kind: "phrase", value: "refund" }, env.ADMIN_TOKEN);
r = await call("GET", "/v1/rules?v=" + v1);
assert.notEqual(r.body.unchanged, true);
assert.ok(r.body.rules.phrase.some((x) => x.v === "electricity bill pending today"));
assert.ok(r.body.disabled.phrase.includes("refund"));
r = await call("POST", "/admin/api/rules", { kind: "nonsense", value: "x" }, env.ADMIN_TOKEN);
assert.equal(r.status, 400);

// admin hashes
r = await call("POST", "/admin/api/hashes", { hashes: "c".repeat(64) + "\n" + "zz", name: "Fake YONO" }, env.ADMIN_TOKEN);
assert.equal(r.body.added, 1);
r = await call("GET", "/v1/signatures?since=" + cursor);
assert.deepEqual(r.body.hashes, ["c".repeat(64)]);

// stats
r = await call("POST", "/v1/stats", { device: "123e4567-e89b-12d3-a456-426614174000", counts: { file_blocked: 2, message_alarm: 1, bogus: 5 } });
assert.equal(r.body.ok, true);
r = await call("POST", "/v1/stats", { device: "bad" });
assert.equal(r.status, 400);
r = await call("GET", "/admin/api/summary", null, env.ADMIN_TOKEN);
assert.equal(r.body.devices7d, 1);
assert.equal(r.body.hashes, 3);
assert.ok(r.body.stats.some((s) => s.kind === "file_blocked" && s.count === 2));

// app version override
r = await call("POST", "/admin/api/app-version", { versionCode: 9, versionName: "1.9", apkUrl: "https://example.com/Mobisafe.apk" }, env.ADMIN_TOKEN);
r = await call("GET", "/v1/app-version");
assert.equal(r.body.versionCode, 9);

// admin page served, bad body
r = await call("GET", "/admin");
assert.ok(String(r.body).includes("Mobisafe Cloud admin"));
const bodyRes = await worker.fetch(new Request("https://cloud.test/v1/check-url", { method: "POST", body: "{oops" }), env);
assert.equal(bodyRes.status, 400);
r = await call("GET", "/nope");
assert.equal(r.status, 404);

console.log("All Mobisafe Cloud tests passed ✓");
