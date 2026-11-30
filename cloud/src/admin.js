// Admin page for Mobisafe Cloud. Served at /admin; the admin token is kept only in this browser.
export const ADMIN_HTML = String.raw`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mobisafe Cloud admin</title>
<style>
  :root { --brand:#0F6E56; --bg:#f6f7f6; --card:#fff; --text:#1d1d1b; --muted:#666; --line:#e3e3df; --red:#B71C1C; }
  @media (prefers-color-scheme: dark) { :root { --bg:#141414; --card:#1e1e1e; --text:#eee; --muted:#aaa; --line:#333; } }
  * { box-sizing: border-box; }
  body { margin:0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background:var(--bg); color:var(--text); }
  header { background:var(--brand); color:#fff; padding:14px 18px; display:flex; align-items:center; gap:10px; }
  header h1 { font-size:18px; margin:0; font-weight:600; }
  main { max-width:1000px; margin:0 auto; padding:16px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; margin-bottom:14px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(150px,1fr)); gap:10px; }
  .metric { background:var(--bg); border-radius:8px; padding:10px; }
  .metric b { display:block; font-size:22px; }
  .metric span { color:var(--muted); font-size:13px; }
  h2 { font-size:16px; margin:0 0 10px; }
  input, select, textarea, button { font:inherit; padding:8px 10px; border-radius:8px; border:1px solid var(--line); background:var(--card); color:var(--text); }
  button { background:var(--brand); color:#fff; border:none; cursor:pointer; }
  button.ghost { background:transparent; color:var(--brand); border:1px solid var(--brand); }
  button.danger { background:transparent; color:var(--red); border:1px solid var(--red); padding:4px 8px; font-size:13px; }
  .row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  td, th { text-align:left; padding:6px; border-bottom:1px solid var(--line); vertical-align:top; }
  .muted { color:var(--muted); font-size:13px; }
  .off { opacity:.5; text-decoration:line-through; }
  #msg { min-height:20px; font-size:14px; }
  .bar { height:10px; background:var(--brand); border-radius:3px; }
</style>
</head>
<body>
<header>
  <svg width="26" height="26" viewBox="0 0 24 24" aria-hidden="true"><path fill="#fff" d="M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z"/></svg>
  <h1>Mobisafe Cloud admin</h1>
</header>
<main>
  <div class="card" id="login">
    <h2>Sign in</h2>
    <div class="row">
      <input id="token" type="password" placeholder="Admin token" style="flex:1;min-width:220px">
      <button onclick="saveToken()">Open dashboard</button>
    </div>
    <p class="muted">The admin token is the MOBISAFE_ADMIN_TOKEN secret you set when deploying. It's stored only in this browser.</p>
  </div>

  <div id="app" style="display:none">
    <div id="msg"></div>

    <div class="card">
      <div class="row" style="justify-content:space-between">
        <h2>Overview</h2>
        <div class="row">
          <button class="ghost" onclick="refreshFeeds()">Update threat feeds now</button>
          <button class="ghost" onclick="logout()">Sign out</button>
        </div>
      </div>
      <div class="grid" id="metrics"></div>
      <p class="muted" id="feeds"></p>
    </div>

    <div class="card">
      <h2>Threats blocked on phones (last 30 days)</h2>
      <div id="chart" class="muted">No data yet.</div>
    </div>

    <div class="card">
      <h2>Add a rule (phones pick it up at their next sync)</h2>
      <div class="row">
        <select id="kind">
          <option value="phrase">Scam phrase (WhatsApp message)</option>
          <option value="brand">Brand to protect from fake websites</option>
          <option value="official">Official website (never flagged)</option>
          <option value="shortener">Link shortener</option>
          <option value="risky_tld">Risky domain ending (e.g. xyz)</option>
          <option value="remote_app">Remote-control app (package name)</option>
          <option value="mirror_app">Screen-mirroring app (package name)</option>
          <option value="modded_whatsapp">Modded WhatsApp (package name)</option>
          <option value="scam_word">Scam word in APK names</option>
          <option value="trusted_store">Trusted app store (package name)</option>
        </select>
        <input id="value" placeholder="Value, e.g. electricity bill pending" style="flex:1;min-width:200px">
        <input id="extra" placeholder="Category or app name (optional)" style="min-width:180px">
        <button onclick="addRule()">Add</button>
      </div>
      <p class="muted">Phrase categories: bank / KYC threat, OTP / PIN request, prize / lottery, fake job / task, police / legal threat, bill / challan threat, remote-control request, investment scam, fake customer care / refund.</p>
    </div>

    <div class="card">
      <h2>Add malware hashes</h2>
      <textarea id="hashes" rows="3" style="width:100%" placeholder="SHA-256 hashes, one per line"></textarea>
      <div class="row" style="margin-top:8px">
        <input id="hashName" placeholder="Malware name (optional)" style="flex:1">
        <button onclick="addHashes()">Add hashes</button>
      </div>
    </div>

    <div class="card">
      <div class="row" style="justify-content:space-between">
        <h2>Rules</h2>
        <select id="filter" onchange="loadRules()">
          <option value="">All kinds</option>
          <option>phrase</option><option>brand</option><option>official</option><option>shortener</option>
          <option>risky_tld</option><option>remote_app</option><option>mirror_app</option>
          <option>modded_whatsapp</option><option>scam_word</option><option>trusted_store</option>
        </select>
      </div>
      <table><thead><tr><th>Kind</th><th>Value</th><th>Extra</th><th></th></tr></thead><tbody id="rules"></tbody></table>
    </div>

    <div class="card">
      <h2>App updates</h2>
      <p class="muted" id="appver"></p>
      <p class="muted">By default phones are offered the latest APK from your GitHub Releases. You can override it here.</p>
      <div class="row">
        <input id="vc" type="number" placeholder="Version code" style="width:140px">
        <input id="vurl" placeholder="https://…/Mobisafe.apk" style="flex:1;min-width:220px">
        <button onclick="setVersion()">Publish update</button>
        <button class="ghost" onclick="clearVersion()">Use GitHub Releases</button>
      </div>
    </div>
  </div>
</main>
<script>
var TOKEN = localStorage.getItem("mobisafe_admin") || "";
function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]; }); }
function say(t, bad) { var m = document.getElementById("msg"); m.textContent = t; m.style.color = bad ? "var(--red)" : "var(--brand)"; }
async function api(path, data) {
  var opt = { headers: { authorization: "Bearer " + TOKEN } };
  if (data !== undefined) { opt.method = "POST"; opt.headers["content-type"] = "application/json"; opt.body = JSON.stringify(data); }
  var r = await fetch("/admin/api/" + path, opt);
  var j = await r.json().catch(function () { return {}; });
  if (r.status === 401) { logout(); throw new Error("Wrong admin token"); }
  if (!r.ok) throw new Error(j.error || ("HTTP " + r.status));
  return j;
}
function saveToken() { TOKEN = document.getElementById("token").value.trim(); localStorage.setItem("mobisafe_admin", TOKEN); start(); }
function logout() { localStorage.removeItem("mobisafe_admin"); TOKEN = ""; document.getElementById("app").style.display = "none"; document.getElementById("login").style.display = ""; }
async function start() {
  if (!TOKEN) return;
  try {
    await loadSummary();
    document.getElementById("login").style.display = "none";
    document.getElementById("app").style.display = "";
    loadRules();
  } catch (e) { say(e.message, true); }
}
function metric(label, value) { return '<div class="metric"><b>' + esc(value) + '</b><span>' + esc(label) + '</span></div>'; }
async function loadSummary() {
  var s = await api("summary");
  document.getElementById("metrics").innerHTML =
    metric("Malware signatures", s.hashes) + metric("Added in 7 days", s.hashes7d) +
    metric("Phishing / malware links", s.badUrls) + metric("Active rules", s.rules) + metric("Phones active (7 days)", s.devices7d);
  var f = s.feeds;
  document.getElementById("feeds").textContent = f ? ("Threat feeds last updated " + new Date(f.at).toLocaleString() + " — " + JSON.stringify(f.report)) : "Threat feeds have not run yet — tap 'Update threat feeds now'.";
  var v = s.appVersion || {};
  document.getElementById("appver").textContent = v.versionCode ? ("Phones are offered version " + v.versionCode + " (" + (v.versionName || "") + ")") : "No app update published yet.";
  var totals = {};
  (s.stats || []).forEach(function (r) { totals[r.kind] = (totals[r.kind] || 0) + r.count; });
  var labels = { file_blocked: "Dangerous files blocked", message_alarm: "Scam messages", link_alarm: "Bad links", app_alarm: "Dangerous apps", scan: "Scans run" };
  var max = Math.max.apply(null, Object.values(totals).concat([1]));
  var html = Object.keys(labels).map(function (k) {
    var n = totals[k] || 0;
    return '<div style="margin:6px 0"><div class="row" style="justify-content:space-between"><span>' + labels[k] + '</span><b>' + n + '</b></div><div class="bar" style="width:' + Math.max(1, Math.round(n / max * 100)) + '%"></div></div>';
  }).join("");
  document.getElementById("chart").innerHTML = html;
}
async function loadRules() {
  var k = document.getElementById("filter").value;
  var r = await api("rules" + (k ? "?kind=" + encodeURIComponent(k) : ""));
  document.getElementById("rules").innerHTML = r.rules.map(function (x) {
    return '<tr class="' + (x.active ? "" : "off") + '"><td>' + esc(x.kind) + '</td><td>' + esc(x.value) + '</td><td>' + esc(x.extra) + '</td><td>' +
      (x.active ? '<button class="danger" data-k="' + esc(x.kind) + '" data-v="' + esc(x.value) + '" onclick="disableRule(this)">Disable</button>'
                : '<button class="danger" data-k="' + esc(x.kind) + '" data-v="' + esc(x.value) + '" onclick="enableRule(this)">Enable</button>') + '</td></tr>';
  }).join("") || '<tr><td colspan="4" class="muted">No rules yet.</td></tr>';
}
async function addRule() {
  try {
    await api("rules", { kind: document.getElementById("kind").value, value: document.getElementById("value").value, extra: document.getElementById("extra").value });
    document.getElementById("value").value = ""; say("Rule added. Phones get it at their next sync."); loadRules(); loadSummary();
  } catch (e) { say(e.message, true); }
}
async function disableRule(b) { try { await api("rules/disable", { kind: b.dataset.k, value: b.dataset.v }); say("Rule disabled."); loadRules(); } catch (e) { say(e.message, true); } }
async function enableRule(b) { try { await api("rules", { kind: b.dataset.k, value: b.dataset.v }); say("Rule enabled."); loadRules(); } catch (e) { say(e.message, true); } }
async function addHashes() {
  try {
    var r = await api("hashes", { hashes: document.getElementById("hashes").value, name: document.getElementById("hashName").value });
    document.getElementById("hashes").value = ""; say(r.added + " hash(es) added."); loadSummary();
  } catch (e) { say(e.message, true); }
}
async function refreshFeeds() { try { say("Updating threat feeds…"); var r = await api("refresh-feeds", {}); say("Feeds updated: " + JSON.stringify(r)); loadSummary(); } catch (e) { say(e.message, true); } }
async function setVersion() {
  try {
    await api("app-version", { versionCode: parseInt(document.getElementById("vc").value, 10), apkUrl: document.getElementById("vurl").value.trim() });
    say("Update published. Phones see it within a few hours."); loadSummary();
  } catch (e) { say(e.message, true); }
}
async function clearVersion() { try { await api("app-version", { clear: true }); say("Using GitHub Releases again."); loadSummary(); } catch (e) { say(e.message, true); } }
start();
</script>
</body>
</html>`;
