// Turns seed-rules.json into seed.sql (INSERT OR IGNORE, so admin edits are never overwritten).
import { readFileSync, writeFileSync } from "node:fs";
const seed = JSON.parse(readFileSync(new URL("../seed-rules.json", import.meta.url)));
const q = (s) => (s == null ? "NULL" : "'" + String(s).replace(/'/g, "''") + "'");
const rows = [];
for (const [kind, val] of Object.entries(seed)) {
  if (Array.isArray(val)) val.forEach((v) => rows.push([kind, v, null]));
  else for (const [k, v] of Object.entries(val)) {
    if (Array.isArray(v)) v.forEach((p) => rows.push([kind, p, k]));   // phrase: category -> phrases
    else rows.push([kind, k, v]);                                       // apps: package -> label
  }
}
const sql = rows.map(([k, v, x]) =>
  `INSERT OR IGNORE INTO rules (kind, value, extra, active, updated_at) VALUES (${q(k)}, ${q(String(v).toLowerCase())}, ${q(x)}, 1, 1);`
).join("\n") + "\n";
writeFileSync(new URL("../seed.sql", import.meta.url), sql);
console.log(`seed.sql: ${rows.length} rules`);
