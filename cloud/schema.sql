-- Mobisafe Cloud database (Cloudflare D1)
CREATE TABLE IF NOT EXISTS hashes (
  sha256   TEXT PRIMARY KEY,
  source   TEXT,
  name     TEXT,
  added_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS hashes_added ON hashes(added_at);

CREATE TABLE IF NOT EXISTS bad_urls (
  url      TEXT PRIMARY KEY,
  host     TEXT NOT NULL,
  source   TEXT,
  added_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS bad_urls_host ON bad_urls(host);
CREATE INDEX IF NOT EXISTS bad_urls_added ON bad_urls(added_at);

CREATE TABLE IF NOT EXISTS rules (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind       TEXT NOT NULL,
  value      TEXT NOT NULL,
  extra      TEXT,
  active     INTEGER NOT NULL DEFAULT 1,
  updated_at INTEGER NOT NULL,
  UNIQUE(kind, value)
);

CREATE TABLE IF NOT EXISTS stats (
  day   TEXT NOT NULL,
  kind  TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, kind)
);

CREATE TABLE IF NOT EXISTS devices (
  device    TEXT PRIMARY KEY,
  last_seen INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT
);
