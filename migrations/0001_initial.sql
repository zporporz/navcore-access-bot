CREATE TABLE access_requests (
  interaction_id TEXT PRIMARY KEY NOT NULL,
  guild_id TEXT NOT NULL,
  discord_user_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','acknowledged','declined'))
);
CREATE INDEX access_requests_user_time ON access_requests(guild_id, discord_user_id, created_at);
CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY,
  interaction_id TEXT REFERENCES access_requests(interaction_id),
  actor_id TEXT,
  event_type TEXT NOT NULL CHECK(event_type IN ('request_created','request_acknowledged','request_declined','security_notification')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
