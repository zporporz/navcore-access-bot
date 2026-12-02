# NAVCORE Access Bot
Discord HTTP interactions backend for account-owner inquiries and security notifications. Never collects or distributes authentication codes. Audit does not identify actual login users.

## Setup
Worker: set DISCORD_PUBLIC_KEY, DISCORD_GUILD_ID, REQUEST_CHANNEL_ID and REQUEST_ROLE_ID. D1 binding DB must exist with initial schema (if initialized manually, do not reapply non-idempotent migration). Discord endpoint /interactions; /health returns the stage.
GitHub Actions: set repository secret DISCORD_BOT_TOKEN and repository variables DISCORD_APPLICATION_ID, DISCORD_GUILD_ID. Run workflow Register Discord panel command manually from main. Never put tokens in source or chat. Run /navcore-panel as an administrator in the configured request channel. Members with the configured role can submit inquiries; the bot records Discord user ID and timestamp in D1. Rate limits: one per 5 minutes, five per rolling 24 hours. D1 console: SELECT * FROM access_requests ORDER BY created_at DESC; no authentication codes or account secrets stored. Admin-only Discord audit notifications and Gmail integration are deferred.
## Development
Node 22+, npm install, npm run typecheck, npm test. Copy .dev.vars.example to .dev.vars for local configuration. npm run dev. 
