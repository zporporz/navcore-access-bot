# NAVCORE Access Bot
Discord HTTP interactions backend for request auditing and owner-only security notifications. Never collects, stores or forwards authentication codes.

## Development
Node 22+, npm install, npm test, npm run typecheck.
Copy .dev.vars.example to .dev.vars for local development; set the Discord application public key. Run npm run dev. GET /health returns status; POST /interactions accepts signed Discord PING requests only at this stage.

## Before deployment
Create a free D1 database and replace the placeholder database_id in wrangler.toml. Apply migrations with Wrangler. Configure DISCORD_PUBLIC_KEY using Wrangler secret put. Deploy only after review, then configure Discord's Interactions Endpoint URL to the HTTPS Worker URL plus /interactions. No bot token required for this stage.
Do not publish or share authentication codes. Audit requests do not prove who actually logged in.
