# Deployment Guide: Threat Modelling Studio

Author: Created by Ian Loe, Tactics Solutions  
Target Plan: Cloudflare Workers Paid Plan (Single Worker with Static Assets)

## 1. Prerequisites
- Node.js 26 LTS (`v26.15.0` verified)
- `pnpm` (`10.28.1` verified)
- Cloudflare account on the **Workers Paid** plan (required for Browser Run, D1 scale, and Workers AI usage)
- Cloudflare Turnstile widget created in the Cloudflare Dashboard (save the Site Key and Secret Key)

## 2. Clean-Clone Setup
```bash
git clone https://github.com/ianloe/threat-model.git
cd threat-model
pnpm install --frozen-lockfile
```

## 3. Provision Cloudflare D1 Database
Create the production and preview D1 databases and update `database_id` in `wrangler.jsonc`:
```bash
pnpm exec wrangler d1 create threat-modelling-studio-db
pnpm exec wrangler d1 create threat-modelling-studio-db-preview
```

Apply the Drizzle SQL migrations:
```bash
pnpm exec wrangler d1 migrations apply threat-modelling-studio-db --remote --env production
pnpm exec wrangler d1 migrations apply threat-modelling-studio-db-preview --remote --env preview
```

## 4. Configure Cloudflare AI Gateway (Required for Production)
Create a Cloudflare AI Gateway named `threat-model` in the Cloudflare Dashboard under **AI -> AI Gateway -> Create Gateway** with ID `threat-model`.
- Production uses **Workers AI** (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`, covered by Workers AI's free daily Neuron allocation) routed through `AI_GATEWAY_ID="threat-model"` with per-request prompt logging disabled (`collectLog: false`, `skipCache: true`).
- If `AI_GATEWAY_ID` is missing in production, AI analysis requests are refused (`503`).

## 5. Configure Passphrase and Secrets
Generate a salted PBKDF2-SHA256 hash (`100,000` iterations, minimum 16-character passphrase) and session signing key:
```bash
pnpm run setup:password
```
Store the secrets in Cloudflare Workers (never commit secrets):
```bash
pnpm exec wrangler secret put AUTH_PASSWORD_HASH --env production
pnpm exec wrangler secret put SESSION_SIGNING_KEY --env production
pnpm exec wrangler secret put TURNSTILE_SECRET --env production
```
Update `TURNSTILE_SITE_KEY` and `TURNSTILE_HOSTNAMES` in `wrangler.jsonc` under `env.production.vars` to match your production domain.

## 5. Build and Deploy
```bash
pnpm run typecheck
pnpm run lint
pnpm run test
pnpm run build
pnpm run deploy:production
```

## 6. Worker Limits and Expected Monthly Cost (USD)
- **Workers Paid Base**: USD 5.00/month (128 MB isolate memory, 10 MB compressed bundle limit, 30s default CPU time)
- **D1 Database**: Included in Paid plan (up to 10 GB/DB, 2 MB max row/statement; payloads > 1.5 MB overflow to R2 if configured)
- **Browser Run (PDF Export)**: 10 browser-hours/month included, then USD 0.09/hour (expected USD 0 to USD 2/month)
- **Workers AI + AI Gateway**: Pay-as-you-go beyond daily free neurons (expected USD 1 to USD 10/month with daily cap of 50 runs)
- **Estimated Total**: **USD 5.00 to USD 18.00/month**
