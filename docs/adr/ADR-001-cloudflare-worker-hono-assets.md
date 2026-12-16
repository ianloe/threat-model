# ADR-001: Single Cloudflare Worker with Static Assets and Hono API

Status: Accepted  
Date: 2026-12-16  
Author: Created by Ian Loe, Tactics Solutions

## Context
Threat Modelling Studio requires a React SPA frontend, an authenticated API, D1 persistence, Workers AI integration, and Browser Run PDF generation, without Docker, a standalone Node server, or PostgreSQL.

## Decision
Deploy the entire application as a single Cloudflare Worker using `@cloudflare/vite-plugin` with Static Assets (`ASSETS` binding) and Hono (`hono` 5.0.3) for all `/api/*` routes, targeting the Workers Paid plan.

## Consequences
- **Positive**: Zero cold-start origin hop between UI and API, unified CSP/security headers, single `wrangler deploy` command, and clean preview/production environments in `wrangler.jsonc`.
- **Constraints**: Must stay within Workers Paid limits (128 MB isolate memory, 10 MB compressed bundle, 30s default CPU). Large diagram libraries (`@xyflow/react`, `elkjs`) are client-side static assets and do not count against the Worker script bundle limit, though `elkjs` runs in the browser and we must keep Worker-side dependencies lean.
