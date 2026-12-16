# ADR-002: Cloudflare D1 with Drizzle ORM and R2 Overflow

Status: Accepted  
Date: 2026-12-16  
Author: Created by Ian Loe, Tactics Solutions

## Context
Saved threat models, version snapshots, audit logs, and data packs require transactional relational storage on Cloudflare without PostgreSQL.

## Decision
Use Cloudflare D1 with Drizzle ORM (`drizzle-orm` 0.45.4, `drizzle-kit` 0.31.11) for all structured data and model versions. Use Cloudflare R2 only as an automatic overflow store when a serialised `model_versions.content_json` payload exceeds 1.5 MB (keeping safely below D1's 2 MB row/statement limit).

## Consequences
- **Positive**: Simple schema migrations via `wrangler d1 migrations apply`, strong TypeScript types via Drizzle, and zero external database cost.
- **Constraints**: Every upload/import must enforce strict size limits (for example 5 MB max JSON upload) and canonicalise before storage.
