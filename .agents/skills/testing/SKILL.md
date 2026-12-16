---
name: testing
description: Testing standards for Threat Modelling Studio covering Vitest Workers pool, Playwright, coverage targets, and security proofs.
---

# Testing Skill

## Test Layers
1. **Unit and Rules Engine Tests (Vitest)**: Test deterministic rules, deduplication, risk scoring, quality gate checks, schema migrations, and JSON round-trip lossless import/export. Target >= 80% coverage on the rules engine and authentication modules.
2. **Worker Integration Tests (`@cloudflare/vitest-pool-workers`)**: Test D1 migrations/queries, session cookie signing/expiry, rate limiting, CSRF, and Turnstile `siteverify` fail-closed behaviour using Cloudflare test keys.
3. **End-to-End Tests (Playwright)**: Test login flow, scoping wizard, React Flow diagram editor, threat generation, quality gate blocking, JSON download/upload round-trip, and PDF generation.

## Mandatory Security Proofs
- Automated tests must prove no protected page data or API route is accessible without a valid session cookie.
- Automated tests must prove no LLM call is executed without a valid, unused Turnstile token.
- Automated tests must prove failed login rate-limiting and lockout delays operate as specified.
