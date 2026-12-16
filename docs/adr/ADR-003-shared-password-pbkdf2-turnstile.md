# ADR-003: Shared Password Gate with PBKDF2-SHA256, Signed Cookies, and Turnstile

Status: Accepted  
Date: 2026-12-16  
Author: Created by Ian Loe, Tactics Solutions

## Context
The application uses a single shared access password with no individual user accounts, while requiring strong protection against brute-force attacks, unauthenticated data exposure, and automated abuse.

## Decision
1. Store only a salted PBKDF2-SHA256 hash (`100,000` iterations, matching Cloudflare Workers Web Crypto's maximum supported iteration count) as a Worker secret (`AUTH_PASSWORD_HASH`), provisioned via a CLI setup script. Enforce a minimum 16-character passphrase policy.
2. Issue HMAC-SHA256 signed, expiring (8-hour), `HttpOnly`, `Secure`, `SameSite=Strict` session cookies using a separate Worker secret (`SESSION_SIGNING_KEY`).
3. Require Cloudflare Turnstile verification (`siteverify` checking `success`, `action`, and `hostname`, fail-closed) on both `/api/auth/login` and `/api/ai/analyse`.
4. Apply Workers Rate Limiting + D1 lockout delay on failed login attempts.

## Consequences
- **Positive**: Zero user-account PII stored; all protected routes and APIs fail closed without a valid session.
- **Limitations**: A shared password cannot provide cryptographic non-repudiation between individuals. Author and reviewer names are self-declared and recorded in the audit log; this limitation is explicitly documented in the app's own threat model.
