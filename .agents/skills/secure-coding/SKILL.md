---
name: secure-coding
description: Secure coding standards for Cloudflare Workers, Hono APIs, React UI, and OWASP ASVS 5.0.0 alignment.
---

# Secure Coding Skill

## Cloudflare Workers and Hono
- Never buffer unbounded request bodies; enforce strict `Content-Length` and byte limits before parsing JSON or imports.
- Use Web Crypto (`crypto.subtle`) for PBKDF2-SHA256, HMAC-SHA256 session signing, and constant-time comparison (`crypto.subtle.timingSafeEqual`).
- Never use `Math.random()` for tokens, salts, or IDs; use `crypto.getRandomValues()` or `crypto.randomUUID()`.
- Set strict security headers on all responses: `Content-Security-Policy` (allowing Turnstile `https://challenges.cloudflare.com`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Strict-Transport-Security`, and `X-Frame-Options: DENY`.
- Enforce CSRF protection on all state-changing routes (Origin/Referer validation + `SameSite=Strict` cookie).

## Untrusted Content and AI Safety
- Validate all API payloads and JSON/diagram imports with Zod schemas, including maximum nesting depth and element count limits.
- Sanitise all imported text and SVG content; never use `dangerouslySetInnerHTML` with unsanitised input.
- Treat LLM prompts and outputs as untrusted: redact secrets before sending, give the LLM zero tools/write access, validate structured output with Zod, verify cited IDs against local data packs, and require explicit human acceptance before mutating any model.
