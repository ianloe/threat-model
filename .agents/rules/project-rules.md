# Project Rules

## Language and Formatting
- Use British English in all UI copy, documentation, reports, comments, and error messages.
- Do not use em dashes (`—`) anywhere in UI text, documentation, or reports.
- Keep attribution `"Created by Ian Loe, Tactics Solutions"` intact across footer, About page, login page, exported reports, export metadata, README, LICENSE/NOTICE, and `package.json`.

## Security and Access Control
- Enforce password gate authentication on every API route and protected page data endpoint.
- Store only a salted PBKDF2-SHA256 hash (`100,000` iterations, matching Cloudflare Workers Web Crypto limit) as a Worker secret.
- Require Turnstile verification (server-side `siteverify` checking `success`, `action`, and `hostname`, fail-closed) on both login and every AI analysis request.
- Never include secrets in the repository, git history, or client bundle.
- Treat all user-uploaded files, imported diagrams, and LLM outputs as untrusted input: validate with Zod, enforce size/depth limits, sanitise text/SVG, and escape output.

## Dependency and Version Hygiene
- Use only stable releases (no alpha, beta, or RC packages).
- Pin exact versions in `package.json` and commit `pnpm-lock.yaml`.
- Update `docs/SOURCES.md` whenever a catalogue pack or standard version changes.
