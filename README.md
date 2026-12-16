<p align="center">
  <img src="assets/logo.jpg" alt="Threat Modelling Studio logo" width="128" />
</p>

# Threat Modelling Studio

Created by Ian Loe, Tactics Solutions

Threat Modelling Studio is a production-grade web application that guides engineering and security teams to produce rigorous, traceable, and reviewable threat models.

## Architecture
- **Deployment**: Single Cloudflare Worker with Static Assets (`wrangler deploy`), targeting the Workers Paid plan.
- **Frontend**: React 19, Vite, TypeScript (strict mode), Tailwind CSS, React Flow (`@xyflow/react`), ELK (`elkjs`), Zod, with lazy-loaded workspace routes.
- **Backend API**: Hono on Cloudflare Workers.
- **Persistence**: Cloudflare D1 with Drizzle ORM (optimistic concurrency control, version history, and immutable audit logs).
- **AI & PDF**: Cloudflare Workers AI (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`) routed through Cloudflare AI Gateway, and Cloudflare Browser Run for A4 PDF reports.
- **Exports & Imports**: Lossless versioned JSON, CycloneDX `2.0-dev` TM-BOM (with `1.7.2` baseline metadata), Open Threat Model (`0.2.0`), Markdown, CSV, full-diagram SVG, high-resolution PNG, and A4 PDF; imports from Mermaid, OpenAPI, Terraform, Docker Compose/Kubernetes, OWASP Threat Dragon, OTM, and CycloneDX.

## Security and AI Data Privacy

### Zero External AI Training Exposure (Cloudflare AI Gateway)
- **Workers AI by default**: Production and development default strictly to **Cloudflare Workers AI** (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`) inside your Cloudflare account. Threat model architectures, risks, and controls are never sent to external third-party model aggregators such as OpenRouter (external providers are disabled unless explicitly opted into via `AI_PROVIDER`).
- **Cloudflare AI Gateway with logging disabled**: Every Workers AI call routes through Cloudflare AI Gateway (`AI_GATEWAY_ID: "threat-model"`) with `collectLog: false` and `skipCache: true` set on every request, ensuring prompt and response payloads are not logged or cached. Production refuses AI requests if `AI_GATEWAY_ID` is missing.
- **Server-side secret redaction and payload preview**: Sensitive tokens and credentials are redacted on the server before analysis. Users can inspect the exact server-built, SHA-256-hashed payload before submitting.
- **Prompt-injection defence and human approval**: All model content is wrapped as untrusted data. The LLM has zero tools and zero write access, responses are strictly validated with Zod, catalogue references are checked against bundled data packs, and accepted suggestions must be linked to at least one threat before persisting.

### Application and Transport Security
- **Access gate and session revocation**: Shared passphrase authentication using salted PBKDF2-SHA256 (100,000 iterations), HMAC-SHA256 signed `HttpOnly; Secure; SameSite=Strict` cookies, and server-side session revocation on logout (`revoked_sessions` in D1) so logged-out cookies return `401`.
- **Bot protection and atomic rate limiting**: Cloudflare Turnstile (`siteverify` checking success, action, and hostname, with test keys rejected in production) on both login and AI analysis, atomic D1 login lockout tracking with `auth.login.locked` audit logging, atomic daily AI attempt caps, and per-IP PDF export rate limiting.
- **Headers and CSRF protection**: Strict Content Security Policy (allowing Turnstile), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and HSTS applied to both API responses and static assets (`public/_headers`), plus `Origin`/`Referer` CSRF enforcement on all state-changing routes.
- **CI/CD supply-chain checks**: GitHub Actions pinned to commit SHAs running ESLint security rules (SAST), `gitleaks` secret scanning, `pnpm audit`, TypeScript strict checks, Vitest coverage, CycloneDX SBOM generation, and automated D1 migrations prior to deployment.

## Quick Start
```bash
pnpm install --frozen-lockfile
pnpm run setup:password -- --local
pnpm run db:migrate:local
pnpm run dev
```

## Documentation
- [Primary Sources and Licences](docs/SOURCES.md)
- [Implementation Plan](docs/IMPLEMENTATION_PLAN.md)
- [Data Model](docs/DATA_MODEL.md)
- [Self Threat Model](docs/SELF_THREAT_MODEL.md)
- [Deployment Guide](docs/DEPLOYMENT.md)
- [User Guide](docs/USER_GUIDE.md)
- [Data Pack Update Guide](docs/DATA_PACKS_GUIDE.md)
