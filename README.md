<p align="center">
  <img src="assets/logo.jpg" alt="Threat Modelling Studio logo" width="128" />
</p>

# Threat Modelling Studio

Created by Ian Loe, Tactics Solutions

Threat Modelling Studio is a production-grade web application that guides engineering and security teams to produce rigorous, traceable, and reviewable threat models.

## Architecture
- **Deployment**: Single Cloudflare Worker with Static Assets (`wrangler deploy`), targeting the Workers Paid plan.
- **Frontend**: React 19, Vite, TypeScript (strict mode), Tailwind CSS, React Flow (`@xyflow/react`), ELK (`elkjs`), Zod.
- **Backend API**: Hono on Cloudflare Workers.
- **Persistence**: Cloudflare D1 with Drizzle ORM (plus optional R2 overflow for payloads > 1.5 MB).
- **AI & PDF**: OpenRouter (`nvidia/nemotron-3-ultra-550b-a55b:free`) / Workers AI via AI Gateway, and Cloudflare Browser Run for A4 PDF export.
- **Security**: Shared passphrase gate (PBKDF2-SHA256 at 100,000 iterations), HMAC-SHA256 `HttpOnly; Secure; SameSite=Strict` session cookie, Cloudflare Turnstile (`siteverify`), and rate limiting.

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
