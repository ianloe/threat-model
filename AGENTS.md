# Threat Modelling Studio: Agent Instructions

## Mission and Attribution
Threat Modelling Studio is a production-grade web application that guides teams to produce rigorous, traceable, and reviewable threat models. Quality of the threat model matters more than the number of features or the number of threats generated.

Mandatory attribution: `"Created by Ian Loe, Tactics Solutions"` must appear in the app footer, About page, login page, every exported report, export metadata, `README.md`, `LICENSE`/`NOTICE`, and `package.json` `author` field.

## Architecture and Stack
- Single Cloudflare Worker with static assets (`wrangler deploy`), targeting the Workers Paid plan.
- Frontend: React, Vite with `@cloudflare/vite-plugin`, TypeScript (strict mode), Tailwind CSS, shadcn/ui, React Flow (`@xyflow/react`), ELK (`elkjs`), Zod.
- Backend API: Hono on Cloudflare Workers.
- Storage: Cloudflare D1 with Drizzle ORM; R2 only if files exceed D1 limits.
- AI Analysis: Workers AI through AI Gateway (with provider interface for Gemini or Claude via Worker secrets).
- PDF Export: Cloudflare Browser Run (`@cloudflare/puppeteer` via `env.BROWSER`).
- Bot & Abuse Protection: Cloudflare Turnstile (`siteverify` server-side) and Workers Rate Limiting.
- Testing: Vitest with `@cloudflare/vitest-pool-workers`, Playwright, `@axe-core/playwright`.
- Tooling: Node.js 26 LTS and `pnpm`. No Docker, no standalone Node server, no PostgreSQL.

## Mandatory Working Rules
1. **Verify before citing**: Never invent identifiers, control numbers, package versions, or framework content. Mark anything unverified explicitly as `[UNVERIFIED]`.
2. **British English only**: Use British English spelling throughout UI text, documentation, and reports (for example: modelling, licence, sanitise, analyse, colour, prioritised, labelled).
3. **No em dashes**: Never use em dashes (`—`) in UI text, documentation, or reports. Use colons, commas, parentheses, or hyphens instead.
4. **Catalogue discipline**: Store all threat/control catalogues as versioned, updatable JSON data packs under `data/packs/`, never hard-coded logic. Record pack versions on every model. Respect paywalled standards (such as ISO): store only identifiers and original short descriptions.
5. **Phase gating**: Stop for user review and approval at the end of each delivery phase before starting the next.
6. **Skills**: Read and follow `.agents/skills/*/SKILL.md` when working on threat modelling, secure coding, testing, or accessibility.
