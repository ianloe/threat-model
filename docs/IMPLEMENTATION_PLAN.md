# Threat Modelling Studio: Implementation Plan

Author: Created by Ian Loe, Tactics Solutions  
Target Platform: Cloudflare Workers Paid Plan (Single Worker with Static Assets)

## 1. Guiding Principles
- **Quality over quantity**: Threat models must be structured, traceable, and reviewable, gated by an explicit Quality Gate before reaching `Approved` status.
- **Process spine**: Every workflow follows the Threat Modeling Manifesto's four questions:
  1. What are we working on?
  2. What can go wrong?
  3. What are we going to do about it?
  4. Did we do a good enough job?
- **Deterministic first, AI second**: Rules-engine findings are deterministic, explainable, and linked to versioned data packs. AI analysis is advisory only, requires Turnstile verification, and never mutates the model without human acceptance.

## 2. Delivery Phases and Gates

### Phase 1: Research, Sources, ADRs, Data Model, Self Threat Model (Current)
- Verify primary sources, licences, and exact stable package versions (`docs/SOURCES.md`).
- Set up `AGENTS.md`, `.agents/rules/`, and `.agents/skills/` (threat modelling, secure coding, testing, accessibility).
- Author Architecture Decision Records (`docs/adr/ADR-001` to `ADR-005`), data model (`docs/DATA_MODEL.md`), and implementation plan (`docs/IMPLEMENTATION_PLAN.md`).
- Author Threat Modelling Studio's own threat model (`docs/SELF_THREAT_MODEL.md` and canonical JSON draft) covering shared-password limitations, Turnstile bypass, prompt injection, import XSS/SVG abuse, and Worker limits.
- **Gate 1**: Stop for user review and approval before writing application code.

### Phase 2: Foundation: Worker, D1, Password Gate, CI/CD, Data Pack Loader
- Initialise `package.json` with pinned exact versions, `pnpm-lock.yaml`, `tsconfig.json` (strict), `wrangler.jsonc` (preview and production environments, current `compatibility_date`, `ASSETS`, `DB` D1, `AI`, `BROWSER`, `TURNSTILE` secrets, rate-limit binding).
- Implement D1 schema and migrations via Drizzle ORM (`models`, `model_versions`, `data_packs`, `audit_logs`, `ai_analyses`, `rate_limit_events`).
- Implement PBKDF2-SHA256 (`100,000` iterations) password setup script, login endpoint with Turnstile `siteverify`, failed-attempt rate limiting and lockout delay, HMAC-SHA256 `HttpOnly; Secure; SameSite=Strict` session cookie, logout, CSRF check, and strict CSP/security headers.
- Implement versioned data pack loader and validator (`data/packs/`) with pack version pinning.
- Set up GitHub Actions CI/CD: lint, type check, Vitest (Workers pool), SAST, secret/dependency scanning, CycloneDX SBOM, and `wrangler deploy`.
- **Gate 2**: Stop for user review.

### Phase 3: Scoping Wizard and Diagram Editor (Prototype First)
- Build Scoping Wizard (business objectives, assets, data classification, actors, assumptions, exclusions, compliance obligations, architecture type, and method selector recommending STRIDE/PASTA/LINDDUN/Attack Trees/MAESTRO/Abuse Cases).
- Prototype React Flow (`@xyflow/react`) + ELK (`elkjs`) DFD editor first:
  - DFD notation + component library (cloud, identity, LLMs, agents, tools, MCP servers, memory, vector stores).
  - Resizable, nestable trust boundaries/zones that move contents.
  - Labelled flows (protocol, classification, auth, encryption) with boundary-crossing highlights.
  - Searchable palette, snap/align guides, multi-select, copy/paste, undo/redo, minimap, zoom to fit, one-click boundary-respecting ELK auto-layout.
  - Multi-level drill-down sub-diagrams, threat badges, attack tree view, version diff overlay, SVG/PNG export, keyboard navigation, and accessible Table View.
- Implement diagram linting and importers (Mermaid, OpenAPI, Terraform, Docker Compose/Kubernetes, OWASP Threat Dragon, Open Threat Model, CycloneDX) with preview-before-accept and sanitisation.
- **Gate 3**: Stop for user review of the diagram editor prototype and scoping wizard.

### Phase 4: Rules Engine, Risk, and Treatment
- Build deterministic, explainable rules engine covering STRIDE (per element and per interaction), PASTA (7 stages), LINDDUN, Attack Trees/Kill Chains, MAESTRO (7 layers + cross-layer), and Abuse/Misuse Cases.
- Structured scenarios (actor, precondition, action, target, impact) with rule ID, method, and catalogue references. Cross-method deduplication.
- Configurable likelihood/impact matrix; inherent, residual, and target risk; optional FAIR-style quantification (SGD/USD ranges); CVSS 4.0 / EPSS / CISA KEV restricted to known CVEs only; DREAD labelled subjective.
- Treatment workflow (mitigate, avoid, transfer, accept) with control owner, due date, status, verification test, and named-approver/rationale/expiry for acceptance.
- End-to-end traceability (asset -> component -> threat -> control -> requirement -> test -> evidence) and versioned diff / re-review triggers.
- **Gate 4**: Stop for user review.

### Phase 5: Quality Gate, JSON Download/Upload, PDF Report
- Implement transparent Quality Score with drill-down and hard block on `Approved` status until all mandatory checks pass (scope/assumptions, all elements and boundary-crossing flows assessed, applicable categories considered, high/critical threats treated with owner + test, no expired acceptances or orphans, business/abuse threats present, distinct reviewer name recorded, model not stale).
- Add facilitator prompts, workshop mode, retrospective, and 3 worked sample models (1. Threat Modelling Studio itself, 2. Web/API application, 3. RAG chatbot, 4. Multi-agent system with tool access).
- Implement lossless JSON download/upload with Zod schema validation, size/depth limits, text sanitisation, preview, schema migration, and overwrite confirmation.
- Implement exports: CycloneDX `2.0-dev` draft TM-BOM (plus `1.7.2` compatibility metadata), Open Threat Model `0.2.0`, JSON, CSV, Markdown, and A4 PDF via Cloudflare Browser Run (`@cloudflare/puppeteer`), including landscape page splitting for large diagrams and full generation without AI analysis.
- **Gate 5**: Stop for user review.

### Phase 6: Turnstile and AI Analysis, Evaluation Against Sample Models
- Implement Turnstile widget beside `Generate AI analysis` button (disabled until token issued, single-use 300s expiry, reset on attempt/expiry, server-side `siteverify` checking `success`, `action: "ai-analysis"`, and `hostname`, fail-closed).
- Implement AI provider interface defaulting to a verified Workers AI structured-output text model via AI Gateway (prompt logging disabled, secret redaction, preview of payload sent, daily token/spend cap).
- Validate AI output with Zod, verify every cited ID against local data packs (flagging unknown IDs), escape output, save with model/date/input hash, mark stale on model edits, and require explicit human acceptance per suggestion.
- Evaluate AI analysis quality against the worked sample models.
- **Gate 6**: Stop for user review.

### Phase 7: Hardening, Accessibility (WCAG 2.2 AA), Performance, Documentation
- Performance profiling with 300+ diagram elements, bundle size verification, and Worker memory/CPU checks.
- Full WCAG 2.2 AA audit using `@axe-core/playwright` and keyboard-only E2E flows.
- Security audit against ASVS 5.0.0 controls, >= 80% coverage verification on rules engine and authentication, E2E security proofs (no unauthenticated access, no LLM call without valid unused Turnstile token).
- Complete `README.md`, deployment guide, user guide, `data/packs` update guide, `LICENSE`/`NOTICE`, and attribution audit.
- **Gate 7**: Final review and sign-off report.

## 3. Workers Paid Plan Limits and Expected Monthly Cost (USD)

Based on Cloudflare Workers Paid plan documentation (verified 2026-12-16):
- **Worker Compute**: USD 5.00/month base (includes 10M requests and 30M CPU-ms). Worker memory limit is 128 MB per isolate; CPU time limit up to 30s (default) / 5 min max for HTTP requests; compressed bundle limit 10 MB on Paid plan.
- **D1 Database**: Included in Paid plan (25B rows read, 50M rows written, 5 GB storage included; max 10 GB per database, max 2 MB per row/SQL statement).
- **R2 Storage (Overflow only)**: 10 GB/month free tier; USD 0.015/GB-month thereafter.
- **Workers AI + AI Gateway**: Pay-as-you-go Neurons beyond daily free allocation (typically USD 1 to USD 10/month for moderate team usage with token caps).
- **Browser Rendering (Browser Run)**: Included 10 hours/month on Paid plan, then USD 0.09/browser-hour (PDF exports for a typical team stay well within or near included hours: USD 0 to USD 2/month).
- **Turnstile & Rate Limiting**: Free tier / included with Workers Paid.
- **Estimated Total Monthly Cost**: **USD 5.00 to USD 18.00/month** for a small-to-medium security team.
