# Threat Modelling Studio: Self Threat Model

Author: Ian Loe (self-declared)  
Attribution: Created by Ian Loe, Tactics Solutions  
Status: Draft (to be imported as Sample Model #1 in Phase 5)  
Process Spine: Threat Modeling Manifesto (Four Questions)

---

## 1. What Are We Working On?

### Scope and Business Objectives
Threat Modelling Studio is a single-Worker web application on Cloudflare Workers (Paid plan) that guides security and engineering teams to build, review, and export structured threat models.

### Key Assets
- **A1**: Threat model repository in Cloudflare D1 (`models`, `model_versions`, `audit_logs`, `ai_analyses`) and optional R2 overflow blobs.
- **A2**: Worker secrets (`AUTH_PASSWORD_HASH`, `SESSION_SIGNING_KEY`, `TURNSTILE_SECRET`, optional external AI provider keys).
- **A3**: User session state (HMAC-SHA256 signed `HttpOnly; Secure; SameSite=Strict` cookie).
- **A4**: AI Gateway and Workers AI quota / daily spend budget.
- **A5**: Browser Run PDF rendering service (`env.BROWSER`).

### Actors and Trust Boundaries
- **Authenticated Team Member**: Shares the single access password; creates, edits, reviews, and exports models.
- **Unauthenticated Internet Client**: Untrusted; can reach `/login` and static login assets only.
- **Malicious / Compromised Import Artefact**: Untrusted JSON, Mermaid, OpenAPI, Terraform, Docker Compose/Kubernetes, Threat Dragon, OTM, or CycloneDX files uploaded by a user.
- **LLM Output (Workers AI / AI Gateway)**: Untrusted structured JSON returned by an external model.
- **Trust Boundaries**:
  - **TB1**: Browser <-> Cloudflare Worker Edge (TLS + Turnstile + Session Cookie).
  - **TB2**: Worker API <-> Cloudflare D1 / R2.
  - **TB3**: Worker API <-> AI Gateway / Workers AI (outbound prompt boundary).
  - **TB4**: Worker API <-> Browser Run (`@cloudflare/puppeteer` sandbox).

### Explicit Limitations of Shared Password Authentication
Because there are no individual user accounts, access is gated by a single shared passphrase. This means:
- Individual accountability relies on self-declared `authorName` and `reviewerName` fields rather than cryptographic user identity.
- A leaked passphrase grants access to all models until rotated and all active sessions invalidated (by rotating `SESSION_SIGNING_KEY`).
- Cloudflare Workers Web Crypto caps `PBKDF2` at `100,000` iterations, which is lower than OWASP's recommended `600,000` iterations for PBKDF2-SHA256; this is compensated by enforcing a minimum 16-character high-entropy passphrase and strict rate limiting with lockout delays.

---

## 2. What Can Go Wrong?

| ID | Method | Actor | Precondition | Action | Target | Impact | References |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TM-SELF-01** | STRIDE (S, E) | Unauthenticated attacker | Shared password is weak or leaked | Brute-forces `/api/auth/login` or reuses leaked passphrase | A1, A3 | Full read/write access to all saved threat models and AI analysis trigger | OWASP Top 10:2025, ASVS 5.0.0 |
| **TM-SELF-02** | STRIDE (E, D) | Automated bot / attacker | Turnstile not enforced or token replayable | Submits automated requests to `/api/ai/analyse` or `/api/auth/login` without valid unused Turnstile token | A4, A2 | Quota/spend exhaustion on Workers AI or password brute-force | ASVS 5.0.0, Turnstile Docs |
| **TM-SELF-03** | STRIDE (T, I) / MAESTRO (L3, L4) | Malicious import author | User imports crafted Threat Dragon / Mermaid / JSON file | Embeds prompt-injection instructions in node labels or descriptions, then user runs AI analysis | A1, TB3 | LLM emits misleading risk ratings, suppressed threats, or injected recommendations | OWASP LLM Top 10 (`LLM01:2025`), OWASP Agentic (`ASI01` 2026) |
| **TM-SELF-04** | STRIDE (T, E) | Malicious import author | User imports crafted SVG, Mermaid, or HTML-bearing JSON | Injects `<script>`, `onload=`, or `javascript:` URI into diagram labels or imported SVG | A3 (Browser) | Stored XSS executing in authenticated user's browser | OWASP Top 10:2025, ASVS 5.0.0 |
| **TM-SELF-05** | STRIDE (I, T) | Attacker / Misconfigured Browser Run | PDF HTML template includes unsanitised user text or external URLs | Triggers SSRF (`file://`, internal metadata) or HTML injection inside Browser Run (`env.BROWSER`) | A5, TB4 | Internal network probing or malformed/hijacked PDF output | OWASP Top 10:2025, ASVS 5.0.0 |
| **TM-SELF-06** | STRIDE (D) | Malicious or careless user | Unbounded JSON upload or 1,000+ node diagram | Uploads deeply nested or > 5 MB JSON payload to exhaust Worker 128 MB memory or D1 2 MB row limit | A1, Worker | Request failure (HTTP 500/413) or Worker isolate OOM | Cloudflare Workers Limits, ASVS 5.0.0 |
| **TM-SELF-07** | STRIDE (T) | Authenticated user (or compromised session) | CSRF token/header not checked on state-changing routes | Tricks user's browser into submitting `POST /api/models/approve` or `POST /api/ai/analyse` | A1, A4 | Unauthorised model approval or AI spend | ASVS 5.0.0 |
| **TM-SELF-08** | MAESTRO (L2, L5) | Faulty LLM response | AI returns non-existent OWASP/ATT&CK/ASVS IDs | User accepts unverified AI suggestion directly into model | Model integrity | Corrupted traceability with fabricated control/threat IDs | OWASP LLM Top 10 (`LLM09:2025`) |

---

## 3. What Are We Going to Do About It?

| Threat ID | Treatment | Control | Owner | Verification Test |
| :--- | :--- | :--- | :--- | :--- |
| **TM-SELF-01** | Mitigate + Accept residual risk | Salted PBKDF2-SHA256 (`100,000` iterations) with >= 16-char passphrase policy; D1 lockout + Workers Rate Limiting; HMAC-SHA256 `HttpOnly; Secure; SameSite=Strict` 8h cookie; Turnstile on login. Residual limitation of shared password documented and accepted. | Ian Loe, Tactics Solutions | Integration test: unauthenticated request to `/api/models` returns 401; 5 failed logins trigger lockout; weak passphrase rejected by setup script. |
| **TM-SELF-02** | Mitigate | Server-side Turnstile `siteverify` checking `success === true`, `action`, and `hostname` before any login or LLM call; fail-closed on network/API error; widget reset after every attempt/300s expiry. | Ian Loe, Tactics Solutions | Integration test: `/api/ai/analyse` rejects missing, replayed, or wrong-action Turnstile tokens with 403 and zero LLM calls. |
| **TM-SELF-03** | Mitigate | Untrusted-data framing in system prompt; LLM has zero tools/write access; secret redaction before send; AI Gateway prompt logging disabled; suggestions never auto-apply without explicit human click. | Ian Loe, Tactics Solutions | Unit/integration test: secret patterns redacted; AI output cannot mutate D1 model directly. |
| **TM-SELF-04** | Mitigate | Strict Zod schema validation; text sanitisation and HTML escaping; safe SVG export/sanitiser stripping scripts and event handlers; strict CSP (`object-src 'none'`, no `unsafe-inline` scripts). | Ian Loe, Tactics Solutions | Unit test: `<script>` and `onload=` payloads stripped/escaped on import and SVG export. |
| **TM-SELF-05** | Mitigate | Escape all model fields in PDF HTML template; disable external network requests in Browser Run page (`setRequestInterception` blocking non-data/self origins); inline CSS only. | Ian Loe, Tactics Solutions | Integration test: HTML tags in threat titles render as literal text in PDF; external URLs blocked. |
| **TM-SELF-06** | Mitigate | Enforce 5 MB max upload, max JSON depth (32), max node/edge counts, and automatic R2 overflow above 1.5 MB before D1 write. | Ian Loe, Tactics Solutions | Unit test: oversized or deeply nested JSON returns HTTP 413/400 cleanly. |
| **TM-SELF-07** | Mitigate | `SameSite=Strict` cookie + `Origin`/`Referer` verification on all non-GET API routes. | Ian Loe, Tactics Solutions | Integration test: cross-origin `POST` without matching `Origin` returns 403. |
| **TM-SELF-08** | Mitigate | Validate AI JSON with Zod; cross-check every cited ID against `data_packs` and flag unknown IDs visibly in UI and exports. | Ian Loe, Tactics Solutions | Unit test: fabricated ID `LLM99:2099` is flagged as unverified/unknown. |

---

## 4. Did We Do a Good Enough Job?

- **Quality Gate Self-Check**: Scope, assets, trust boundaries, shared-password limitations, and all 8 threats have concrete controls and verification tests.
- **Reviewer Sign-Off**: Pending user review of Phase 1 deliverables before Phase 2 implementation begins.
