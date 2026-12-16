# ADR-004: Workers AI via AI Gateway and Browser Run for PDF Export

Status: Accepted  
Date: 2026-12-16  
Author: Created by Ian Loe, Tactics Solutions

## Context
Threat Modelling Studio requires structured AI-assisted review of completed threat models and A4 PDF report generation (with and without AI analysis).

## Decision
1. **AI Analysis**: Define a provider-agnostic TypeScript interface (`AiProvider`) defaulting to a Workers AI text model supporting JSON Schema structured output, configured via environment variable and routed through Cloudflare AI Gateway with prompt-content logging disabled. Support optional Gemini or Claude providers via Worker secrets. All outputs are validated with Zod, checked against local data packs for hallucinated IDs, and never mutate the model without human acceptance.
2. **PDF Generation**: Use Cloudflare Browser Run (`env.BROWSER` with `@cloudflare/puppeteer`) rendering a self-contained, sanitised HTML/CSS A4 print document (including SVG/PNG DFD renders split across landscape pages for large diagrams).

## Consequences
- **Positive**: No third-party PDF SaaS dependency; prompt content is not retained in AI Gateway logs; secrets are redacted before leaving the Worker.
- **Constraints**: Browser Run sessions are CPU/time-bounded, so PDF HTML must inline styles and assets rather than fetching external URLs.
