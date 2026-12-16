# Data Pack Update Guide

Author: Created by Ian Loe, Tactics Solutions

## Overview
All methodologies, threat catalogues, control frameworks, and Singapore regulatory guidance are stored as versioned JSON files under `data/packs/` and validated at load time with Zod (`src/packs/schema.ts`).

## Rules for Updating or Adding a Pack
1. **Verify Primary Source**: Check the official publication URL, release tag, date, and licence, and update `docs/SOURCES.md` first.
2. **Never Invent Identifiers**: Mark any unverified entry `"verified": false` and append `[UNVERIFIED]` to its title.
3. **Year-Qualify Colliding IDs**: Always include `"year"` on entries from catalogues whose IDs change between editions (such as OWASP LLM Top 10 `2025` vs `2026`).
4. **Respect Paywalled Standards**: For ISO/IEC 27001, 27002, 27005, 42001, and IEC 62443, set `"paywalled": true` and store only official clause identifiers and original short descriptions written for this project.
5. **Register and Test**: Import the new JSON file in `src/packs/loader.ts` and run `pnpm run typecheck && pnpm run test` to confirm Zod schema validation passes.
