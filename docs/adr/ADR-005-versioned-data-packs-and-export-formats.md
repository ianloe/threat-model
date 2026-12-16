# ADR-005: Versioned Data Packs and Exchange Format Compatibility

Status: Accepted  
Date: 2026-12-16  
Author: Created by Ian Loe, Tactics Solutions

## Context
Catalogues such as OWASP LLM Top 10 change identifiers across years, paywalled standards (ISO/IEC 27001, 27002, 27005, 42001, IEC 62443) restrict redistribution of full text, and CycloneDX 2.0 is still in development (`2.0-dev`).

## Decision
1. Store all methodologies, threat catalogues, control frameworks, and Singapore packs as versioned JSON files under `data/packs/` and load them into D1 (`data_packs`). Every catalogue reference stores `{ packId, version, year, id }`.
2. For paywalled standards (ISO/IEC, IEC 62443), store only official identifiers/clause numbers and original short descriptions written for this project.
3. For CycloneDX TM-BOM exports, pin and validate against the published `CycloneDX/specification` `2.0-dev` draft schema and clearly label exported files as unratified `2.0-dev` draft (while also supporting ratified `1.7.2` BOM metadata). Support Open Threat Model `0.2.0`, OWASP Threat Dragon `v2.6.2`, Mermaid, OpenAPI, Terraform, Docker Compose/Kubernetes, CSV, Markdown, and lossless canonical JSON.

## Consequences
- **Positive**: Models remain reproducible across catalogue updates; zero licence infringement on paywalled standards; transparent handling of unratified CycloneDX 2.0 draft status.
