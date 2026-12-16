---
name: threat-modelling
description: Methodology and quality rules for Threat Modelling Studio's rules engine, catalogues, and self threat model.
---

# Threat Modelling Skill

## Process Spine
Structure every threat model around the Threat Modeling Manifesto's four questions:
1. What are we working on? (Scope, assets, architecture, data flows, trust boundaries)
2. What can go wrong? (Deterministic rules + selected methods: STRIDE, PASTA, LINDDUN, Attack Trees, MAESTRO, Abuse Cases)
3. What are we going to do about it? (Treatments: mitigate, avoid, transfer, accept; controls with owner, due date, verification test)
4. Did we do a good enough job? (Quality gate, coverage matrix, reviewer sign-off, retrospective)

## Threat Scenario Structure
Every threat must be a structured scenario:
- **Actor**: Who initiates the threat
- **Precondition**: What must be true for the threat to apply
- **Action**: What the actor does
- **Target**: Which asset, component, or flow is affected
- **Impact**: Confidentiality, integrity, availability, privacy, safety, or business impact
- **Traceability**: Rule ID, method, and verified catalogue references (with year where IDs changed, such as OWASP LLM 2025 vs 2026).

## Risk and Quality Rules
- Use CVSS 4.0, EPSS, and CISA KEV only for known vulnerabilities (CVEs), never for design-level threats.
- Label DREAD as subjective and optional.
- Deduplicate threats across combined methods while preserving all contributing method/rule provenance.
- Never invent catalogue IDs or standard clauses. Mark any unverified reference `[UNVERIFIED]`.
