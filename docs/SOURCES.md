# Primary Sources and Licences

Verified on: 2026-12-16  
Author: Created by Ian Loe, Tactics Solutions

All threat catalogues, control frameworks, standards, and runtime specifications used by Threat Modelling Studio are recorded below with their verified version, publication or release date, canonical URL, and licence. Any item whose exact version, date, or licence could not be confirmed directly from the primary source on the verification date is marked `[UNVERIFIED]`.

---

## 1. Conflicts Between Prompt and Primary Sources

1. **CycloneDX 2.0 TM-BOM**: The latest ratified CycloneDX specification is **v1.7.2** (released 2026-09-17). CycloneDX 2.0 is not yet ratified and exists on the `2.0-dev` development branch in `CycloneDX/specification`. Following the primary source, Threat Modelling Studio will pin the `2.0-dev` draft schema for TM-BOM exports and clearly label it as an unratified draft alongside ratified `1.7.2` metadata.
2. **OWASP Top 10 for LLM Applications (2025 vs 2026)**: The official GitHub repository `OWASP/www-project-top-10-for-large-language-model-applications` has its latest release tagged `2024` (published 2024-11-18, covering the 2025 edition). A separate 2026 edition of the LLM Top 10 is `[UNVERIFIED]`. Threat Modelling Studio always stores the edition year with every LLM identifier (for example `LLM01:2025`) so 2025 and any 2026 identifiers never collide. By contrast, **OWASP Top 10 for Agentic Applications 2026** (`ASI01` to `ASI10`) is published at `genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/`.

---

## 2. Methodologies and Process Frameworks

| Source | Version | Date | URL | Licence |
| :--- | :--- | :--- | :--- | :--- |
| Threat Modeling Manifesto | 1.0 | 2020-11-18 `[UNVERIFIED]` | https://www.threatmodelingmanifesto.org/ | CC BY-SA 4.0 `[UNVERIFIED]` |
| STRIDE (Microsoft Threat Modeling) | Conceptual model | Ongoing | https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats | Microsoft Docs Terms |
| PASTA (Process for Attack Simulation and Threat Analysis) | 7-stage methodology | 2015 | `[UNVERIFIED]` (Risk Centric Threat Modeling, UcedaVelez & Morana) | Proprietary book; methodology concepts referenced |
| LINDDUN | Core / Go / Pro `[UNVERIFIED]` | Ongoing | https://linddun.org/ | CC BY-NC-SA 4.0 `[UNVERIFIED]` |
| MAESTRO (CSA Agentic AI Threat Modeling Framework) | Initial release (7 layers) | 2025-02-06 | https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro | CSA Terms / CC BY `[UNVERIFIED]` |
| DREAD (subjective, optional) | Legacy qualitative model | Legacy | Referenced via Threat Modeling Manifesto / OWASP | Informational |

---

## 3. Threat and Weakness Catalogues

| Source | Version | Date | URL | Licence |
| :--- | :--- | :--- | :--- | :--- |
| OWASP Top 10:2025 | 2025 | 2025 `[UNVERIFIED]` | https://owasp.org/Top10/2025/ | CC BY-SA 4.0 |
| OWASP API Security Top 10 | 2023 | 2023 | https://owasp.org/API-Security/editions/2023/en/0x11-t10/ | CC BY-SA 4.0 |
| OWASP Top 10 for LLM Applications | 2025 (tag `2024`); 2026 `[UNVERIFIED]` | 2024-11-18 | https://genai.owasp.org/llm-top-10/ | CC BY-SA 4.0 |
| OWASP Top 10 for Agentic Applications | 2026 (`ASI01` to `ASI10`) | 2026 `[UNVERIFIED]` | https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ | CC BY-SA 4.0 `[UNVERIFIED]` |
| OWASP Agentic AI Threats and Mitigations | `[UNVERIFIED]` | `[UNVERIFIED]` | https://genai.owasp.org/ | CC BY-SA 4.0 `[UNVERIFIED]` |
| OWASP Mobile Top 10 | 2024 `[UNVERIFIED]` | 2024 `[UNVERIFIED]` | https://owasp.org/www-project-mobile-top-10/ | CC BY-SA 4.0 |
| OWASP Kubernetes Top 10 | 2022 `[UNVERIFIED]` | 2022 `[UNVERIFIED]` | `[UNVERIFIED]` (project page returned 404) | CC BY-SA 4.0 |
| MITRE ATT&CK (Enterprise, Mobile, ICS) | v20.1 (`attack-stix-data`) | 2026-11-05 | https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1 | Apache-2.0 / MITRE ATT&CK Terms |
| MITRE ATLAS | v2026.11 (`atlas-data`) | 2026-11-27 | https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.11 | Apache-2.0 `[UNVERIFIED]` |
| MITRE CAPEC | Version 3.9 | `[UNVERIFIED]` | https://capec.mitre.org/data/downloads.html | MITRE CAPEC Terms |
| MITRE CWE | Version 5.0 | `[UNVERIFIED]` | https://cwe.mitre.org/data/downloads.html | MITRE CWE Terms |

---

## 4. Controls, Verification, and Guidance

| Source | Version | Date | URL | Licence |
| :--- | :--- | :--- | :--- | :--- |
| OWASP ASVS | 5.0.0 (`latest` tag 2026-12-08) | 2025 / 2026 | https://owasp.org/www-project-application-security-verification-standard/ | CC BY-SA 4.0 |
| OWASP MASVS | v2.1.0 | 2024-01-18 | https://github.com/OWASP/masvs/releases/tag/v2.1.0 | CC BY-SA 4.0 |
| OWASP SAMM | v2.2.0 | 2026-07-06 | https://github.com/owaspsamm/core/releases/tag/v2.2.0 | CC BY-SA 4.0 |
| OWASP Threat Modeling Cheat Sheet | Living document | Ongoing | https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html | CC BY-SA 4.0 |
| OWASP Developer Guide | Living document `[UNVERIFIED]` | Ongoing | https://devguide.owasp.org/ | CC BY-SA 4.0 |
| NIST SP 800-53 | Rev 5 (Update 1) | 2020-12-10 | https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final | Public Domain (US Govt) |
| NIST SP 800-218 (SSDF) | Version 1.1 | 2022-02-03 | https://csrc.nist.gov/pubs/sp/800/218/final | Public Domain (US Govt) |
| NIST SP 800-154 | Initial Public Draft (Draft) | 2016-03 | https://csrc.nist.gov/pubs/sp/800/154/ipd | Public Domain (US Govt) |
| NIST CSF | 2.0 (CSWP 29) | 2024-02-26 | https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final | Public Domain (US Govt) |
| NIST AI RMF | 1.0 (AI 100-1) | 2023-01-26 | https://www.nist.gov/itl/ai-risk-management-framework | Public Domain (US Govt) |
| NIST AI 600-1 (GenAI Profile) | 1.0 `[UNVERIFIED]` | 2024-07 `[UNVERIFIED]` | `[UNVERIFIED]` (PDF URL returned 404) | Public Domain (US Govt) |
| ISO/IEC 27001, 27002, 27005, 42001 | 27001:2022, 27002:2022, 27005:2022 `[UNVERIFIED]`, 42001:2023 `[UNVERIFIED]` | 2022 / 2023 | https://www.iso.org/ | Paywalled (store identifiers and original short descriptions only) |
| CIS Controls | v8.1 `[UNVERIFIED]` | 2024 `[UNVERIFIED]` | https://www.cisecurity.org/controls | CIS Terms |
| CSA Cloud Controls Matrix (CCM) | v4.0 `[UNVERIFIED]` | `[UNVERIFIED]` | https://cloudsecurityalliance.org/research/cloud-controls-matrix | CSA Terms |
| IEC 62443 | Multi-part series | Ongoing | https://www.isa.org/ / https://www.iec.ch/ | Paywalled (store identifiers and original short descriptions only) |

---

## 5. Singapore Regulatory and Guidance Pack

| Source | Version | Date | URL | Licence |
| :--- | :--- | :--- | :--- | :--- |
| CSA Guide to Cyber Threat Modelling | `[UNVERIFIED]` | `[UNVERIFIED]` | `[UNVERIFIED]` (legacy URL returned 404; verify on csa.gov.sg) | Singapore Open Government / CSA Terms |
| CSA Guidelines and Companion Guide on Securing AI Systems | `[UNVERIFIED]` | 2024 `[UNVERIFIED]` | https://www.csa.gov.sg/ `[UNVERIFIED]` | CSA Terms |
| Cybersecurity Code of Practice for CII (CCoP) | 2.0 `[UNVERIFIED]` | 2022 `[UNVERIFIED]` | https://www.csa.gov.sg/ `[UNVERIFIED]` | CSA Terms |
| MAS Technology Risk Management (TRM) Guidelines | Jan 2021 `[UNVERIFIED]` | 2021-01-18 `[UNVERIFIED]` | https://www.mas.gov.sg/ `[UNVERIFIED]` | MAS Terms |
| Personal Data Protection Act (PDPA) | Act 26 of 2012 (2020 Rev Ed) `[UNVERIFIED]` | Ongoing | https://sso.agc.gov.sg/ / https://www.pdpc.gov.sg/ `[UNVERIFIED]` | Singapore Statutes / PDPC Terms |
| IMDA Model AI Governance Framework for Agentic AI | `[UNVERIFIED]` | 2026 `[UNVERIFIED]` | https://www.imda.gov.sg/ `[UNVERIFIED]` | IMDA Terms |

---

## 6. Exchange Formats and Tooling Schemas

| Source | Version | Date | URL | Licence |
| :--- | :--- | :--- | :--- | :--- |
| CycloneDX Specification | v1.7.2 (ratified); `2.0-dev` (draft) | 2026-09-17 | https://github.com/CycloneDX/specification/releases/tag/1.7.2 | Apache-2.0 |
| Open Threat Model (OTM) | v0.2.0 | 2023-08-30 | https://github.com/iriusrisk/OpenThreatModel/releases/tag/0.2.0 | Apache-2.0 `[UNVERIFIED]` |
| OWASP Threat Dragon | v2.6.2 | 2026-05-10 | https://github.com/OWASP/threat-dragon/releases/tag/v2.6.2 | Apache-2.0 |

---

## 7. Verified Runtime and Package Versions (2026-12-16)

- **Runtime**: Node.js `v26.15.0` (tooling only), `pnpm` `10.28.1`
- **Core Stack**: `react` `19.3.1`, `react-dom` `19.3.1`, `vite` `8.4.4`, `@cloudflare/vite-plugin` `2.1.0`, `hono` `5.0.3`, `typescript` `6.0.3` (pinned to 6.0.3 for `typescript-eslint` 8.76.0 compatibility)
- **UI & Diagramming**: `tailwindcss` `4.3.5`, `@tailwindcss/vite` `4.3.5`, `@xyflow/react` `13.1.0`, `elkjs` `0.12.2`, `zod` `4.6.7`, `lucide-react` `1.93.0`
- **Data & Persistence**: `drizzle-orm` `0.45.4`, `drizzle-kit` `0.31.11`
- **Testing & Deployment**: `vitest` `5.1.2`, `@cloudflare/vitest-plugin` `1.12.0`, `@playwright/test` `1.66.0`, `@axe-core/playwright` `4.14.1`, `wrangler` `4.174.0`
