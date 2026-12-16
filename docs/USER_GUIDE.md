# User Guide: Threat Modelling Studio

Author: Created by Ian Loe, Tactics Solutions

## 1. Signing In
1. Enter the shared workspace passphrase (minimum 16 characters).
2. Complete the Cloudflare Turnstile verification check.
3. Sessions remain valid for 8 hours via an `HttpOnly`, `Secure`, `SameSite=Strict` signed cookie.

## 2. Creating or Loading Sample Models
- Click **Create Model** with a title and your self-declared author name, or click **Load 4 Sample Models** to inspect:
  1. **Threat Modelling Studio (Self Threat Model)** (includes shared-password limitations)
  2. **Sample: Web & Payments API**
  3. **Sample: Enterprise RAG Chatbot**
  4. **Sample: Multi-Agent System with MCP Tools**

## 3. The Four Questions Workflow
1. **1. Scope & Methods (What are we working on?)**:
   - Record business objectives, classified/critical assets, actors, assumptions, exclusions, compliance obligations, and architecture types.
   - Use **Apply Recommended Methods** to select combinable methodologies (`STRIDE`, `PASTA`, `LINDDUN`, `ATTACK_TREE`, `MAESTRO`, `ABUSE_CASE`, and optional subjective `DREAD`).
2. **2. DFD Editor**:
   - Drag or click components from the searchable palette (DFD elements, Trust Boundaries, Zones, Cloud, Identity, LLM, Agent, Tool, MCP Server, Memory, Vector Store).
   - Connect elements to create labelled data flows; boundary crossings are highlighted automatically.
   - Use **Auto Layout** (hierarchical ELK layout), **Group Boundary**, **Open / Create Sub-Diagram**, **Table View** (full keyboard accessibility), **Import** (Mermaid, OpenAPI, Terraform, Docker/K8s, Threat Dragon, OTM, CycloneDX with preview-before-accept), **Diff**, and **SVG** export.
   - Review live **Diagram Linting** warnings in the right drawer.
3. **3. Threats & Risk (What can go wrong? & What are we going to do about it?)**:
   - Click **Run Rules Engine** to generate deterministic, explainable threats with cross-method deduplication.
   - Add domain-specific **Abuse Cases**, edit 5x5 inherent/residual/target risk, assign treatments (`mitigate`, `avoid`, `transfer`, `accept` with approver, rationale, and expiry date), link controls with owners and verification tests, and inspect the **Traceability Matrix**.
4. **4. Quality & Export (Did we do a good enough job?)**:
   - Review the **Quality Gate** score and drill-down checks. `Approved` status is blocked until all mandatory checks pass, including a distinct reviewer name.
   - Export to **A4 PDF** (via Cloudflare Browser Run, works with or without AI analysis), **Lossless JSON** (download and preview-verified upload), **CycloneDX 2.0-dev draft TM-BOM**, **Open Threat Model 0.2.0**, **CSV**, and **Markdown**.
5. **5. AI Analysis**:
   - Preview the secret-redacted payload, complete the Turnstile check beside **Generate AI analysis**, review flagged unknown IDs, and explicitly **Accept into Model** only the suggestions you endorse.
