import { BookOpen, ShieldCheck, Network, Sparkles, CheckCircle2, Keyboard } from 'lucide-react';

export function UserManualView() {
  return (
    <section aria-labelledby="manual-heading" className="max-w-4xl space-y-6">
      <div className="flex items-center gap-3">
        <BookOpen className="h-7 w-7 text-sky-400" aria-hidden="true" />
        <div>
          <h1 id="manual-heading" className="text-2xl font-semibold text-white">
            User Manual
          </h1>
          <p className="text-xs text-slate-400">
            Step-by-step guide to building rigorous, traceable, and reviewable threat models
          </p>
        </div>
      </div>

      <article className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-sm text-slate-300">
        <h2 className="flex items-center gap-2 text-base font-semibold text-white">
          <ShieldCheck className="h-4 w-4 text-sky-400" aria-hidden="true" />
          1. Getting Started & Sample Models
        </h2>
        <p>
          From the <strong>Models</strong> view, enter a title and your self-declared author name to
          create a new threat model, or click <strong>Load 4 Sample Models</strong> to explore worked
          examples:
        </p>
        <ul className="list-disc space-y-1 pl-5 text-xs text-slate-300">
          <li><strong>Threat Modelling Studio (Self Threat Model)</strong>: Documents the app&apos;s own controls and shared-passphrase limitations.</li>
          <li><strong>Sample: Web &amp; Payments API</strong>: E-commerce checkout and business abuse cases.</li>
          <li><strong>Sample: Enterprise RAG Chatbot</strong>: Vector store ACL isolation and prompt injection controls.</li>
          <li><strong>Sample: Multi-Agent System with MCP Tools</strong>: Bounded tool execution and human approval gates.</li>
        </ul>
      </article>

      <article className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-sm text-slate-300">
        <h2 className="text-base font-semibold text-white">
          2. Scope &amp; Method Selector (What are we working on?)
        </h2>
        <p>
          Record business objectives, classified/critical assets, actors, assumptions, out-of-scope
          exclusions, compliance obligations (such as PDPA, MAS TRM, CCoP 2.0, or ASVS 5.0.0), and
          architecture types. Click <strong>Apply Recommended Methods</strong> to combine STRIDE,
          PASTA, LINDDUN, Attack Trees, MAESTRO (for ML/agentic AI), and Abuse Cases. DREAD is
          available as an optional, subjective scoring model.
        </p>
      </article>

      <article className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-sm text-slate-300">
        <h2 className="flex items-center gap-2 text-base font-semibold text-white">
          <Network className="h-4 w-4 text-sky-400" aria-hidden="true" />
          3. DFD Editor &amp; Architecture Importers
        </h2>
        <ul className="list-disc space-y-1.5 pl-5 text-xs text-slate-300">
          <li><strong>Add Elements</strong>: Click or drag components (DFD elements, Trust Boundaries, Zones, Cloud, Identity, LLM, Agent, Tool, MCP Server, Memory, Vector Store) from the left palette onto the canvas.</li>
          <li><strong>Connect Flows</strong>: Drag from any handle on one element to another to create a labelled data flow. Flows crossing trust boundaries highlight automatically.</li>
          <li><strong>ELK Auto Layout</strong>: Click <strong>Auto Layout</strong> for one-click hierarchical layout that respects trust boundaries (undoable with Ctrl/Cmd + Z).</li>
          <li><strong>Sub-Diagrams</strong>: Select any non-boundary element and click <strong>Open / Create Sub-Diagram</strong> in the right inspector to drill down.</li>
          <li><strong>Import</strong>: Preview and accept Mermaid, OpenAPI, Terraform, Docker Compose/Kubernetes, OWASP Threat Dragon, Open Threat Model, or CycloneDX files.</li>
          <li><strong>Diagram Linting</strong>: Review live warnings for unauthenticated or unencrypted boundary crossings and unbounded AI nodes.</li>
          <li><strong>Table View</strong>: Toggle <strong>Table View</strong> for a full keyboard-accessible alternative to the visual canvas.</li>
        </ul>
      </article>

      <article className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-sm text-slate-300">
        <h2 className="text-base font-semibold text-white">
          4. Threats, Risk &amp; Traceability (What can go wrong? What are we going to do?)
        </h2>
        <p>
          Click <strong>Run Rules Engine</strong> to generate deterministic, explainable threat
          scenarios across your selected methods with automatic cross-method deduplication. Add
          business abuse cases with <strong>Add Abuse Case</strong>, rate likelihood and impact (1
          to 5), choose a treatment (mitigate, avoid, transfer, or accept with named approver,
          rationale, and expiry date), and link controls with owners and verification tests. Inspect
          the <strong>Traceability Matrix</strong> tab to verify end-to-end coverage.
        </p>
      </article>

      <article className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-sm text-slate-300">
        <h2 className="flex items-center gap-2 text-base font-semibold text-white">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          5. Quality Gate, Lossless JSON &amp; Exports (Did we do a good enough job?)
        </h2>
        <p>
          The <strong>Quality Gate</strong> computes a transparent 0 to 100 score across 8 mandatory
          checks and blocks <strong>Approved</strong> status until all mandatory checks pass
          (including a distinct reviewer name different from the author name).
        </p>
        <p className="text-xs text-slate-400">
          Supported exports: A4 PDF (via Cloudflare Browser Run, works with or without AI analysis),
          Lossless JSON (download and preview-verified upload), CycloneDX 2.0-dev draft TM-BOM, Open
          Threat Model 0.2.0, CSV, and Markdown.
        </p>
      </article>

      <article className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-sm text-slate-300">
        <h2 className="flex items-center gap-2 text-base font-semibold text-white">
          <Sparkles className="h-4 w-4 text-sky-400" aria-hidden="true" />
          6. AI Analysis &amp; Security Controls
        </h2>
        <p>
          Before running AI analysis, click <strong>Preview Payload</strong> to inspect the
          secret-redacted JSON sent to the LLM. Complete the Turnstile check beside{' '}
          <strong>Generate AI analysis</strong>. All cited catalogue IDs are cross-checked against
          the versioned data packs, unknown IDs are flagged, and suggestions never alter your model
          until you click <strong>Accept into Model</strong>.
        </p>
      </article>

      <article className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-xs text-slate-300">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
          <Keyboard className="h-4 w-4 text-sky-400" aria-hidden="true" />
          7. Accessibility &amp; Keyboard Shortcuts
        </h2>
        <p>Use the <strong>Light / Dark</strong> toggle in the header at any time; your preference is saved locally.</p>
        <p><strong>Ctrl/Cmd + Z</strong>: Undo | <strong>Ctrl/Cmd + Shift + Z</strong>: Redo | <strong>Delete / Backspace</strong>: Remove selected element or flow.</p>
      </article>
    </section>
  );
}
