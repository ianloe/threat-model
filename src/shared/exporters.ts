import type { ThreatModel } from './model-schema';
import { evaluateQualityGate } from './quality-gate';
import { buildTraceabilityMatrix } from './risk-and-treatment';
import { isBoundaryNode } from './diagram-lint';

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeCsvCell(raw: string): string {
  const safe = /^[=+\-@]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function exportCycloneDxTmBom(model: ThreatModel) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '2.0-dev',
    serialNumber: `urn:uuid:${model.metadata.id}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      authors: [{ name: 'Created by Ian Loe, Tactics Solutions' }],
      component: {
        'bom-ref': model.metadata.id,
        type: 'application',
        name: model.metadata.title,
      },
      properties: [
        { name: 'cyclonedx:tm-bom:schema-status', value: 'unratified-2.0-dev-draft' },
        { name: 'cyclonedx:ratified-baseline', value: '1.7.2' },
        { name: 'tms:attribution', value: 'Created by Ian Loe, Tactics Solutions' },
        { name: 'tms:pack-versions', value: JSON.stringify(model.metadata.packVersions) },
      ],
    },
    components: model.diagrams.flatMap((d) =>
      d.nodes
        .filter((n) => !isBoundaryNode(n))
        .map((n) => ({
          'bom-ref': n.id,
          type: n.kind === 'datastore' || n.kind === 'vector_store' ? 'data' : 'application',
          name: n.label,
          properties: [{ name: 'tms:kind', value: n.kind }],
        })),
    ),
    vulnerabilities: model.threats.map((t) => ({
      'bom-ref': t.id,
      id: t.ruleId,
      description: `${t.title}: ${t.scenario.action}`,
      ratings: [{ severity: t.severity }],
      affects: t.linkedNodeIds.map((ref) => ({ ref })),
    })),
  };
}

export function exportOtm(model: ThreatModel) {
  const mainDiagram = model.diagrams[0];
  const nodes = mainDiagram?.nodes ?? [];
  const edges = mainDiagram?.edges ?? [];

  return {
    otmVersion: '0.2.0',
    project: {
      id: model.metadata.id,
      name: model.metadata.title,
      owner: model.metadata.authorName,
      attributes: {
        attribution: 'Created by Ian Loe, Tactics Solutions',
        packVersions: model.metadata.packVersions,
      },
    },
    trustZones: nodes
      .filter((n) => isBoundaryNode(n))
      .map((n) => ({
        id: n.id,
        name: n.label,
        type: n.kind,
        risk: { trustRating: 5 },
      })),
    components: nodes
      .filter((n) => !isBoundaryNode(n))
      .map((n) => ({
        id: n.id,
        name: n.label,
        type: n.kind,
        parent: n.parentId ? { trustZone: n.parentId } : undefined,
      })),
    dataflows: edges.map((e) => ({
      id: e.id,
      name: e.label || 'Flow',
      source: e.source,
      destination: e.target,
    })),
    threats: model.threats.map((t) => ({
      id: t.id,
      name: t.title,
      categories: t.contributingMethods.length ? t.contributingMethods : [t.method],
      risk: { likelihood: t.inherentRisk?.likelihood ?? 3, impact: t.inherentRisk?.impact ?? 3 },
    })),
    mitigations: model.controls.map((c) => ({
      id: c.id,
      name: c.title,
      description: c.description,
      riskReduction: 50,
    })),
  };
}

export function exportCsv(model: ThreatModel): string {
  const headers = [
    'Threat ID',
    'Title',
    'Methods',
    'Rule ID',
    'Severity',
    'Status',
    'Treatment',
    'Actor',
    'Action',
    'Target',
    'Impact',
    'Controls',
    'Attribution',
  ];
  const rows = model.threats.map((t) => {
    const controls = model.controls
      .filter((c) => c.threatIds.includes(t.id))
      .map((c) => `${c.title} (${c.owner || 'Unassigned'})`)
      .join('; ');
    return [
      t.id,
      t.title,
      t.contributingMethods.join('+') || t.method,
      t.ruleId,
      t.severity,
      t.status,
      t.treatment.decision,
      t.scenario.actor,
      t.scenario.action,
      t.scenario.target,
      t.scenario.impact,
      controls,
      'Created by Ian Loe, Tactics Solutions',
    ]
      .map(escapeCsvCell)
      .join(',');
  });
  return [headers.map(escapeCsvCell).join(','), ...rows].join('\n');
}

export function exportMarkdown(model: ThreatModel): string {
  const qg = evaluateQualityGate(model);
  const lines: string[] = [
    `# Threat Model Report: ${model.metadata.title}`,
    '',
    `- **Attribution**: ${model.attribution}`,
    `- **Status**: ${model.metadata.status}`,
    `- **Author**: ${model.metadata.authorName}`,
    `- **Reviewer**: ${model.metadata.reviewerName ?? 'Pending'}`,
    `- **Quality Score**: ${qg.score}/100 (${qg.passed ? 'Gate Passed' : 'Gate Blocked'})`,
    '',
    '## 1. Scope and Assumptions',
    `- **Architecture Types**: ${model.scope.architectureTypes.join(', ')}`,
    `- **Methods**: ${model.scope.selectedMethods.join(', ')}`,
    `- **Business Objectives**: ${model.scope.businessObjectives.join('; ') || 'None recorded'}`,
    `- **Assumptions**: ${model.scope.assumptions.join('; ') || 'None recorded'}`,
    `- **Out of Scope**: ${model.scope.outOfScope.join('; ') || 'None recorded'}`,
    '',
    '## 2. Threat Register',
    '| ID | Title | Methods | Severity | Treatment | Status |',
    '| :--- | :--- | :--- | :--- | :--- | :--- |',
    ...model.threats.map(
      (t) =>
        `| ${t.id} | ${t.title} | ${t.contributingMethods.join(', ') || t.method} | ${t.severity} | ${t.treatment.decision} | ${t.status} |`,
    ),
    '',
    '## 3. Quality Gate Summary',
    ...qg.checks.map((c) => `- [${c.passed ? 'x' : ' '}] **${c.label}**: ${c.detail}`),
  ];

  const latestAi = model.aiAnalyses.at(-1) as
    | { aiModel?: string; createdAt?: string; summary?: string }
    | undefined;
  if (latestAi) {
    lines.push(
      '',
      '## 4. AI Analysis (Advisory Only)',
      `- **Model**: ${latestAi.aiModel ?? 'Unknown'} (${latestAi.createdAt ?? ''})`,
      '',
      String(latestAi.summary ?? ''),
    );
  }

  lines.push('', '---', `Generated by Threat Modelling Studio. ${model.attribution}.`);
  return lines.join('\n');
}

function renderDiagramSvg(model: ThreatModel): string {
  const diag = model.diagrams[0];
  if (!diag || diag.nodes.length === 0) {
    return '<svg xmlns="http://www.w3.org/2000/svg" width="700" height="120"><text x="20" y="60" fill="#475569" font-size="14">No diagram elements recorded.</text></svg>';
  }
  const nodesSvg = diag.nodes
    .map((n) => {
      const x = Math.max(10, Math.min(820, n.position.x));
      const y = Math.max(10, Math.min(440, n.position.y));
      const w = isBoundaryNode(n) ? Math.min(400, n.size?.width ?? 280) : 150;
      const h = isBoundaryNode(n) ? Math.min(240, n.size?.height ?? 180) : 48;
      const stroke = isBoundaryNode(n) ? '#e11d48' : '#0284c7';
      const dash = isBoundaryNode(n) ? 'stroke-dasharray="6 4"' : '';
      return `<g><rect x="${x}" y="${y}" width="${w}" height="${h}" rx="6" fill="none" stroke="${stroke}" stroke-width="1.5" ${dash}/><text x="${x + 8}" y="${y + 20}" font-size="11" fill="#0f172a" font-family="sans-serif">${escapeHtml(n.label)}</text></g>`;
    })
    .join('');

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 520" width="100%" height="auto">${nodesSvg}</svg>`;
}

export function buildPdfHtml(model: ThreatModel): string {
  const qg = evaluateQualityGate(model);
  const matrix = buildTraceabilityMatrix(model);
  const largeDiagram = (model.diagrams[0]?.nodes.length ?? 0) > 12;
  const latestAi = model.aiAnalyses.at(-1) as
    | { aiModel?: string; createdAt?: string; summary?: string }
    | undefined;

  return `<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(model.metadata.title)}</title>
<style>
  @page { size: A4 portrait; margin: 18mm; }
  @page landscape { size: A4 landscape; margin: 14mm; }
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; font-size: 11px; line-height: 1.45; }
  h1 { font-size: 22px; margin-bottom: 4px; }
  h2 { font-size: 14px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-top: 18px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 5px 6px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; }
  .cover { page-break-after: always; padding-top: 40px; }
  .landscape-page { page: landscape; page-break-before: always; page-break-after: always; }
  .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; background: #e2e8f0; font-size: 10px; }
  .footer { margin-top: 24px; font-size: 10px; color: #475569; border-top: 1px solid #e2e8f0; padding-top: 8px; }
</style>
</head>
<body>
  <section class="cover">
    <p class="badge">Threat Modelling Studio Report</p>
    <h1>${escapeHtml(model.metadata.title)}</h1>
    <p><strong>Status:</strong> ${escapeHtml(model.metadata.status)} | <strong>Quality Score:</strong> ${qg.score}/100</p>
    <p><strong>Author:</strong> ${escapeHtml(model.metadata.authorName)} | <strong>Reviewer:</strong> ${escapeHtml(model.metadata.reviewerName ?? 'Pending')}</p>
    <p><strong>Schema Version:</strong> ${escapeHtml(model.schemaVersion)} | <strong>Date:</strong> ${escapeHtml(model.metadata.updatedAt)}</p>
    <p class="footer">${escapeHtml(model.attribution)}</p>
  </section>

  <section>
    <h2>Executive Summary, Scope & Assumptions</h2>
    <p><strong>Architecture:</strong> ${escapeHtml(model.scope.architectureTypes.join(', '))}</p>
    <p><strong>Methods:</strong> ${escapeHtml(model.scope.selectedMethods.join(', '))}</p>
    <p><strong>Objectives:</strong> ${escapeHtml(model.scope.businessObjectives.join('; ') || 'None')}</p>
    <p><strong>Assumptions:</strong> ${escapeHtml(model.scope.assumptions.join('; ') || 'None')}</p>
    <p><strong>Out of Scope:</strong> ${escapeHtml(model.scope.outOfScope.join('; ') || 'None')}</p>
  </section>

  <section class="${largeDiagram ? 'landscape-page' : ''}">
    <h2>Data Flow Diagram</h2>
    ${renderDiagramSvg(model)}
  </section>

  <section>
    <h2>Threat Register (${model.threats.length})</h2>
    <table>
      <thead><tr><th>ID</th><th>Title</th><th>Methods</th><th>Severity</th><th>Treatment</th><th>Status</th></tr></thead>
      <tbody>
        ${model.threats
          .map(
            (t) =>
              `<tr><td>${escapeHtml(t.id)}</td><td>${escapeHtml(t.title)}</td><td>${escapeHtml(t.contributingMethods.join(', ') || t.method)}</td><td>${escapeHtml(t.severity)}</td><td>${escapeHtml(t.treatment.decision)}</td><td>${escapeHtml(t.status)}</td></tr>`,
          )
          .join('')}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Coverage & Traceability Matrix</h2>
    <table>
      <thead><tr><th>Threat</th><th>Elements / Assets</th><th>Controls</th><th>Test Verified</th></tr></thead>
      <tbody>
        ${matrix
          .map(
            (r) =>
              `<tr><td>${escapeHtml(r.threatTitle)}</td><td>${escapeHtml([...r.elements, ...r.assets].join(', ') || 'None')}</td><td>${escapeHtml(r.controls.map((c) => c.title).join(', ') || 'None')}</td><td>${r.hasVerificationTest ? 'Yes' : 'No'}</td></tr>`,
          )
          .join('')}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Quality Gate (${qg.score}/100)</h2>
    <ul>
      ${qg.checks.map((c) => `<li><strong>[${c.passed ? 'PASS' : 'FAIL'}] ${escapeHtml(c.label)}:</strong> ${escapeHtml(c.detail)}</li>`).join('')}
    </ul>
  </section>

  ${
    latestAi
      ? `<section>
    <h2>AI Analysis (Advisory Only)</h2>
    <p><strong>Model:</strong> ${escapeHtml(String(latestAi.aiModel ?? 'Workers AI'))} | <strong>Date:</strong> ${escapeHtml(String(latestAi.createdAt ?? ''))}</p>
    <p>${escapeHtml(String(latestAi.summary ?? ''))}</p>
  </section>`
      : ''
  }

  <section>
    <h2>Sign-Off</h2>
    <p>Author: ${escapeHtml(model.metadata.authorName)} | Reviewer: ${escapeHtml(model.metadata.reviewerName ?? 'Pending')}</p>
    <p class="footer">${escapeHtml(model.attribution)}</p>
  </section>
</body>
</html>`;
}
