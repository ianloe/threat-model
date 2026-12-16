import { z } from 'zod';
import type { Diagram, DfdNode, ThreatModel } from './model-schema';
import { evaluateQualityGate } from './quality-gate';
import { buildTraceabilityMatrix } from './risk-and-treatment';
import { isBoundaryNode } from './diagram-lint';

export { exportModelJson } from './json-transfer';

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

function toUuidUrn(rawId: string): string {
  const cleaned = rawId.trim().toLowerCase();
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(cleaned)) {
    return `urn:uuid:${cleaned}`;
  }
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < rawId.length; i++) {
    const ch = rawId.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
  }
  const hex = `${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}${(h1 ^ 0xa5a5a5a5).toString(16).padStart(8, '0')}${(h2 ^ 0x5a5a5a5a).toString(16).padStart(8, '0')}`;
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

export const CycloneDxTmBomSchema = z.object({
  bomFormat: z.literal('CycloneDX'),
  specVersion: z.literal('2.0-dev'),
  serialNumber: z
    .string()
    .regex(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i),
  version: z.number().int().min(1),
  metadata: z.object({
    timestamp: z.string().min(1),
    authors: z.array(z.object({ name: z.string().min(1) })).min(1),
    component: z.object({
      'bom-ref': z.string().min(1),
      type: z.enum(['application', 'framework', 'library', 'container', 'service', 'data', 'device']),
      name: z.string().min(1),
    }),
    properties: z.array(z.object({ name: z.string(), value: z.string() })).min(1),
  }),
  components: z.array(
    z.object({
      'bom-ref': z.string().min(1),
      type: z.enum(['application', 'framework', 'library', 'container', 'service', 'data', 'device']),
      name: z.string().min(1),
      properties: z.array(z.object({ name: z.string(), value: z.string() })).optional(),
    }),
  ),
  vulnerabilities: z.array(
    z.object({
      'bom-ref': z.string().min(1),
      id: z.string().min(1),
      description: z.string().min(1),
      ratings: z
        .array(
          z.object({
            severity: z.enum(['critical', 'high', 'medium', 'low', 'info', 'none', 'unknown']),
            method: z.string().min(1),
          }),
        )
        .min(1),
      affects: z.array(z.object({ ref: z.string().min(1) })).min(1),
    }),
  ),
});

export const OtmSchema = z.object({
  otmVersion: z.literal('0.2.0'),
  project: z.object({
    id: z.string().min(1),
    name: z.string().min(1),
    owner: z.string().min(1),
    attributes: z.record(z.string(), z.unknown()).optional(),
  }),
  trustZones: z.array(
    z.object({
      id: z.string().min(1),
      name: z.string().min(1),
      type: z.string().min(1),
      risk: z.object({ trustRating: z.number().int().min(1).max(10) }),
    }),
  ),
  components: z.array(
    z.object({
      id: z.string().min(1),
      name: z.string().min(1),
      type: z.string().min(1),
      parent: z.object({ trustZone: z.string().min(1) }).optional(),
    }),
  ),
  dataflows: z.array(
    z.object({
      id: z.string().min(1),
      name: z.string().min(1),
      source: z.string().min(1),
      destination: z.string().min(1),
    }),
  ),
  threats: z.array(
    z.object({
      id: z.string().min(1),
      name: z.string().min(1),
      categories: z.array(z.string()).min(1),
      risk: z.object({
        likelihood: z.number().min(1).max(5),
        impact: z.number().min(1).max(5),
      }),
      mitigations: z
        .array(
          z.object({
            mitigation: z.string().min(1),
            riskReduction: z.number().int().min(0).max(100),
          }),
        )
        .optional(),
    }),
  ),
  mitigations: z.array(
    z.object({
      id: z.string().min(1),
      name: z.string().min(1),
      description: z.string(),
      riskReduction: z.number().int().min(0).max(100),
    }),
  ),
});

export function exportCycloneDxTmBom(model: ThreatModel) {
  const componentRefs = new Set<string>([model.metadata.id]);
  const components = model.diagrams.flatMap((d) =>
    d.nodes
      .filter((n) => !isBoundaryNode(n))
      .map((n) => {
        componentRefs.add(n.id);
        return {
          'bom-ref': n.id,
          type:
            n.kind === 'datastore' || n.kind === 'vector_store'
              ? ('data' as const)
              : ('application' as const),
          name: n.label,
          properties: [{ name: 'tms:kind', value: n.kind }],
        };
      }),
  );

  return {
    bomFormat: 'CycloneDX' as const,
    specVersion: '2.0-dev' as const,
    serialNumber: toUuidUrn(model.metadata.id),
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      authors: [{ name: 'Created by Ian Loe, Tactics Solutions' }],
      component: {
        'bom-ref': model.metadata.id,
        type: 'application' as const,
        name: model.metadata.title,
      },
      properties: [
        { name: 'cyclonedx:tm-bom:schema-status', value: 'unratified-2.0-dev-draft' },
        { name: 'cyclonedx:ratified-baseline', value: '1.7.2' },
        { name: 'tms:attribution', value: 'Created by Ian Loe, Tactics Solutions' },
        { name: 'tms:pack-versions', value: JSON.stringify(model.metadata.packVersions) },
      ],
    },
    components,
    vulnerabilities: model.threats.map((t) => {
      const validAffects = t.linkedNodeIds
        .filter((ref) => componentRefs.has(ref))
        .map((ref) => ({ ref }));
      return {
        'bom-ref': t.id,
        id: t.ruleId,
        description: `${t.title}: ${t.scenario.action}`,
        ratings: [{ severity: t.severity, method: 'other' }],
        affects: validAffects.length > 0 ? validAffects : [{ ref: model.metadata.id }],
      };
    }),
  };
}

function computeTrustZoneRating(zone: DfdNode, nodes: DfdNode[], model: ThreatModel): number {
  const children = nodes.filter((n) => n.parentId === zone.id);
  let score = zone.kind === 'zone' ? 7 : 6;

  if (children.some((c) => c.kind === 'external_entity')) score -= 3;
  if (children.some((c) => c.properties?.dataClassification === 'restricted')) score -= 2;
  else if (children.some((c) => c.properties?.dataClassification === 'confidential')) score -= 1;

  const childIds = new Set(children.map((c) => c.id));
  const openHighThreats = model.threats.filter(
    (t) =>
      t.status !== 'verified' &&
      t.status !== 'not_applicable' &&
      (t.severity === 'critical' || t.severity === 'high') &&
      t.linkedNodeIds.some((nid) => childIds.has(nid) || nid === zone.id),
  ).length;
  score -= Math.min(3, openHighThreats);

  return Math.max(1, Math.min(10, score));
}

function computeControlRiskReduction(
  control: ThreatModel['controls'][number],
  model: ThreatModel,
): number {
  const linkedThreats = model.threats.filter((t) => control.threatIds.includes(t.id));
  const reductions: number[] = [];

  for (const t of linkedThreats) {
    const inh = t.inherentRisk ? t.inherentRisk.likelihood * t.inherentRisk.impact : undefined;
    const res = t.residualRisk ? t.residualRisk.likelihood * t.residualRisk.impact : undefined;
    if (typeof inh === 'number' && inh > 0 && typeof res === 'number') {
      reductions.push(Math.round(((inh - res) / inh) * 100));
    }
  }

  if (reductions.length > 0) {
    const avg = Math.round(reductions.reduce((a, b) => a + b, 0) / reductions.length);
    return Math.max(0, Math.min(100, avg));
  }

  if (control.status === 'verified') return 70;
  if (control.status === 'implemented') return 45;
  if (control.status === 'in_progress') return 20;
  return 0;
}

export function exportOtm(model: ThreatModel) {
  const allNodes = model.diagrams.flatMap((d) => d.nodes);
  const allEdges = model.diagrams.flatMap((d) => d.edges);
  const seenZones = new Set<string>();
  const seenComponents = new Set<string>();
  const seenEdges = new Set<string>();

  const trustZones = allNodes
    .filter((n) => {
      if (!isBoundaryNode(n) || seenZones.has(n.id)) return false;
      seenZones.add(n.id);
      return true;
    })
    .map((n) => ({
      id: n.id,
      name: n.label,
      type: n.kind,
      risk: { trustRating: computeTrustZoneRating(n, allNodes, model) },
    }));

  const components = allNodes
    .filter((n) => {
      if (isBoundaryNode(n) || seenComponents.has(n.id)) return false;
      seenComponents.add(n.id);
      return true;
    })
    .map((n) => ({
      id: n.id,
      name: n.label,
      type: n.kind,
      parent: n.parentId && seenZones.has(n.parentId) ? { trustZone: n.parentId } : undefined,
    }));

  const dataflows = allEdges
    .filter((e) => {
      if (seenEdges.has(e.id)) return false;
      seenEdges.add(e.id);
      return true;
    })
    .map((e) => ({
      id: e.id,
      name: e.label || 'Flow',
      source: e.source,
      destination: e.target,
    }));

  const controlReductions = new Map<string, number>();
  const mitigations = model.controls.map((c) => {
    const rr = computeControlRiskReduction(c, model);
    controlReductions.set(c.id, rr);
    return {
      id: c.id,
      name: c.title,
      description: c.description,
      riskReduction: rr,
    };
  });

  return {
    otmVersion: '0.2.0' as const,
    project: {
      id: model.metadata.id,
      name: model.metadata.title,
      owner: model.metadata.authorName,
      attributes: {
        attribution: 'Created by Ian Loe, Tactics Solutions',
        packVersions: model.metadata.packVersions,
      },
    },
    trustZones,
    components,
    dataflows,
    threats: model.threats.map((t) => {
      const linkedMitigations = model.controls
        .filter((c) => c.threatIds.includes(t.id))
        .map((c) => ({
          mitigation: c.id,
          riskReduction: controlReductions.get(c.id) ?? 0,
        }));
      return {
        id: t.id,
        name: t.title,
        categories: t.contributingMethods.length ? t.contributingMethods : [t.method],
        risk: {
          likelihood: t.inherentRisk?.likelihood ?? 3,
          impact: t.inherentRisk?.impact ?? 3,
        },
        ...(linkedMitigations.length > 0 ? { mitigations: linkedMitigations } : {}),
      };
    }),
    mitigations,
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

interface ParsedAiRecord {
  id?: string;
  aiModel?: string;
  provider?: string;
  createdAt?: string;
  inputHash?: string;
  isStale?: boolean;
  summary?: string;
  topRisks?: Array<{ title?: string; attackChain?: string; severity?: string }>;
  coverageGaps?: Array<{ gap?: string; recommendation?: string }>;
  contradictions?: Array<{ issue?: string; detail?: string }>;
  actionPlan?: Array<{
    title?: string;
    effort?: string;
    riskReduction?: string;
    recommendation?: string;
  }>;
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

  const analyses = model.aiAnalyses as ParsedAiRecord[];
  if (analyses.length > 0) {
    lines.push('', '## 4. AI Analyses (Advisory Only)');
    for (const ai of analyses) {
      const staleLabel = ai.isStale ? 'Stale (Model modified since analysis)' : 'Current';
      lines.push(
        '',
        `### Analysis: ${ai.aiModel ?? 'Workers AI'} (${ai.createdAt ?? 'Unknown date'})`,
        `- **Input Hash**: ${ai.inputHash ?? 'Unavailable'}`,
        `- **Currency**: ${staleLabel}`,
        '',
        String(ai.summary ?? ''),
      );
      if (ai.topRisks && ai.topRisks.length > 0) {
        lines.push('', '**Top Risks:**');
        for (const r of ai.topRisks) {
          lines.push(`- [${r.severity ?? 'medium'}] **${r.title ?? ''}**: ${r.attackChain ?? ''}`);
        }
      }
      if (ai.coverageGaps && ai.coverageGaps.length > 0) {
        lines.push('', '**Coverage Gaps:**');
        for (const g of ai.coverageGaps) {
          lines.push(`- **${g.gap ?? ''}**: ${g.recommendation ?? ''}`);
        }
      }
      if (ai.contradictions && ai.contradictions.length > 0) {
        lines.push('', '**Contradictions:**');
        for (const c of ai.contradictions) {
          lines.push(`- **${c.issue ?? ''}**: ${c.detail ?? ''}`);
        }
      }
    }
  }

  if (model.auditHistory.length > 0) {
    lines.push(
      '',
      '## 5. Audit History',
      '| Timestamp | Actor | Event | Detail |',
      '| :--- | :--- | :--- | :--- |',
      ...model.auditHistory.map(
        (h) => `| ${h.timestamp} | ${h.actor} | ${h.event} | ${h.detail || '-'} |`,
      ),
    );
  }

  lines.push('', '---', `Generated by Threat Modelling Studio. ${model.attribution}.`);
  return lines.join('\n');
}

interface ResolvedBox {
  x: number;
  y: number;
  width: number;
  height: number;
}

function resolveDiagramBoxes(diagram: Diagram): Map<string, ResolvedBox> {
  const byId = new Map(diagram.nodes.map((n) => [n.id, n]));
  const memo = new Map<string, ResolvedBox>();

  function resolve(node: DfdNode, visiting = new Set<string>()): ResolvedBox {
    const cached = memo.get(node.id);
    if (cached) return cached;

    const width = isBoundaryNode(node) ? (node.size?.width ?? 300) : 168;
    const height = isBoundaryNode(node) ? (node.size?.height ?? 190) : 56;
    let absX = node.position.x;
    let absY = node.position.y;

    if (node.parentId && !visiting.has(node.id)) {
      const parent = byId.get(node.parentId);
      if (parent) {
        visiting.add(node.id);
        const pBox = resolve(parent, visiting);
        absX += pBox.x;
        absY += pBox.y;
      }
    }

    const box = { x: absX, y: absY, width, height };
    memo.set(node.id, box);
    return box;
  }

  for (const n of diagram.nodes) {
    resolve(n);
  }
  return memo;
}

function computeDiagramBounds(
  diagram: Diagram,
  boxes: Map<string, ResolvedBox>,
): { minX: number; minY: number; width: number; height: number } {
  if (diagram.nodes.length === 0) {
    return { minX: 0, minY: 0, width: 700, height: 140 };
  }
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;

  for (const n of diagram.nodes) {
    const box = boxes.get(n.id);
    if (!box) continue;
    minX = Math.min(minX, box.x);
    minY = Math.min(minY, box.y);
    maxX = Math.max(maxX, box.x + box.width);
    maxY = Math.max(maxY, box.y + box.height);
  }

  const pad = 44;
  return {
    minX: Math.floor(minX - pad),
    minY: Math.floor(minY - pad),
    width: Math.max(480, Math.ceil(maxX - minX + pad * 2)),
    height: Math.max(260, Math.ceil(maxY - minY + pad * 2)),
  };
}

export function renderDiagramSvg(
  diagram: Diagram,
  model?: ThreatModel,
  boundsOverride?: { minX: number; minY: number; width: number; height: number },
): string {
  if (!diagram || diagram.nodes.length === 0) {
    return '<svg xmlns="http://www.w3.org/2000/svg" width="700" height="120" viewBox="0 0 700 120"><rect width="700" height="120" fill="#ffffff"/><text x="20" y="60" fill="#475569" font-size="14" font-family="sans-serif">No diagram elements recorded.</text></svg>';
  }

  const boxes = resolveDiagramBoxes(diagram);
  const bounds = boundsOverride ?? computeDiagramBounds(diagram, boxes);
  const safeId = diagram.id.replace(/[^a-zA-Z0-9_-]/g, '_');

  const threatCounts = new Map<string, number>();
  if (model) {
    for (const t of model.threats) {
      for (const nid of t.linkedNodeIds) {
        threatCounts.set(nid, (threatCounts.get(nid) ?? 0) + 1);
      }
    }
  }

  const boundariesSvg = diagram.nodes
    .filter((n) => isBoundaryNode(n))
    .map((n) => {
      const box = boxes.get(n.id);
      if (!box) return '';
      return `<g data-node-id="${escapeHtml(n.id)}"><rect x="${box.x}" y="${box.y}" width="${box.width}" height="${box.height}" rx="8" fill="#fff1f2" fill-opacity="0.35" stroke="#e11d48" stroke-width="1.75" stroke-dasharray="6 4"/><text x="${box.x + 10}" y="${box.y + 18}" font-size="11" font-weight="700" fill="#9f1239" font-family="sans-serif">${escapeHtml(n.label)}</text></g>`;
    })
    .join('');

  const edgesSvg = diagram.edges
    .map((e) => {
      const src = boxes.get(e.source);
      const dst = boxes.get(e.target);
      if (!src || !dst) return '';

      const x1 = src.x + src.width / 2;
      const y1 = src.y + src.height / 2;
      const x2 = dst.x + dst.width / 2;
      const y2 = dst.y + dst.height / 2;

      const dx = x2 - x1;
      const dy = y2 - y1;
      const len = Math.hypot(dx, dy) || 1;
      const ux = dx / len;
      const uy = dy / len;

      const startX = x1 + ux * Math.min(len * 0.25, 28);
      const startY = y1 + uy * Math.min(len * 0.25, 28);
      const endX = x2 - ux * Math.min(len * 0.25, 32);
      const endY = y2 - uy * Math.min(len * 0.25, 32);

      const mx = (startX + endX) / 2;
      const my = (startY + endY) / 2;
      const stroke = e.crossesBoundary ? '#e11d48' : '#334155';
      const markerId = e.crossesBoundary ? `arrow-boundary-${safeId}` : `arrow-normal-${safeId}`;
      const dash = e.crossesBoundary ? 'stroke-dasharray="5 3"' : '';
      const labelParts = [e.label || 'Flow'];
      if (e.protocol) labelParts.push(e.protocol);
      const labelText = labelParts.join(' · ');
      const pillW = Math.max(48, Math.min(200, labelText.length * 6 + 14));

      return `<g data-edge-id="${escapeHtml(e.id)}"><line x1="${startX.toFixed(1)}" y1="${startY.toFixed(1)}" x2="${endX.toFixed(1)}" y2="${endY.toFixed(1)}" stroke="${stroke}" stroke-width="1.6" ${dash} marker-end="url(#${markerId})"/><rect x="${(mx - pillW / 2).toFixed(1)}" y="${(my - 10).toFixed(1)}" width="${pillW}" height="18" rx="4" fill="#ffffff" fill-opacity="0.92" stroke="#cbd5e1" stroke-width="0.75"/><text x="${mx.toFixed(1)}" y="${(my + 3).toFixed(1)}" text-anchor="middle" font-size="9.5" fill="#0f172a" font-family="sans-serif">${escapeHtml(labelText)}</text></g>`;
    })
    .join('');

  const nodesSvg = diagram.nodes
    .filter((n) => !isBoundaryNode(n))
    .map((n) => {
      const box = boxes.get(n.id);
      if (!box) return '';
      const count = threatCounts.get(n.id) ?? 0;
      const stroke = n.kind === 'datastore' || n.kind === 'vector_store' ? '#0f766e' : '#0284c7';
      const fill = n.kind === 'external_entity' ? '#f8fafc' : '#ffffff';
      const badge =
        count > 0
          ? `<rect x="${box.x + box.width - 26}" y="${box.y - 8}" width="24" height="16" rx="8" fill="#e11d48"/><text x="${box.x + box.width - 14}" y="${box.y + 3}" text-anchor="middle" font-size="9" font-weight="700" fill="#ffffff" font-family="sans-serif">${count}</text>`
          : '';
      return `<g data-node-id="${escapeHtml(n.id)}"><rect x="${box.x}" y="${box.y}" width="${box.width}" height="${box.height}" rx="6" fill="${fill}" stroke="${stroke}" stroke-width="1.5"/><text x="${box.x + 10}" y="${box.y + 18}" font-size="9" fill="#475569" font-family="sans-serif">${escapeHtml(n.kind.toUpperCase())}</text><text x="${box.x + 10}" y="${box.y + 36}" font-size="11" font-weight="600" fill="#0f172a" font-family="sans-serif">${escapeHtml(n.label)}</text>${badge}</g>`;
    })
    .join('');

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${bounds.minX} ${bounds.minY} ${bounds.width} ${bounds.height}" width="${bounds.width}" height="${bounds.height}" style="max-width:100%;height:auto;background:#ffffff"><defs><marker id="arrow-normal-${safeId}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#334155"/></marker><marker id="arrow-boundary-${safeId}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#e11d48"/></marker></defs><rect x="${bounds.minX}" y="${bounds.minY}" width="${bounds.width}" height="${bounds.height}" fill="#ffffff"/>${boundariesSvg}${edgesSvg}${nodesSvg}</svg>`;
}

function renderDiagramPagesHtml(diagram: Diagram, model: ThreatModel): string {
  const boxes = resolveDiagramBoxes(diagram);
  const bounds = computeDiagramBounds(diagram, boxes);
  const needsTiling =
    diagram.nodes.length > 20 || bounds.width > 1200 || bounds.height > 800;

  if (!needsTiling) {
    const cls = diagram.nodes.length > 8 || bounds.width > 820 ? 'landscape-page' : '';
    return `<section class="${cls}">
      <h2>Data Flow Diagram: ${escapeHtml(diagram.name)}</h2>
      ${renderDiagramSvg(diagram, model, bounds)}
    </section>`;
  }

  const tileW = 1100;
  const tileH = 720;
  const cols = Math.max(1, Math.ceil(bounds.width / tileW));
  const rows = Math.max(1, Math.ceil(bounds.height / tileH));
  const pages: string[] = [];

  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      const tx = bounds.minX + c * tileW;
      const ty = bounds.minY + r * tileH;
      const hasContent = diagram.nodes.some((n) => {
        const b = boxes.get(n.id);
        if (!b) return false;
        return (
          b.x + b.width >= tx &&
          b.x <= tx + tileW &&
          b.y + b.height >= ty &&
          b.y <= ty + tileH
        );
      });
      if (!hasContent) continue;
      pages.push(`<section class="landscape-page">
        <h2>Data Flow Diagram: ${escapeHtml(diagram.name)} (Page ${r + 1}.${c + 1})</h2>
        ${renderDiagramSvg(diagram, model, { minX: tx, minY: ty, width: tileW, height: tileH })}
      </section>`);
    }
  }

  return pages.join('\n');
}

export function buildPdfHtml(model: ThreatModel): string {
  const qg = evaluateQualityGate(model);
  const matrix = buildTraceabilityMatrix(model);
  const diagramsHtml = model.diagrams.map((d) => renderDiagramPagesHtml(d, model)).join('\n');
  const analyses = model.aiAnalyses as ParsedAiRecord[];

  const aiHtml =
    analyses.length > 0
      ? `<section>
    <h2>AI Analyses (Advisory Only)</h2>
    ${analyses
      .map(
        (ai) => `<div style="border:1px solid #cbd5e1;border-radius:6px;padding:10px;margin-bottom:10px;">
      <p><strong>Model:</strong> ${escapeHtml(String(ai.aiModel ?? 'Workers AI'))} | <strong>Date:</strong> ${escapeHtml(String(ai.createdAt ?? ''))} | <strong>Hash:</strong> ${escapeHtml(String(ai.inputHash ?? 'Unavailable'))} | <strong>Status:</strong> ${ai.isStale ? '<span class="badge" style="background:#fef3c7;color:#92400e;">Stale (Model modified since analysis)</span>' : 'Current'}</p>
      <p>${escapeHtml(String(ai.summary ?? ''))}</p>
      ${
        ai.topRisks && ai.topRisks.length > 0
          ? `<p><strong>Top Risks:</strong></p><ul>${ai.topRisks.map((r) => `<li><strong>[${escapeHtml(r.severity ?? 'medium')}] ${escapeHtml(r.title ?? '')}:</strong> ${escapeHtml(r.attackChain ?? '')}</li>`).join('')}</ul>`
          : ''
      }
      ${
        ai.coverageGaps && ai.coverageGaps.length > 0
          ? `<p><strong>Coverage Gaps:</strong></p><ul>${ai.coverageGaps.map((g) => `<li><strong>${escapeHtml(g.gap ?? '')}:</strong> ${escapeHtml(g.recommendation ?? '')}</li>`).join('')}</ul>`
          : ''
      }
      ${
        ai.contradictions && ai.contradictions.length > 0
          ? `<p><strong>Contradictions:</strong></p><ul>${ai.contradictions.map((c) => `<li><strong>${escapeHtml(c.issue ?? '')}:</strong> ${escapeHtml(c.detail ?? '')}</li>`).join('')}</ul>`
          : ''
      }
    </div>`,
      )
      .join('')}
  </section>`
      : '';

  const auditHtml =
    model.auditHistory.length > 0
      ? `<section>
    <h2>Audit History (${model.auditHistory.length})</h2>
    <table>
      <thead><tr><th>Timestamp</th><th>Actor</th><th>Event</th><th>Detail</th></tr></thead>
      <tbody>
        ${model.auditHistory
          .map(
            (h) =>
              `<tr><td>${escapeHtml(h.timestamp)}</td><td>${escapeHtml(h.actor)}</td><td>${escapeHtml(h.event)}</td><td>${escapeHtml(h.detail || '-')}</td></tr>`,
          )
          .join('')}
      </tbody>
    </table>
  </section>`
      : '';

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

  ${diagramsHtml}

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

  ${aiHtml}
  ${auditHtml}

  <section>
    <h2>Sign-Off</h2>
    <p>Author: ${escapeHtml(model.metadata.authorName)} | Reviewer: ${escapeHtml(model.metadata.reviewerName ?? 'Pending')}</p>
    <p class="footer">${escapeHtml(model.attribution)}</p>
  </section>
</body>
</html>`;
}
