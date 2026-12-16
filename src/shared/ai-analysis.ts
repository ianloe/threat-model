import { z } from 'zod';
import type { ThreatModel } from './model-schema';
import type { PackRegistry } from '../packs/loader';

const LevelEnum = z
  .string()
  .transform((v) => v.trim().toLowerCase())
  .pipe(z.enum(['low', 'medium', 'high']))
  .catch('medium');

const SeverityEnum = z
  .string()
  .transform((v) => v.trim().toLowerCase())
  .pipe(z.enum(['low', 'medium', 'high', 'critical']))
  .catch('medium');

const nullToEmptyArray = (val: unknown) => (val == null ? [] : val);

export const AiAnalysisOutputSchema = z.object({
  summary: z.string().min(1).max(6000),
  topRisks: z.preprocess(
    nullToEmptyArray,
    z
      .array(
        z.preprocess(
          (item) =>
            typeof item === 'string'
              ? { title: item, attackChain: '', severity: 'medium', citedIds: [] }
              : item,
          z.object({
            title: z.string().min(1),
            attackChain: z.string().default(''),
            severity: SeverityEnum,
            citedIds: z.array(z.string()).default([]),
          }),
        ),
      )
      .default([]),
  ),
  coverageGaps: z.preprocess(
    nullToEmptyArray,
    z
      .array(
        z.preprocess(
          (item) =>
            typeof item === 'string'
              ? { gap: item, recommendation: '', citedIds: [] }
              : item,
          z.object({
            gap: z.string().min(1),
            recommendation: z.string().default(''),
            citedIds: z.array(z.string()).default([]),
          }),
        ),
      )
      .default([]),
  ),
  contradictions: z.preprocess(
    nullToEmptyArray,
    z
      .array(
        z.preprocess(
          (item) => (typeof item === 'string' ? { issue: item, detail: '' } : item),
          z.object({
            issue: z.string().min(1),
            detail: z.string().default(''),
          }),
        ),
      )
      .default([]),
  ),
  actionPlan: z.preprocess(
    nullToEmptyArray,
    z
      .array(
        z.preprocess(
          (item) =>
            typeof item === 'string'
              ? {
                  title: item,
                  effort: 'medium',
                  riskReduction: 'medium',
                  recommendation: item,
                }
              : item,
          z.object({
            id: z.string().default(() => `act-${crypto.randomUUID().slice(0, 6)}`),
            title: z.string().min(1),
            effort: LevelEnum,
            riskReduction: LevelEnum,
            recommendation: z.string().default(''),
          }),
        ),
      )
      .default([]),
  ),
});

export type AiAnalysisOutput = z.infer<typeof AiAnalysisOutputSchema>;

const SECRET_PATTERNS: RegExp[] = [
  /sk-[A-Za-z0-9_-]{16,}/g,
  /AIza[0-9A-Za-z_-]{20,}/g,
  /ghp_[A-Za-z0-9]{20,}/g,
  /xox[baprs]-[A-Za-z0-9-]{12,}/g,
  /Bearer\s+[A-Za-z0-9._-]{16,}/gi,
  /(password|secret|api_key|token)\s*[:=]\s*["']?[^\s"']{6,}/gi,
];

export function redactSecrets(text: string): { redacted: string; count: number } {
  let out = text;
  let count = 0;
  for (const pat of SECRET_PATTERNS) {
    out = out.replace(pat, () => {
      count += 1;
      return '[REDACTED_SECRET]';
    });
  }
  return { redacted: out, count };
}

export function buildRedactedAiPayload(model: ThreatModel) {
  const compact = {
    title: model.metadata.title,
    scope: model.scope,
    diagrams: model.diagrams.map((d) => ({
      name: d.name,
      nodes: d.nodes.map((n) => ({
        id: n.id,
        kind: n.kind,
        label: n.label,
        parentId: n.parentId,
      })),
      edges: d.edges.map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.label,
        protocol: e.protocol,
        authentication: e.authentication,
        encryption: e.encryption,
        crossesBoundary: e.crossesBoundary,
      })),
    })),
    threats: model.threats.map((t) => ({
      id: t.id,
      title: t.title,
      method: t.method,
      ruleId: t.ruleId,
      severity: t.severity,
      treatment: t.treatment,
      status: t.status,
      references: t.references,
    })),
    controls: model.controls.map((c) => ({
      id: c.id,
      threatIds: c.threatIds,
      title: c.title,
      owner: c.owner,
      verificationTest: c.verificationTest,
      status: c.status,
    })),
  };

  const rawJson = JSON.stringify(compact, null, 2);
  const { redacted, count } = redactSecrets(rawJson);
  return {
    payloadText: redacted,
    redactedCount: count,
  };
}

export function verifyCitedIdsAgainstPacks(
  analysis: AiAnalysisOutput,
  registry: PackRegistry,
  model?: ThreatModel,
): { verifiedIds: string[]; modelEntityIds: string[]; unknownIds: string[] } {
  const modelIds = new Set<string>();
  if (model) {
    for (const a of model.scope.assets) modelIds.add(a.id);
    for (const d of model.diagrams) {
      for (const n of d.nodes) modelIds.add(n.id);
      for (const e of d.edges) modelIds.add(e.id);
    }
    for (const t of model.threats) modelIds.add(t.id);
    for (const c of model.controls) modelIds.add(c.id);
  }

  const allCited = new Set<string>();
  for (const r of analysis.topRisks) {
    for (const id of r.citedIds) allCited.add(id);
  }
  for (const g of analysis.coverageGaps) {
    for (const id of g.citedIds) allCited.add(id);
  }

  const verifiedIds: string[] = [];
  const modelEntityIds: string[] = [];
  const unknownIds: string[] = [];
  for (const id of allCited) {
    if (registry.findEntry(id)) {
      verifiedIds.push(id);
    } else if (modelIds.has(id)) {
      modelEntityIds.push(id);
    } else {
      unknownIds.push(id);
    }
  }
  return { verifiedIds, modelEntityIds, unknownIds };
}
