import type {
  ControlItem,
  ThreatModel,
  ThreatScenario,
} from './model-schema';

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export function computeMatrixRiskLevel(likelihood: number, impact: number): RiskLevel {
  const score = Math.max(1, Math.min(5, likelihood)) * Math.max(1, Math.min(5, impact));
  if (score >= 20) return 'critical';
  if (score >= 12) return 'high';
  if (score >= 6) return 'medium';
  return 'low';
}

export function isAcceptanceExpired(threat: ThreatScenario, now = new Date()): boolean {
  if (threat.treatment.decision !== 'accept') return false;
  const exp = threat.treatment.acceptance?.expiresAt;
  if (!exp) return true;
  const parsed = new Date(exp);
  if (Number.isNaN(parsed.getTime())) return true;
  return parsed <= now;
}

export function validateFairRange(min: number, likely: number, max: number): boolean {
  return min >= 0 && min <= likely && likely <= max;
}

export interface TraceabilityRow {
  threatId: string;
  threatTitle: string;
  method: string;
  severity: string;
  assets: string[];
  elements: string[];
  controls: ControlItem[];
  hasVerificationTest: boolean;
}

export function buildTraceabilityMatrix(model: ThreatModel): TraceabilityRow[] {
  const assetMap = new Map(model.scope.assets.map((a) => [a.id, a.name]));
  const nodeMap = new Map<string, string>();
  for (const d of model.diagrams) {
    for (const n of d.nodes) {
      nodeMap.set(n.id, n.label);
    }
    for (const e of d.edges) {
      nodeMap.set(e.id, e.label || `${e.source} -> ${e.target}`);
    }
  }

  return model.threats.map((threat) => {
    const linkedControls = model.controls.filter((c) => c.threatIds.includes(threat.id));
    return {
      threatId: threat.id,
      threatTitle: threat.title,
      method: threat.contributingMethods.length > 0
        ? threat.contributingMethods.join(', ')
        : threat.method,
      severity: threat.severity,
      assets: threat.linkedAssetIds.map((id) => assetMap.get(id) ?? id),
      elements: [
        ...threat.linkedNodeIds.map((id) => nodeMap.get(id) ?? id),
        ...threat.linkedEdgeIds.map((id) => nodeMap.get(id) ?? id),
      ],
      controls: linkedControls,
      hasVerificationTest: linkedControls.some((c) => c.verificationTest.trim().length > 0),
    };
  });
}
