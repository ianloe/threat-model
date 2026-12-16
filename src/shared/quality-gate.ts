import type { ThreatModel } from './model-schema';
import { computeBoundaryCrossings, isBoundaryNode } from './diagram-lint';
import { isAcceptanceExpired } from './risk-and-treatment';

export interface QualityCheck {
  id: string;
  label: string;
  mandatory: boolean;
  passed: boolean;
  detail: string;
}

export interface QualityGateResult {
  score: number;
  passed: boolean;
  checks: QualityCheck[];
}

export function evaluateQualityGate(model: ThreatModel, isStale = false): QualityGateResult {
  const checks: QualityCheck[] = [];

  const hasScope =
    model.scope.businessObjectives.length > 0 &&
    model.scope.assets.length > 0 &&
    model.scope.assumptions.length > 0 &&
    model.scope.outOfScope.length > 0;
  checks.push({
    id: 'QG-SCOPE',
    label: 'Scope, assumptions, and exclusions recorded',
    mandatory: true,
    passed: hasScope,
    detail: hasScope
      ? 'Business objectives, assets, assumptions, and out-of-scope items are documented.'
      : 'Ensure at least one business objective, asset, assumption, and out-of-scope item are recorded.',
  });

  const assessedNodeIds = new Set<string>();
  const assessedEdgeIds = new Set<string>();
  for (const t of model.threats) {
    for (const nid of t.linkedNodeIds) assessedNodeIds.add(nid);
    for (const eid of t.linkedEdgeIds) assessedEdgeIds.add(eid);
  }

  let unassessedCount = 0;
  for (const diag of model.diagrams) {
    for (const n of diag.nodes) {
      if (isBoundaryNode(n)) continue;
      if (!assessedNodeIds.has(n.id) && !n.properties.notApplicableReason?.trim()) {
        unassessedCount += 1;
      }
    }
    const edges = computeBoundaryCrossings(diag.nodes, diag.edges);
    for (const e of edges) {
      if (e.crossesBoundary && !assessedEdgeIds.has(e.id) && !e.notApplicableReason?.trim()) {
        unassessedCount += 1;
      }
    }
  }
  const hasElements = model.diagrams.some((d) => d.nodes.some((n) => !isBoundaryNode(n)));
  checks.push({
    id: 'QG-COVERAGE',
    label: 'Every element and boundary-crossing flow assessed',
    mandatory: true,
    passed: hasElements && unassessedCount === 0,
    detail:
      !hasElements
        ? 'Diagram has no elements yet.'
        : unassessedCount === 0
          ? 'All elements and boundary-crossing flows are assessed or marked not applicable.'
          : `${unassessedCount} element(s) or boundary-crossing flow(s) have no threat or not-applicable reason.`,
  });

  const usedMethods = new Set(model.threats.flatMap((t) => t.contributingMethods.length ? t.contributingMethods : [t.method]));
  const requiredMethods = model.scope.selectedMethods.filter((m) => m !== 'DREAD' && m !== 'ATTACK_TREE');
  const missingMethods = requiredMethods.filter((m) => !usedMethods.has(m));
  checks.push({
    id: 'QG-METHODS',
    label: 'Every applicable selected method considered',
    mandatory: true,
    passed: requiredMethods.length > 0 && missingMethods.length === 0,
    detail:
      missingMethods.length === 0
        ? 'All selected methodologies have recorded findings.'
        : `Missing findings for selected method(s): ${missingMethods.join(', ')}.`,
  });

  const author = model.metadata.authorName.trim().toLowerCase();
  const highCritThreats = model.threats.filter(
    (t) => t.severity === 'high' || t.severity === 'critical',
  );
  const untreatedHigh = highCritThreats.filter((t) => {
    if (t.status === 'not_applicable' && t.notApplicableReason?.trim()) return false;
    if (t.treatment.decision === 'accept') {
      const approver = t.treatment.acceptance?.approverName.trim().toLowerCase() ?? '';
      return (
        !approver ||
        approver === author ||
        !t.treatment.acceptance?.rationale.trim() ||
        isAcceptanceExpired(t)
      );
    }
    const controls = model.controls.filter((c) => c.threatIds.includes(t.id));
    return !controls.some((c) => c.owner.trim() && c.verificationTest.trim());
  });
  checks.push({
    id: 'QG-HIGH-CRIT',
    label: 'High and critical threats treated with owner and verification test',
    mandatory: true,
    passed: model.threats.length > 0 && untreatedHigh.length === 0,
    detail:
      untreatedHigh.length === 0
        ? 'All high and critical threats have valid treatments, owners, and verification tests.'
        : `${untreatedHigh.length} high/critical threat(s) lack a control owner, verification test, or valid acceptance.`,
  });

  const expiredAcceptances = model.threats.filter((t) => isAcceptanceExpired(t));
  const threatIds = new Set(model.threats.map((t) => t.id));
  const orphanControls = model.controls.filter((c) => !c.threatIds.some((tid) => threatIds.has(tid)));
  checks.push({
    id: 'QG-HYGIENE',
    label: 'No expired risk acceptances or orphaned controls',
    mandatory: true,
    passed: expiredAcceptances.length === 0 && orphanControls.length === 0,
    detail:
      expiredAcceptances.length === 0 && orphanControls.length === 0
        ? 'No expired acceptances or orphaned controls found.'
        : `${expiredAcceptances.length} expired acceptance(s), ${orphanControls.length} orphaned control(s).`,
  });

  const hasAbuseCase = model.threats.some((t) => {
    const isAbuse = t.method === 'ABUSE_CASE' || t.contributingMethods.includes('ABUSE_CASE');
    if (!isAbuse) return false;
    const isUnchangedCanned =
      t.ruleId === 'MANUAL-ABUSE-CASE' &&
      t.title.trim() === 'Business Abuse Case: Unauthorised Workflow Bypass' &&
      t.scenario.action.trim() === 'Skips mandatory verification step via direct API call' &&
      t.linkedNodeIds.length === 0 &&
      t.linkedEdgeIds.length === 0 &&
      t.linkedAssetIds.length === 0;
    return !isUnchangedCanned;
  });
  checks.push({
    id: 'QG-ABUSE-CASE',
    label: 'Business and abuse-case threats present',
    mandatory: true,
    passed: hasAbuseCase,
    detail: hasAbuseCase
      ? 'Includes domain-specific business/abuse-case threats.'
      : 'Add at least one customised business or abuse-case threat beyond generic catalogue rules.',
  });

  const reviewer = (model.metadata.reviewerName ?? '').trim().toLowerCase();
  const distinctReviewer = Boolean(reviewer && reviewer !== author);
  checks.push({
    id: 'QG-REVIEWER',
    label: 'Distinct reviewer name recorded',
    mandatory: true,
    passed: distinctReviewer,
    detail: distinctReviewer
      ? `Reviewer "${model.metadata.reviewerName}" differs from author "${model.metadata.authorName}".`
      : 'Record a reviewer name different from the author name.',
  });

  checks.push({
    id: 'QG-FRESHNESS',
    label: 'Diagram and model are not stale',
    mandatory: true,
    passed: !isStale,
    detail: isStale
      ? 'Architecture changed after last review; re-run rules and review before approval.'
      : 'Model is up to date with the latest diagram.',
  });

  const passedCount = checks.filter((c) => c.passed).length;
  const score = Math.round((passedCount / checks.length) * 100);
  const passed = checks.filter((c) => c.mandatory).every((c) => c.passed);

  return { score, passed, checks };
}
