import type { DfdEdge, DfdNode, Diagram } from './model-schema';

export interface DiagramLintFinding {
  id: string;
  severity: 'info' | 'warning' | 'error';
  targetType: 'node' | 'edge' | 'diagram';
  targetId: string;
  rule: string;
  message: string;
}

export function isBoundaryNode(node: DfdNode): boolean {
  return node.kind === 'trust_boundary' || node.kind === 'zone';
}

export function computeBoundaryCrossings(nodes: DfdNode[], edges: DfdEdge[]): DfdEdge[] {
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  return edges.map((edge) => {
    const src = nodeMap.get(edge.source);
    const tgt = nodeMap.get(edge.target);
    const crosses = Boolean(src && tgt && src.parentId !== tgt.parentId);
    return {
      ...edge,
      crossesBoundary: crosses,
    };
  });
}

export function lintDiagram(diagram: Diagram): DiagramLintFinding[] {
  const findings: DiagramLintFinding[] = [];
  const edges = computeBoundaryCrossings(diagram.nodes, diagram.edges);
  const connectedIds = new Set<string>();

  for (const edge of edges) {
    connectedIds.add(edge.source);
    connectedIds.add(edge.target);

    if (edge.crossesBoundary && !edge.notApplicableReason) {
      if (!edge.authentication.trim()) {
        findings.push({
          id: `lint-auth-${edge.id}`,
          severity: 'warning',
          targetType: 'edge',
          targetId: edge.id,
          rule: 'LINT-BOUNDARY-AUTH',
          message: `Flow "${edge.label || edge.id}" crosses a trust boundary with no authentication stated.`,
        });
      }
      if (!edge.encryption.trim() || /^none$/i.test(edge.encryption.trim())) {
        findings.push({
          id: `lint-enc-${edge.id}`,
          severity: 'warning',
          targetType: 'edge',
          targetId: edge.id,
          rule: 'LINT-BOUNDARY-ENC',
          message: `Flow "${edge.label || edge.id}" crosses a trust boundary without encryption stated.`,
        });
      }
    }
  }

  for (const node of diagram.nodes) {
    if (isBoundaryNode(node)) continue;

    if (!connectedIds.has(node.id)) {
      findings.push({
        id: `lint-orphan-${node.id}`,
        severity: 'info',
        targetType: 'node',
        targetId: node.id,
        rule: 'LINT-ORPHAN-NODE',
        message: `Element "${node.label}" has no incoming or outgoing data flows.`,
      });
    }

    if ((node.kind === 'llm' || node.kind === 'agent' || node.kind === 'mcp_server') && !node.parentId) {
      findings.push({
        id: `lint-ai-boundary-${node.id}`,
        severity: 'warning',
        targetType: 'node',
        targetId: node.id,
        rule: 'LINT-AI-BOUNDARY',
        message: `AI component "${node.label}" (${node.kind}) is outside any trust boundary or zone.`,
      });
    }
  }

  return findings;
}
