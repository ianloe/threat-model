import type { DfdEdge, DfdNode, Diagram, ThreatModel } from './model-schema';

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

export function validateDiagramReferences(diagram: Diagram): string[] {
  const nodeIds = new Set(diagram.nodes.map((n) => n.id));
  const errors: string[] = [];
  for (const node of diagram.nodes) {
    if (node.parentId && !nodeIds.has(node.parentId)) {
      errors.push(`Element "${node.label}" references missing parent "${node.parentId}".`);
    }
  }
  for (const edge of diagram.edges) {
    if (!nodeIds.has(edge.source)) {
      errors.push(`Flow "${edge.label || edge.id}" references missing source "${edge.source}".`);
    }
    if (!nodeIds.has(edge.target)) {
      errors.push(`Flow "${edge.label || edge.id}" references missing target "${edge.target}".`);
    }
  }
  return errors;
}

export function repairDiagramReferences(diagram: Diagram): {
  diagram: Diagram;
  warnings: string[];
} {
  const nodeIds = new Set(diagram.nodes.map((n) => n.id));
  const warnings: string[] = [];

  const repairedNodes = diagram.nodes.map((node) => {
    if (node.parentId && !nodeIds.has(node.parentId)) {
      warnings.push(
        `Repaired element "${node.label}": cleared missing parent boundary "${node.parentId}".`,
      );
      const copy = { ...node };
      delete copy.parentId;
      return copy;
    }
    return node;
  });

  const repairedEdges = diagram.edges.filter((edge) => {
    const valid = nodeIds.has(edge.source) && nodeIds.has(edge.target);
    if (!valid) {
      warnings.push(
        `Removed dangling flow "${edge.label || edge.id}" referencing missing element(s).`,
      );
    }
    return valid;
  });

  return {
    diagram: {
      ...diagram,
      nodes: repairedNodes,
      edges: computeBoundaryCrossings(repairedNodes, repairedEdges),
    },
    warnings,
  };
}

export function removeNodeFromDiagram(
  model: ThreatModel,
  diagramId: string,
  nodeId: string,
): ThreatModel {
  const diagram = model.diagrams.find((d) => d.id === diagramId);
  if (!diagram) return model;

  const target = diagram.nodes.find((n) => n.id === nodeId);
  if (!target) return model;

  const removedEdgeIds = new Set(
    diagram.edges
      .filter((e) => e.source === nodeId || e.target === nodeId)
      .map((e) => e.id),
  );

  const nextNodes = diagram.nodes
    .filter((n) => n.id !== nodeId)
    .map((n) => {
      if (n.parentId !== nodeId) return n;
      const nextPos = {
        x: Math.round(n.position.x + target.position.x),
        y: Math.round(n.position.y + target.position.y),
      };
      const updated: DfdNode = {
        ...n,
        position: nextPos,
      };
      if (target.parentId) {
        updated.parentId = target.parentId;
      } else {
        delete updated.parentId;
      }
      return updated;
    });

  const nextEdges = computeBoundaryCrossings(
    nextNodes,
    diagram.edges.filter((e) => !removedEdgeIds.has(e.id)),
  );

  const nextDiagrams = model.diagrams.map((d) =>
    d.id === diagramId ? { ...d, nodes: nextNodes, edges: nextEdges } : d,
  );

  const nextThreats = model.threats.map((t) => {
    const linkedToNode = t.linkedNodeIds.includes(nodeId);
    const linkedToRemovedEdge = t.linkedEdgeIds.some((eid) => removedEdgeIds.has(eid));
    if (!linkedToNode && !linkedToRemovedEdge) return t;
    return {
      ...t,
      needsReview: true,
      reviewNote: 'Linked diagram element or flow was removed; please review.',
      status: t.status === 'verified' ? ('open' as const) : t.status,
    };
  });

  return {
    ...model,
    diagrams: nextDiagrams,
    threats: nextThreats,
  };
}

export function groupNodeIntoBoundary(diagram: Diagram, targetNodeId: string): Diagram {
  const target = diagram.nodes.find((n) => n.id === targetNodeId);
  if (!target || isBoundaryNode(target)) return diagram;

  const boundaryId = `boundary-${crypto.randomUUID().slice(0, 8)}`;
  const boundary: DfdNode = {
    id: boundaryId,
    kind: 'trust_boundary',
    label: 'New Trust Boundary',
    description: '',
    ...(target.parentId ? { parentId: target.parentId } : {}),
    position: {
      x: Math.max(10, target.position.x - 40),
      y: Math.max(10, target.position.y - 50),
    },
    size: { width: 380, height: 240 },
    properties: { authentication: '', encryption: '', dataClassification: 'internal' },
  };

  const nextNodes = [
    boundary,
    ...diagram.nodes.map((n) =>
      n.id === target.id
        ? { ...n, parentId: boundaryId, position: { x: 40, y: 50 } }
        : n,
    ),
  ];

  return {
    ...diagram,
    nodes: nextNodes,
    edges: computeBoundaryCrossings(nextNodes, diagram.edges),
  };
}
