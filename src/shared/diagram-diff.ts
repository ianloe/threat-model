import type { DfdEdge, DfdNode, Diagram } from './model-schema';

export interface DiagramDiffResult {
  addedNodes: DfdNode[];
  removedNodes: DfdNode[];
  changedNodes: Array<{ before: DfdNode; after: DfdNode }>;
  addedEdges: DfdEdge[];
  removedEdges: DfdEdge[];
  changedEdges: Array<{ before: DfdEdge; after: DfdEdge }>;
}

export function diffDiagrams(before: Diagram | undefined, after: Diagram): DiagramDiffResult {
  const prevNodes = new Map((before?.nodes ?? []).map((n) => [n.id, n]));
  const nextNodes = new Map(after.nodes.map((n) => [n.id, n]));

  const addedNodes: DfdNode[] = [];
  const removedNodes: DfdNode[] = [];
  const changedNodes: Array<{ before: DfdNode; after: DfdNode }> = [];

  for (const [id, node] of nextNodes) {
    const prev = prevNodes.get(id);
    if (!prev) {
      addedNodes.push(node);
    } else if (
      prev.label !== node.label ||
      prev.kind !== node.kind ||
      prev.parentId !== node.parentId
    ) {
      changedNodes.push({ before: prev, after: node });
    }
  }

  for (const [id, node] of prevNodes) {
    if (!nextNodes.has(id)) {
      removedNodes.push(node);
    }
  }

  const prevEdges = new Map((before?.edges ?? []).map((e) => [e.id, e]));
  const nextEdges = new Map(after.edges.map((e) => [e.id, e]));

  const addedEdges: DfdEdge[] = [];
  const removedEdges: DfdEdge[] = [];
  const changedEdges: Array<{ before: DfdEdge; after: DfdEdge }> = [];

  for (const [id, edge] of nextEdges) {
    const prev = prevEdges.get(id);
    if (!prev) {
      addedEdges.push(edge);
    } else if (
      prev.label !== edge.label ||
      prev.protocol !== edge.protocol ||
      prev.authentication !== edge.authentication ||
      prev.encryption !== edge.encryption ||
      prev.source !== edge.source ||
      prev.target !== edge.target
    ) {
      changedEdges.push({ before: prev, after: edge });
    }
  }

  for (const [id, edge] of prevEdges) {
    if (!nextEdges.has(id)) {
      removedEdges.push(edge);
    }
  }

  return {
    addedNodes,
    removedNodes,
    changedNodes,
    addedEdges,
    removedEdges,
    changedEdges,
  };
}
