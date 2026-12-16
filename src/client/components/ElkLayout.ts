import ELK, { type ElkNode } from 'elkjs/lib/elk.bundled.js';
import type { DfdEdge, DfdNode } from '../../shared/model-schema';
import { isBoundaryNode } from '../../shared/diagram-lint';

const elk = new ELK();

export async function runElkAutoLayout(
  nodes: DfdNode[],
  edges: DfdEdge[],
): Promise<DfdNode[]> {
  const childrenByParent = new Map<string | undefined, DfdNode[]>();
  for (const n of nodes) {
    const list = childrenByParent.get(n.parentId) ?? [];
    list.push(n);
    childrenByParent.set(n.parentId, list);
  }

  function toElkNode(node: DfdNode): ElkNode {
    const kids = childrenByParent.get(node.id) ?? [];
    if (isBoundaryNode(node)) {
      return {
        id: node.id,
        width: node.size?.width ?? 420,
        height: node.size?.height ?? 280,
        layoutOptions: {
          'elk.padding': '[top=44,left=24,bottom=24,right=24]',
        },
        children: kids.map(toElkNode),
      };
    }
    return {
      id: node.id,
      width: node.size?.width ?? 190,
      height: node.size?.height ?? 76,
    };
  }

  const topNodes = (childrenByParent.get(undefined) ?? []).map(toElkNode);
  const nodeIds = new Set(nodes.map((n) => n.id));
  const elkEdges = edges
    .filter((e) => nodeIds.has(e.source) && nodeIds.has(e.target))
    .map((e) => ({
      id: e.id,
      sources: [e.source],
      targets: [e.target],
    }));

  const graph: ElkNode = {
    id: 'root',
    layoutOptions: {
      'elk.algorithm': 'layered',
      'elk.direction': 'RIGHT',
      'elk.hierarchyHandling': 'INCLUDE_CHILDREN',
      'elk.spacing.nodeNode': '48',
      'elk.layered.spacing.nodeNodeBetweenLayers': '72',
    },
    children: topNodes,
    edges: elkEdges,
  };

  const laidOut = await elk.layout(graph);
  const posMap = new Map<string, { x: number; y: number; width?: number; height?: number }>();

  function collect(elkNode: ElkNode) {
    for (const child of elkNode.children ?? []) {
      const entry: { x: number; y: number; width?: number; height?: number } = {
        x: Math.round(child.x ?? 40),
        y: Math.round(child.y ?? 40),
      };
      if (child.width) entry.width = Math.round(child.width);
      if (child.height) entry.height = Math.round(child.height);
      posMap.set(child.id, entry);
      collect(child);
    }
  }
  collect(laidOut);

  return nodes.map((n) => {
    const next = posMap.get(n.id);
    if (!next) return n;
    return {
      ...n,
      position: { x: next.x, y: next.y },
      size:
        isBoundaryNode(n) && next.width && next.height
          ? { width: Math.max(260, next.width), height: Math.max(180, next.height) }
          : n.size,
    };
  });
}
