import type { DfdEdge, DfdNode, Diagram, NodeKind } from './model-schema';
import { computeBoundaryCrossings } from './diagram-lint';

export type ImportFormat =
  | 'mermaid'
  | 'openapi'
  | 'terraform'
  | 'docker_k8s'
  | 'threat_dragon'
  | 'otm'
  | 'cyclonedx';

export interface ImportPreview {
  format: ImportFormat;
  nodes: DfdNode[];
  edges: DfdEdge[];
  warnings: string[];
}

const MAX_IMPORT_BYTES = 2 * 1024 * 1024;
const MAX_IMPORT_NODES = 300;
const MAX_IMPORT_EDGES = 600;

export function sanitiseText(input: string, maxLen = 180): string {
  return input
    .replace(/[<>]/g, '')
    .replace(/javascript:/gi, '')
    .replace(/on\w+=/gi, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function makeNode(
  id: string,
  label: string,
  kind: NodeKind,
  index: number,
  parentId?: string,
): DfdNode {
  const col = index % 4;
  const row = Math.floor(index / 4);
  return {
    id: sanitiseText(id, 80) || `node-${index + 1}`,
    kind,
    label: sanitiseText(label) || `Element ${index + 1}`,
    description: '',
    parentId,
    position: { x: 80 + col * 240, y: 80 + row * 150 },
    size: kind === 'trust_boundary' || kind === 'zone' ? { width: 420, height: 280 } : undefined,
    properties: {
      authentication: '',
      encryption: '',
      dataClassification: 'internal',
    },
  };
}

function makeEdge(
  id: string,
  source: string,
  target: string,
  label = 'Data flow',
  protocol = 'HTTPS',
): DfdEdge {
  return {
    id,
    source,
    target,
    label: sanitiseText(label, 120),
    protocol: sanitiseText(protocol, 60),
    dataClassification: 'internal',
    authentication: '',
    encryption: 'TLS 1.3',
    crossesBoundary: false,
  };
}

function parseMermaid(raw: string): ImportPreview {
  const nodesMap = new Map<string, DfdNode>();
  const edges: DfdEdge[] = [];
  const warnings: string[] = [];
  let currentSubgraph: string | undefined;

  const lines = raw.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('%%') || /^(flowchart|graph)\s+/i.test(line)) continue;

    const subMatch = /^subgraph\s+([A-Za-z0-9_-]+)(?:\[(.*?)\])?/i.exec(line);
    if (subMatch && subMatch[1]) {
      const bId = `boundary-${subMatch[1]}`;
      if (!nodesMap.has(bId)) {
        nodesMap.set(
          bId,
          makeNode(bId, subMatch[2] ?? subMatch[1], 'trust_boundary', nodesMap.size),
        );
      }
      currentSubgraph = bId;
      continue;
    }

    if (/^end$/i.test(line)) {
      currentSubgraph = undefined;
      continue;
    }

    const edgeMatch = /^([A-Za-z0-9_-]+)(?:\[(.*?)\]|\((.*?)\))?\s*--[->]+\s*(?:\|(.*?)\|)?\s*([A-Za-z0-9_-]+)(?:\[(.*?)\]|\((.*?)\))?/.exec(
      line,
    );
    if (edgeMatch && edgeMatch[1] && edgeMatch[5]) {
      const srcId = edgeMatch[1];
      const srcLabel = edgeMatch[2] ?? edgeMatch[3] ?? srcId;
      const edgeLabel = edgeMatch[4] ?? 'Flow';
      const tgtId = edgeMatch[5];
      const tgtLabel = edgeMatch[6] ?? edgeMatch[7] ?? tgtId;

      if (!nodesMap.has(srcId)) {
        nodesMap.set(srcId, makeNode(srcId, srcLabel, 'process', nodesMap.size, currentSubgraph));
      }
      if (!nodesMap.has(tgtId)) {
        nodesMap.set(tgtId, makeNode(tgtId, tgtLabel, 'process', nodesMap.size, currentSubgraph));
      }
      edges.push(makeEdge(`edge-${edges.length + 1}`, srcId, tgtId, edgeLabel));
    }
  }

  if (nodesMap.size === 0) {
    warnings.push('No Mermaid nodes or edges were detected.');
  }
  const nodes = Array.from(nodesMap.values()).slice(0, MAX_IMPORT_NODES);
  return {
    format: 'mermaid',
    nodes,
    edges: computeBoundaryCrossings(nodes, edges.slice(0, MAX_IMPORT_EDGES)),
    warnings,
  };
}

function parseOpenApi(raw: string): ImportPreview {
  const doc = JSON.parse(raw) as {
    info?: { title?: string };
    paths?: Record<string, Record<string, unknown>>;
  };
  const nodes: DfdNode[] = [
    makeNode('ext-client', 'API Consumer', 'external_entity', 0),
    makeNode('api-gw', doc.info?.title ? `${doc.info.title} API` : 'API Gateway', 'process', 1),
  ];
  const edges: DfdEdge[] = [
    makeEdge('edge-client-gw', 'ext-client', 'api-gw', 'API Requests', 'HTTPS'),
  ];

  const paths = Object.keys(doc.paths ?? {}).slice(0, 40);
  paths.forEach((p, idx) => {
    const nodeId = `ep-${idx + 1}`;
    nodes.push(makeNode(nodeId, `Endpoint ${p}`, 'process', idx + 2));
    edges.push(makeEdge(`edge-ep-${idx + 1}`, 'api-gw', nodeId, p, 'HTTPS'));
  });

  return {
    format: 'openapi',
    nodes: nodes.slice(0, MAX_IMPORT_NODES),
    edges: computeBoundaryCrossings(nodes, edges),
    warnings: paths.length === 0 ? ['OpenAPI document contained no paths.'] : [],
  };
}

function parseTerraform(raw: string): ImportPreview {
  const nodes: DfdNode[] = [];
  const regex = /resource\s+"([A-Za-z0-9_]+)"\s+"([A-Za-z0-9_-]+)"/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(raw)) !== null && nodes.length < MAX_IMPORT_NODES) {
    const rType = match[1] ?? 'resource';
    const rName = match[2] ?? 'unnamed';
    const kind: NodeKind = /db|sql|rds|dynamo|d1|s3|r2|bucket|storage|vector/i.test(rType)
      ? 'datastore'
      : /iam|auth|cognito|role/i.test(rType)
        ? 'identity'
        : 'cloud_service';
    nodes.push(makeNode(`tf-${rType}-${rName}`, `${rType}.${rName}`, kind, nodes.length));
  }
  return {
    format: 'terraform',
    nodes,
    edges: [],
    warnings: nodes.length === 0 ? ['No Terraform resource blocks were found.'] : [],
  };
}

function parseDockerOrK8s(raw: string): ImportPreview {
  const nodes: DfdNode[] = [];
  const serviceMatches = raw.matchAll(/^\s{2,4}([a-zA-Z0-9_-]+):\s*$/gm);
  for (const m of serviceMatches) {
    const name = m[1];
    if (!name || /^(ports|volumes|environment|labels|metadata|spec|template)$/i.test(name)) {
      continue;
    }
    const kind: NodeKind = /postgres|mysql|redis|mongo|db|qdrant|milvus/i.test(name)
      ? 'datastore'
      : 'process';
    nodes.push(makeNode(`svc-${name}`, name, kind, nodes.length));
    if (nodes.length >= MAX_IMPORT_NODES) break;
  }

  const k8sMatches = raw.matchAll(/kind:\s*(Deployment|StatefulSet|Service|Ingress)\b[\s\S]{0,200}?name:\s*([a-zA-Z0-9_-]+)/g);
  for (const m of k8sMatches) {
    const kindLabel = m[1] ?? 'Service';
    const name = m[2] ?? 'workload';
    const id = `k8s-${kindLabel.toLowerCase()}-${name}`;
    if (!nodes.some((n) => n.id === id) && nodes.length < MAX_IMPORT_NODES) {
      nodes.push(
        makeNode(
          id,
          `${kindLabel}: ${name}`,
          kindLabel === 'StatefulSet' ? 'datastore' : 'process',
          nodes.length,
        ),
      );
    }
  }

  return {
    format: 'docker_k8s',
    nodes,
    edges: [],
    warnings: nodes.length === 0 ? ['No Docker Compose services or Kubernetes workloads found.'] : [],
  };
}

function parseThreatDragon(raw: string): ImportPreview {
  const doc = JSON.parse(raw) as {
    detail?: {
      diagrams?: Array<{
        cells?: Array<{
          id?: string;
          shape?: string;
          type?: string;
          source?: { cell?: string };
          target?: { cell?: string };
          data?: { name?: string; type?: string };
          position?: { x?: number; y?: number };
        }>;
      }>;
    };
  };

  const nodes: DfdNode[] = [];
  const edges: DfdEdge[] = [];
  const cells = doc.detail?.diagrams?.[0]?.cells ?? [];

  for (const cell of cells) {
    const id = sanitiseText(cell.id ?? `td-${nodes.length + 1}`, 80);
    if (cell.shape === 'flow' || cell.type === 'tm.Flow') {
      if (cell.source?.cell && cell.target?.cell) {
        edges.push(makeEdge(id, cell.source.cell, cell.target.cell, cell.data?.name ?? 'Flow'));
      }
      continue;
    }

    const rawType = (cell.data?.type ?? cell.shape ?? '').toLowerCase();
    const kind: NodeKind = rawType.includes('store')
      ? 'datastore'
      : rawType.includes('actor')
        ? 'external_entity'
        : rawType.includes('boundary')
          ? 'trust_boundary'
          : 'process';

    const node = makeNode(id, cell.data?.name ?? id, kind, nodes.length);
    if (typeof cell.position?.x === 'number' && typeof cell.position?.y === 'number') {
      node.position = { x: cell.position.x, y: cell.position.y };
    }
    nodes.push(node);
  }

  return {
    format: 'threat_dragon',
    nodes: nodes.slice(0, MAX_IMPORT_NODES),
    edges: computeBoundaryCrossings(nodes, edges.slice(0, MAX_IMPORT_EDGES)),
    warnings: nodes.length === 0 ? ['Threat Dragon diagram contained no elements.'] : [],
  };
}

function parseOtm(raw: string): ImportPreview {
  const doc = JSON.parse(raw) as {
    trustZones?: Array<{ id: string; name: string }>;
    components?: Array<{ id: string; name: string; type?: string; parent?: { trustZone?: string } }>;
    dataflows?: Array<{ id: string; name?: string; source: string; destination: string }>;
  };

  const nodes: DfdNode[] = [];
  for (const tz of doc.trustZones ?? []) {
    nodes.push(makeNode(tz.id, tz.name, 'trust_boundary', nodes.length));
  }
  for (const comp of doc.components ?? []) {
    const kind: NodeKind = /db|store|sql/i.test(comp.type ?? '') ? 'datastore' : 'process';
    nodes.push(makeNode(comp.id, comp.name, kind, nodes.length, comp.parent?.trustZone));
  }
  const edges = (doc.dataflows ?? []).map((f) =>
    makeEdge(f.id, f.source, f.destination, f.name ?? 'Dataflow'),
  );

  return {
    format: 'otm',
    nodes: nodes.slice(0, MAX_IMPORT_NODES),
    edges: computeBoundaryCrossings(nodes, edges.slice(0, MAX_IMPORT_EDGES)),
    warnings: nodes.length === 0 ? ['Open Threat Model contained no components.'] : [],
  };
}

function parseCycloneDx(raw: string): ImportPreview {
  const doc = JSON.parse(raw) as {
    components?: Array<{ 'bom-ref'?: string; name: string; type?: string }>;
    dependencies?: Array<{ ref: string; dependsOn?: string[] }>;
  };

  const nodes: DfdNode[] = (doc.components ?? []).slice(0, MAX_IMPORT_NODES).map((comp, idx) => {
    const id = comp['bom-ref'] ?? `cdx-${idx + 1}`;
    const kind: NodeKind = comp.type === 'data' ? 'datastore' : 'process';
    return makeNode(id, comp.name, kind, idx);
  });

  const nodeIds = new Set(nodes.map((n) => n.id));
  const edges: DfdEdge[] = [];
  for (const dep of doc.dependencies ?? []) {
    for (const target of dep.dependsOn ?? []) {
      if (nodeIds.has(dep.ref) && nodeIds.has(target) && edges.length < MAX_IMPORT_EDGES) {
        edges.push(makeEdge(`cdx-edge-${edges.length + 1}`, dep.ref, target, 'depends on'));
      }
    }
  }

  return {
    format: 'cyclonedx',
    nodes,
    edges: computeBoundaryCrossings(nodes, edges),
    warnings: nodes.length === 0 ? ['CycloneDX BOM contained no components.'] : [],
  };
}

export function previewDiagramImport(format: ImportFormat, rawContent: string): ImportPreview {
  if (new TextEncoder().encode(rawContent).byteLength > MAX_IMPORT_BYTES) {
    throw new Error('Import file exceeds 2 MB limit.');
  }

  switch (format) {
    case 'mermaid':
      return parseMermaid(rawContent);
    case 'openapi':
      return parseOpenApi(rawContent);
    case 'terraform':
      return parseTerraform(rawContent);
    case 'docker_k8s':
      return parseDockerOrK8s(rawContent);
    case 'threat_dragon':
      return parseThreatDragon(rawContent);
    case 'otm':
      return parseOtm(rawContent);
    case 'cyclonedx':
      return parseCycloneDx(rawContent);
  }
}

export function mergeImportedDiagram(existing: Diagram, preview: ImportPreview): Diagram {
  const existingNodeIds = new Set(existing.nodes.map((n) => n.id));
  const existingEdgeIds = new Set(existing.edges.map((e) => e.id));
  const nodeIdMap = new Map<string, string>();

  const nextNodes: DfdNode[] = preview.nodes.map((n) => {
    let nextId = n.id;
    while (existingNodeIds.has(nextId)) {
      nextId = `${n.id}-${crypto.randomUUID().slice(0, 6)}`;
    }
    existingNodeIds.add(nextId);
    nodeIdMap.set(n.id, nextId);
    return { ...n, id: nextId };
  });

  const remappedNodes = nextNodes.map((n) =>
    n.parentId ? { ...n, parentId: nodeIdMap.get(n.parentId) ?? n.parentId } : n,
  );

  const remappedEdges: DfdEdge[] = preview.edges.map((e) => {
    let nextId = e.id;
    while (existingEdgeIds.has(nextId)) {
      nextId = `${e.id}-${crypto.randomUUID().slice(0, 6)}`;
    }
    existingEdgeIds.add(nextId);
    return {
      ...e,
      id: nextId,
      source: nodeIdMap.get(e.source) ?? e.source,
      target: nodeIdMap.get(e.target) ?? e.target,
    };
  });

  const mergedNodes = [...existing.nodes, ...remappedNodes];
  const mergedEdges = computeBoundaryCrossings(mergedNodes, [...existing.edges, ...remappedEdges]);
  return {
    ...existing,
    nodes: mergedNodes,
    edges: mergedEdges,
  };
}
