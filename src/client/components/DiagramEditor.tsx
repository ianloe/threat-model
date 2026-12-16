import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ReactFlow,
  ReactFlowProvider,
  Background,
  Controls,
  MiniMap,
  addEdge,
  useReactFlow,
  type Connection,
  type Edge,
  type EdgeChangeset,
  type Node,
  type NodeChangeset,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  Undo2,
  Redo2,
  Wand2,
  Upload,
  Download,
  Table2,
  Network,
  GitCompare,
  Keyboard,
  AlertTriangle,
  Layers,
  Copy,
  ClipboardPaste,
  BoxSelect,
  Route,
  Trash2,
} from 'lucide-react';
import { renderDiagramSvg } from '../../shared/exporters';
import type {
  DfdEdge,
  DfdNode,
  Diagram,
  NodeKind,
  ThreatModel,
} from '../../shared/model-schema';
import {
  computeBoundaryCrossings,
  isBoundaryNode,
  lintDiagram,
  removeNodeFromDiagram,
} from '../../shared/diagram-lint';
import { diffDiagrams } from '../../shared/diagram-diff';
import { previewDiagramImport, type ImportFormat, type ImportPreview } from '../../shared/importers';
import { DfdElementNode, DfdFlowEdge, TrustBoundaryNode } from './DfdNodes';
import { runElkAutoLayout } from './ElkLayout';

interface DiagramEditorProps {
  model: ThreatModel;
  versions: Array<{ id: string; versionNumber: number; changeSummary: string; createdAt: string }>;
  theme?: 'dark' | 'light';
  onUpdateModel: (next: ThreatModel, summary?: string) => void;
  onSaveVersion: (summary: string) => Promise<void>;
  saving: boolean;
}

const PALETTE_ITEMS: Array<{ kind: NodeKind; label: string; group: string }> = [
  { kind: 'process', label: 'Process / Service', group: 'DFD Core' },
  { kind: 'datastore', label: 'Data Store', group: 'DFD Core' },
  { kind: 'external_entity', label: 'External Entity / Actor', group: 'DFD Core' },
  { kind: 'trust_boundary', label: 'Trust Boundary', group: 'Boundaries' },
  { kind: 'zone', label: 'Network / Security Zone', group: 'Boundaries' },
  { kind: 'cloud_service', label: 'Cloud Service', group: 'Cloud & Identity' },
  { kind: 'identity', label: 'Identity / IdP', group: 'Cloud & Identity' },
  { kind: 'llm', label: 'LLM Model', group: 'AI & Agentic' },
  { kind: 'agent', label: 'AI Agent', group: 'AI & Agentic' },
  { kind: 'tool', label: 'Agent Tool', group: 'AI & Agentic' },
  { kind: 'mcp_server', label: 'MCP Server', group: 'AI & Agentic' },
  { kind: 'memory', label: 'Agent Memory', group: 'AI & Agentic' },
  { kind: 'vector_store', label: 'Vector Store', group: 'AI & Agentic' },
];

const nodeTypes = {
  dfdElement: DfdElementNode,
  trustBoundary: TrustBoundaryNode,
};

const edgeTypes = {
  dfdFlow: DfdFlowEdge,
};

function DiagramEditorInner({
  model,
  versions,
  theme = 'dark',
  onUpdateModel,
  onSaveVersion,
  saving,
}: DiagramEditorProps) {
  const { fitView } = useReactFlow();
  const [activeDiagramId, setActiveDiagramId] = useState(model.diagrams[0]?.id ?? 'diagram-context');
  const [paletteQuery, setPaletteQuery] = useState('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<'canvas' | 'table'>('canvas');
  const [attackPathHighlight, setAttackPathHighlight] = useState(false);

  const [history, setHistory] = useState<Diagram[][]>([]);
  const [future, setFuture] = useState<Diagram[][]>([]);
  const [clipboardNodes, setClipboardNodes] = useState<DfdNode[]>([]);

  const [showImport, setShowImport] = useState(false);
  const [importFormat, setImportFormat] = useState<ImportFormat>('mermaid');
  const [importText, setImportText] = useState('');
  const [importPreview, setImportPreview] = useState<ImportPreview | null>(null);
  const [importError, setImportError] = useState('');

  const [showDiff, setShowDiff] = useState(false);
  const [diffResult, setDiffResult] = useState<ReturnType<typeof diffDiagrams> | null>(null);
  const [showShortcuts, setShowShortcuts] = useState(false);

  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const dragStartDiagramsRef = useRef<Diagram[] | null>(null);
  const { screenToFlowPosition } = useReactFlow();

  const activeDiagram = useMemo(
    () => model.diagrams.find((d) => d.id === activeDiagramId) ?? model.diagrams[0],
    [model.diagrams, activeDiagramId],
  );

  const lintFindings = useMemo(
    () => (activeDiagram ? lintDiagram(activeDiagram) : []),
    [activeDiagram],
  );

  const threatCountsByNode = useMemo(() => {
    const map = new Map<string, number>();
    for (const t of model.threats) {
      for (const nid of t.linkedNodeIds) {
        map.set(nid, (map.get(nid) ?? 0) + 1);
      }
    }
    return map;
  }, [model.threats]);

  const commitDiagramChange = useCallback(
    (updater: (d: Diagram) => Diagram, recordHistory = true) => {
      if (!activeDiagram) return;
      if (recordHistory) {
        setHistory((prev) => [...prev.slice(-24), model.diagrams]);
        setFuture([]);
      }
      const nextDiagrams = model.diagrams.map((d) =>
        d.id === activeDiagram.id ? updater(d) : d,
      );
      onUpdateModel({
        ...model,
        diagrams: nextDiagrams,
      });
    },
    [activeDiagram, model, onUpdateModel],
  );

  const handleUndo = useCallback(() => {
    const prev = history.at(-1);
    if (!prev) return;
    setFuture((f) => [...f, model.diagrams]);
    setHistory((h) => h.slice(0, -1));
    onUpdateModel({ ...model, diagrams: prev });
  }, [history, model, onUpdateModel]);

  const handleRedo = useCallback(() => {
    const next = future.at(-1);
    if (!next) return;
    setHistory((h) => [...h, model.diagrams]);
    setFuture((f) => f.slice(0, -1));
    onUpdateModel({ ...model, diagrams: next });
  }, [future, model, onUpdateModel]);

  const derivedRfNodes: Node[] = useMemo(() => {
    if (!activeDiagram) return [];
    const sorted = [...activeDiagram.nodes].sort((a, b) => {
      const aB = isBoundaryNode(a) ? 0 : 1;
      const bB = isBoundaryNode(b) ? 0 : 1;
      return aB - bB;
    });
    return sorted.map((n) => {
      const base: Node = {
        id: n.id,
        type: isBoundaryNode(n) ? 'trustBoundary' : 'dfdElement',
        position: n.position,
        data: {
          label: n.label,
          kind: n.kind,
          threatCount: threatCountsByNode.get(n.id) ?? 0,
          highlighted:
            attackPathHighlight &&
            model.threats.some((t) => t.linkedNodeIds.includes(n.id)),
          onBadgeClick: (nodeId: string) => {
            setSelectedNodeId(nodeId);
            setSelectedEdgeId(null);
          },
        },
      };
      if (n.parentId) {
        base.parentId = n.parentId;
      }
      if (isBoundaryNode(n)) {
        base.style = { width: n.size?.width ?? 420, height: n.size?.height ?? 280 };
      }
      return base;
    });
  }, [activeDiagram, attackPathHighlight, model.threats, threatCountsByNode]);

  const [rfNodes, setRfNodes] = useState<Node[]>(derivedRfNodes);
  useEffect(() => {
    setRfNodes((prev) => {
      const prevById = new Map(prev.map((n) => [n.id, n]));
      return derivedRfNodes.map((n) => {
        const existing = prevById.get(n.id);
        if (!existing) return n;
        const merged: Node = { ...n };
        if (existing.selected) merged.selected = existing.selected;
        if (existing.measured) merged.measured = existing.measured;
        return merged;
      });
    });
  }, [derivedRfNodes]);

  const derivedRfEdges: Edge[] = useMemo(() => {
    if (!activeDiagram) return [];
    const checked = computeBoundaryCrossings(activeDiagram.nodes, activeDiagram.edges);
    return checked.map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      type: 'dfdFlow',
      data: {
        label: e.label,
        protocol: e.protocol,
        authentication: e.authentication,
        encryption: e.encryption,
        crossesBoundary: e.crossesBoundary,
        highlighted:
          attackPathHighlight &&
          model.threats.some((t) => t.linkedEdgeIds.includes(e.id)),
      },
    }));
  }, [activeDiagram, attackPathHighlight, model.threats]);

  const [rfEdges, setRfEdges] = useState<Edge[]>(derivedRfEdges);
  useEffect(() => {
    setRfEdges(derivedRfEdges);
  }, [derivedRfEdges]);

  const onNodesChange = useCallback(
    (changes: NodeChangeset<Node>) => {
      if (!activeDiagram) return;
      setRfNodes((prev) => {
        const updatedRf = changes.applyTo(prev);
        const hasRemove = updatedRf.length < prev.length;
        const posOrSizeChanged = activeDiagram.nodes.some((orig) => {
          const match = updatedRf.find((r) => r.id === orig.id);
          if (!match) return true;
          const nx = Math.round(match.position.x);
          const ny = Math.round(match.position.y);
          if (nx !== Math.round(orig.position.x) || ny !== Math.round(orig.position.y)) {
            return true;
          }
          if (isBoundaryNode(orig)) {
            const w = typeof match.style?.width === 'number' ? Math.round(match.style.width) : undefined;
            const h = typeof match.style?.height === 'number' ? Math.round(match.style.height) : undefined;
            if (w && h && (w !== orig.size?.width || h !== orig.size?.height)) {
              return true;
            }
          }
          return false;
        });

        if (hasRemove || posOrSizeChanged) {
          const removedIds = activeDiagram.nodes
            .filter((orig) => !updatedRf.some((r) => r.id === orig.id))
            .map((n) => n.id);
          let nextModel = model;
          if (removedIds.length > 0) {
            for (const rid of removedIds) {
              nextModel = removeNodeFromDiagram(nextModel, activeDiagram.id, rid);
            }
            queueMicrotask(() => {
              setHistory((prevH) => [...prevH.slice(-24), model.diagrams]);
              setFuture([]);
              onUpdateModel(nextModel);
            });
          } else {
            const nextNodes: DfdNode[] = activeDiagram.nodes.map((orig) => {
              const match = updatedRf.find((r) => r.id === orig.id);
              if (!match) return orig;
              const next: DfdNode = {
                ...orig,
                position: { x: Math.round(match.position.x), y: Math.round(match.position.y) },
              };
              const w = typeof match.style?.width === 'number' ? match.style.width : undefined;
              const h = typeof match.style?.height === 'number' ? match.style.height : undefined;
              if (isBoundaryNode(orig) && w && h) {
                next.size = { width: Math.round(w), height: Math.round(h) };
              }
              return next;
            });
            queueMicrotask(() => {
              commitDiagramChange((d) => ({ ...d, nodes: nextNodes }), false);
            });
          }
        }
        return updatedRf;
      });
    },
    [activeDiagram, commitDiagramChange],
  );

  const onEdgesChange = useCallback(
    (changes: EdgeChangeset<Edge>) => {
      if (!activeDiagram) return;
      setRfEdges((prev) => {
        const updatedRf = changes.applyTo(prev);
        if (updatedRf.length !== activeDiagram.edges.length) {
          const filtered = activeDiagram.edges.filter((e) =>
            updatedRf.some((r) => r.id === e.id),
          );
          queueMicrotask(() => {
            commitDiagramChange((d) => ({ ...d, edges: filtered }), true);
          });
        }
        return updatedRf;
      });
    },
    [activeDiagram, commitDiagramChange],
  );

  const onConnect = useCallback(
    (connection: Connection) => {
      if (!activeDiagram || !connection.source || !connection.target) return;
      const newEdge: DfdEdge = {
        id: `edge-${crypto.randomUUID().slice(0, 8)}`,
        source: connection.source,
        target: connection.target,
        label: 'Data Flow',
        description: '',
        protocol: 'HTTPS',
        dataClassification: 'internal',
        authentication: '',
        encryption: 'TLS 1.3',
        crossesBoundary: false,
      };
      const nextEdges = computeBoundaryCrossings(
        activeDiagram.nodes,
        addEdge(newEdge as unknown as Edge, activeDiagram.edges as unknown as Edge[]) as unknown as DfdEdge[],
      );
      commitDiagramChange((d) => ({ ...d, edges: nextEdges }), true);
    },
    [activeDiagram, commitDiagramChange],
  );

  function addNode(kind: NodeKind, label?: string, pos?: { x: number; y: number }) {
    if (!activeDiagram) return;
    const count = activeDiagram.nodes.length;
    const newNode: DfdNode = {
      id: `node-${crypto.randomUUID().slice(0, 8)}`,
      kind,
      label: label ?? `${kind.replace('_', ' ')} ${count + 1}`,
      description: '',
      position: pos ?? { x: 100 + (count % 4) * 210, y: 100 + Math.floor(count / 4) * 120 },
      size: isBoundaryNode({ kind } as DfdNode) ? { width: 420, height: 280 } : undefined,
      properties: {
        authentication: '',
        encryption: '',
        dataClassification: 'internal',
      },
    };
    commitDiagramChange((d) => ({ ...d, nodes: [...d.nodes, newNode] }), true);
    setSelectedNodeId(newNode.id);
    setSelectedEdgeId(null);
  }

  async function handleAutoLayout() {
    if (!activeDiagram) return;
    const nextNodes = await runElkAutoLayout(activeDiagram.nodes, activeDiagram.edges);
    commitDiagramChange((d) => ({ ...d, nodes: nextNodes }), true);
    window.setTimeout(() => fitView({ padding: 0.15 }), 50);
  }

  function handleGroupIntoBoundary() {
    if (!activeDiagram || !selectedNodeId) return;
    const target = activeDiagram.nodes.find((n) => n.id === selectedNodeId);
    if (!target || isBoundaryNode(target)) return;
    const boundaryId = `boundary-${crypto.randomUUID().slice(0, 8)}`;
    const boundary: DfdNode = {
      id: boundaryId,
      kind: 'trust_boundary',
      label: 'New Trust Boundary',
      description: '',
      position: { x: Math.max(20, target.position.x - 40), y: Math.max(20, target.position.y - 50) },
      size: { width: 380, height: 240 },
      properties: { authentication: '', encryption: '', dataClassification: 'internal' },
    };
    const nextNodes = [
      boundary,
      ...activeDiagram.nodes.map((n) =>
        n.id === target.id
          ? { ...n, parentId: boundaryId, position: { x: 40, y: 50 } }
          : n,
      ),
    ];
    commitDiagramChange((d) => ({ ...d, nodes: nextNodes }), true);
  }

  function handleCopySelected() {
    if (!activeDiagram || !selectedNodeId) return;
    const node = activeDiagram.nodes.find((n) => n.id === selectedNodeId);
    if (node) setClipboardNodes([node]);
  }

  function handlePaste() {
    if (!activeDiagram || clipboardNodes.length === 0) return;
    const copies = clipboardNodes.map((n) => ({
      ...n,
      id: `node-${crypto.randomUUID().slice(0, 8)}`,
      label: `${n.label} (Copy)`,
      position: { x: n.position.x + 30, y: n.position.y + 30 },
    }));
    commitDiagramChange((d) => ({ ...d, nodes: [...d.nodes, ...copies] }), true);
  }

  function removeNode(nodeId: string) {
    if (!activeDiagram) return;
    setHistory((prev) => [...prev.slice(-24), model.diagrams]);
    setFuture([]);
    onUpdateModel(removeNodeFromDiagram(model, activeDiagram.id, nodeId));
    if (selectedNodeId === nodeId) setSelectedNodeId(null);
  }

  function removeEdge(edgeId: string) {
    if (!activeDiagram) return;
    commitDiagramChange(
      (d) => ({
        ...d,
        edges: d.edges.filter((e) => e.id !== edgeId),
      }),
      true,
    );
    if (selectedEdgeId === edgeId) setSelectedEdgeId(null);
  }

  function handleDrillDown(parentNode: DfdNode) {
    const existing = model.diagrams.find((d) => d.parentNodeId === parentNode.id);
    if (existing) {
      setActiveDiagramId(existing.id);
      return;
    }
    const newDiagram: Diagram = {
      id: `diagram-${crypto.randomUUID().slice(0, 8)}`,
      name: `Sub-diagram: ${parentNode.label}`,
      level: 'container',
      parentDiagramId: activeDiagram?.id,
      parentNodeId: parentNode.id,
      nodes: [],
      edges: [],
    };
    onUpdateModel({ ...model, diagrams: [...model.diagrams, newDiagram] });
    setActiveDiagramId(newDiagram.id);
  }

  function exportSvg() {
    if (!activeDiagram) return;
    const content = renderDiagramSvg(activeDiagram, model).replace(/<script[\s\S]*?<\/script>/gi, '');
    const blob = new Blob([content], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${model.metadata.slug}-${activeDiagram.id}.svg`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function exportPng() {
    if (!activeDiagram) return;
    const svgContent = renderDiagramSvg(activeDiagram, model).replace(/<script[\s\S]*?<\/script>/gi, '');
    const svgBlob = new Blob([svgContent], { type: 'image/svg+xml;charset=utf-8' });
    const svgUrl = URL.createObjectURL(svgBlob);
    const img = new Image();
    img.onload = () => {
      const scale = 2;
      const width = Math.max(800, img.naturalWidth || 960);
      const height = Math.max(450, img.naturalHeight || 540);
      const canvas = document.createElement('canvas');
      canvas.width = width * scale;
      canvas.height = height * scale;
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.scale(scale, scale);
        ctx.drawImage(img, 0, 0, width, height);
        canvas.toBlob((pngBlob) => {
          if (!pngBlob) return;
          const pngUrl = URL.createObjectURL(pngBlob);
          const a = document.createElement('a');
          a.href = pngUrl;
          a.download = `${model.metadata.slug}-${activeDiagram.id}.png`;
          a.click();
          URL.revokeObjectURL(pngUrl);
        }, 'image/png');
      }
      URL.revokeObjectURL(svgUrl);
    };
    img.onerror = () => {
      URL.revokeObjectURL(svgUrl);
    };
    img.src = svgUrl;
  }

  async function handleCompareLatestVersion() {
    const prevVersion = versions[1] ?? versions[0];
    if (!prevVersion || !activeDiagram) return;
    const res = await fetch(`/api/models/${model.metadata.id}/versions/${prevVersion.id}`);
    if (!res.ok) return;
    const data = (await res.json()) as { model: ThreatModel };
    const prevDiag = data.model.diagrams.find((d) => d.id === activeDiagram.id);
    setDiffResult(diffDiagrams(prevDiag, activeDiagram));
    setShowDiff(true);
  }

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'z' && !e.shiftKey) {
        e.preventDefault();
        handleUndo();
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'z' && e.shiftKey) {
        e.preventDefault();
        handleRedo();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleUndo, handleRedo]);

  const selectedNode = activeDiagram?.nodes.find((n) => n.id === selectedNodeId);
  const selectedEdge = activeDiagram?.edges.find((e) => e.id === selectedEdgeId);

  const filteredPalette = PALETTE_ITEMS.filter((item) =>
    item.label.toLowerCase().includes(paletteQuery.toLowerCase()),
  );

  return (
    <div className="space-y-3">
      {/* Diagram Tabs & Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-900/80 p-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {model.diagrams.map((diag) => (
            <button
              key={diag.id}
              type="button"
              onClick={() => setActiveDiagramId(diag.id)}
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium ${
                diag.id === activeDiagram?.id
                  ? 'bg-sky-600 text-white'
                  : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
              }`}
            >
              <Layers className="h-3.5 w-3.5" aria-hidden="true" />
              {diag.name}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={handleUndo}
            disabled={history.length === 0}
            title="Undo (Ctrl+Z)"
            className="rounded border border-slate-700 p-1.5 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            <Undo2 className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={handleRedo}
            disabled={future.length === 0}
            title="Redo (Ctrl+Shift+Z)"
            className="rounded border border-slate-700 p-1.5 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            <Redo2 className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => void handleAutoLayout()}
            className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
          >
            <Wand2 className="h-3.5 w-3.5" aria-hidden="true" />
            Auto Layout
          </button>
          <button
            type="button"
            onClick={handleGroupIntoBoundary}
            disabled={!selectedNode || isBoundaryNode(selectedNode)}
            className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            <BoxSelect className="h-3.5 w-3.5" aria-hidden="true" />
            Group Boundary
          </button>
          <button
            type="button"
            onClick={handleCopySelected}
            disabled={!selectedNode}
            title="Copy selected"
            className="rounded border border-slate-700 p-1.5 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            <Copy className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={handlePaste}
            disabled={clipboardNodes.length === 0}
            title="Paste"
            className="rounded border border-slate-700 p-1.5 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            <ClipboardPaste className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => {
              if (selectedNodeId) removeNode(selectedNodeId);
              else if (selectedEdgeId) removeEdge(selectedEdgeId);
            }}
            disabled={!selectedNodeId && !selectedEdgeId}
            title="Remove selected element or flow (Backspace/Delete)"
            aria-label="Remove selected element or flow"
            className="inline-flex items-center gap-1 rounded border border-rose-500/40 px-2 py-1 text-xs text-rose-300 hover:bg-rose-950/40 disabled:opacity-40"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            Remove
          </button>
          <button
            type="button"
            onClick={() => setAttackPathHighlight((v) => !v)}
            className={`inline-flex items-center gap-1 rounded border px-2.5 py-1 text-xs ${
              attackPathHighlight
                ? 'border-rose-500 bg-rose-950/60 text-rose-200'
                : 'border-slate-700 text-slate-200 hover:bg-slate-800'
            }`}
          >
            <Route className="h-3.5 w-3.5" aria-hidden="true" />
            Attack Paths
          </button>
          <button
            type="button"
            onClick={() => setViewMode((m) => (m === 'canvas' ? 'table' : 'canvas'))}
            className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
          >
            {viewMode === 'canvas' ? (
              <>
                <Table2 className="h-3.5 w-3.5" aria-hidden="true" />
                Table View
              </>
            ) : (
              <>
                <Network className="h-3.5 w-3.5" aria-hidden="true" />
                Canvas View
              </>
            )}
          </button>
          <button
            type="button"
            onClick={() => setShowImport(true)}
            className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
          >
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            Import
          </button>
          <button
            type="button"
            onClick={exportSvg}
            className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            SVG
          </button>
          <button
            type="button"
            onClick={exportPng}
            className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            PNG
          </button>
          <button
            type="button"
            onClick={() => void handleCompareLatestVersion()}
            disabled={versions.length === 0}
            className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            <GitCompare className="h-3.5 w-3.5" aria-hidden="true" />
            Diff
          </button>
          <button
            type="button"
            onClick={() => setShowShortcuts(true)}
            title="Keyboard shortcuts"
            className="rounded border border-slate-700 p-1.5 text-slate-200 hover:bg-slate-800"
          >
            <Keyboard className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => void onSaveVersion('Manual snapshot')}
            disabled={saving}
            className="rounded-md bg-sky-600 px-3 py-1 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
          >
            {saving ? 'Saving...' : 'Save Version'}
          </button>
        </div>
      </div>

      {/* Main 3-column Editor Workspace */}
      <div className="grid gap-3 lg:grid-cols-[230px_1fr_300px]">
        {/* Palette */}
        <aside className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-300">
            Component Palette
          </h3>
          <input
            value={paletteQuery}
            onChange={(e) => setPaletteQuery(e.target.value)}
            placeholder="Search components..."
            aria-label="Search component palette"
            className="mt-2 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-white"
          />
          <div className="mt-3 grid max-h-48 grid-cols-2 gap-1.5 overflow-y-auto pr-1 sm:grid-cols-3 lg:max-h-[480px] lg:grid-cols-1">
            {filteredPalette.map((item) => (
              <button
                key={item.kind}
                type="button"
                draggable
                onDragStart={(e) => e.dataTransfer.setData('application/tms-kind', item.kind)}
                onClick={() => addNode(item.kind, item.label)}
                className="flex w-full flex-col rounded-md border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-left hover:border-sky-500/60"
              >
                <span className="text-xs font-medium text-white">{item.label}</span>
                <span className="text-[10px] text-slate-400">{item.group}</span>
              </button>
            ))}
          </div>
        </aside>

        {/* Canvas or Accessible Table View */}
        <div
          ref={wrapperRef}
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            const kind = e.dataTransfer.getData('application/tms-kind') as NodeKind;
            if (kind) {
              const dropPos = screenToFlowPosition({ x: e.clientX, y: e.clientY });
              addNode(kind, undefined, { x: Math.round(dropPos.x), y: Math.round(dropPos.y) });
            }
          }}
          className="relative h-[380px] w-full overflow-hidden rounded-xl border border-slate-800 bg-slate-950 sm:h-[480px] lg:h-[580px]"
        >
          {viewMode === 'canvas' ? (
            <>
              <ReactFlow
                className="h-full w-full"
                nodes={rfNodes}
                edges={rfEdges}
                nodeTypes={nodeTypes}
                edgeTypes={edgeTypes}
                onNodesChange={onNodesChange}
                onEdgesChange={onEdgesChange}
                onConnect={onConnect}
                onNodeDragStart={() => {
                  dragStartDiagramsRef.current = model.diagrams;
                }}
                onNodeDragStop={(_, draggedNode) => {
                  if (!activeDiagram) return;
                  const startSnapshot = dragStartDiagramsRef.current;
                  dragStartDiagramsRef.current = null;

                  const origNode = activeDiagram.nodes.find((n) => n.id === draggedNode.id);
                  if (!origNode) return;

                  let absX = draggedNode.position.x;
                  let absY = draggedNode.position.y;
                  if (origNode.parentId) {
                    const oldParent = activeDiagram.nodes.find((n) => n.id === origNode.parentId);
                    if (oldParent) {
                      absX += oldParent.position.x;
                      absY += oldParent.position.y;
                    }
                  }

                  let nextParentId = origNode.parentId;
                  let nextX = Math.round(draggedNode.position.x);
                  let nextY = Math.round(draggedNode.position.y);

                  if (!isBoundaryNode(origNode)) {
                    const centerX = absX + 84;
                    const centerY = absY + 28;
                    const targetBoundary = activeDiagram.nodes.find((b) => {
                      if (!isBoundaryNode(b) || b.id === origNode.id) return false;
                      const bw = b.size?.width ?? 420;
                      const bh = b.size?.height ?? 280;
                      return (
                        centerX >= b.position.x &&
                        centerX <= b.position.x + bw &&
                        centerY >= b.position.y &&
                        centerY <= b.position.y + bh
                      );
                    });

                    if (targetBoundary) {
                      nextParentId = targetBoundary.id;
                      nextX = Math.round(absX - targetBoundary.position.x);
                      nextY = Math.round(absY - targetBoundary.position.y);
                    } else {
                      nextParentId = undefined;
                      nextX = Math.round(absX);
                      nextY = Math.round(absY);
                    }
                  }

                  if (startSnapshot) {
                    setHistory((prev) => [...prev.slice(-24), startSnapshot]);
                    setFuture([]);
                  }

                  commitDiagramChange((d) => {
                    const nextNodes = d.nodes.map((n) =>
                      n.id === origNode.id
                        ? { ...n, parentId: nextParentId, position: { x: nextX, y: nextY } }
                        : n,
                    );
                    return {
                      ...d,
                      nodes: nextNodes,
                      edges: computeBoundaryCrossings(nextNodes, d.edges),
                    };
                  }, false);
                }}
                onNodeClick={(_, n) => {
                  setSelectedNodeId(n.id);
                  setSelectedEdgeId(null);
                }}
                onEdgeClick={(_, ed) => {
                  setSelectedEdgeId(ed.id);
                  setSelectedNodeId(null);
                }}
                snapToGrid
                snapGrid={[16, 16]}
                deleteKeyCode={['Backspace', 'Delete']}
                fitView
              >
                <Background gap={16} color={theme === 'light' ? '#94a3b8' : '#334155'} />
                <Controls />
                <MiniMap pannable zoomable />
              </ReactFlow>
              {rfNodes.length === 0 && (
                <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                  <div className="rounded-lg border border-slate-700 bg-slate-900/90 px-4 py-3 text-center text-xs text-slate-300 shadow">
                    Click or drag any component from the palette on the left to start building your DFD.
                  </div>
                </div>
              )}
            </>
          ) : (
            <div className="h-full overflow-auto p-4 text-xs text-slate-200">
              <h3 className="mb-2 text-sm font-semibold text-white">
                Accessible Diagram Table View ({activeDiagram?.nodes.length ?? 0} elements,{' '}
                {activeDiagram?.edges.length ?? 0} flows)
              </h3>
              <table className="w-full text-left">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-1.5 pr-3">Label</th>
                    <th className="py-1.5 pr-3">Kind</th>
                    <th className="py-1.5 pr-3">Boundary</th>
                    <th className="py-1.5">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {(activeDiagram?.nodes ?? []).map((n) => (
                    <tr key={n.id} className="border-b border-slate-800/60">
                      <td className="py-1.5 pr-3 font-medium text-white">{n.label}</td>
                      <td className="py-1.5 pr-3">{n.kind}</td>
                      <td className="py-1.5 pr-3">{n.parentId ?? 'None'}</td>
                      <td className="flex gap-3 py-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedNodeId(n.id);
                            setSelectedEdgeId(null);
                          }}
                          className="text-sky-400 hover:underline"
                        >
                          Inspect
                        </button>
                        <button
                          type="button"
                          onClick={() => removeNode(n.id)}
                          className="text-rose-400 hover:underline"
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right Inspector & Linter */}
        <aside className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-3 text-xs">
          {selectedNode ? (
            <div className="space-y-2.5">
              <h3 className="font-semibold text-white">Element Inspector</h3>
              <label className="block">
                <span className="text-slate-400">Label</span>
                <input
                  value={selectedNode.label}
                  onChange={(e) =>
                    commitDiagramChange((d) => ({
                      ...d,
                      nodes: d.nodes.map((n) =>
                        n.id === selectedNode.id ? { ...n, label: e.target.value } : n,
                      ),
                    }))
                  }
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                />
              </label>
              <label className="block">
                <span className="text-slate-400">Description</span>
                <textarea
                  rows={2}
                  value={selectedNode.description ?? ''}
                  onChange={(e) =>
                    commitDiagramChange((d) => ({
                      ...d,
                      nodes: d.nodes.map((n) =>
                        n.id === selectedNode.id ? { ...n, description: e.target.value } : n,
                      ),
                    }))
                  }
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                />
              </label>
              <label className="block">
                <span className="text-slate-400">Authentication</span>
                <input
                  value={selectedNode.properties.authentication}
                  onChange={(e) =>
                    commitDiagramChange((d) => ({
                      ...d,
                      nodes: d.nodes.map((n) =>
                        n.id === selectedNode.id
                          ? {
                              ...n,
                              properties: { ...n.properties, authentication: e.target.value },
                            }
                          : n,
                      ),
                    }))
                  }
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                />
              </label>
              <label className="block">
                <span className="text-slate-400">Encryption</span>
                <input
                  value={selectedNode.properties.encryption}
                  onChange={(e) =>
                    commitDiagramChange((d) => ({
                      ...d,
                      nodes: d.nodes.map((n) =>
                        n.id === selectedNode.id
                          ? {
                              ...n,
                              properties: { ...n.properties, encryption: e.target.value },
                            }
                          : n,
                      ),
                    }))
                  }
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                />
              </label>
              <label className="block">
                <span className="text-slate-400">Data Classification</span>
                <select
                  value={selectedNode.properties.dataClassification}
                  onChange={(e) =>
                    commitDiagramChange((d) => ({
                      ...d,
                      nodes: d.nodes.map((n) =>
                        n.id === selectedNode.id
                          ? {
                              ...n,
                              properties: {
                                ...n.properties,
                                dataClassification: e.target.value,
                              },
                            }
                          : n,
                      ),
                    }))
                  }
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                >
                  <option value="public">Public</option>
                  <option value="internal">Internal</option>
                  <option value="confidential">Confidential</option>
                  <option value="restricted">Restricted</option>
                </select>
              </label>
              <label className="block">
                <span className="text-slate-400">Not-Applicable Reason</span>
                <input
                  value={selectedNode.properties.notApplicableReason ?? ''}
                  placeholder="Optional reason if excluded from threat assessment"
                  onChange={(e) =>
                    commitDiagramChange((d) => ({
                      ...d,
                      nodes: d.nodes.map((n) =>
                        n.id === selectedNode.id
                          ? {
                              ...n,
                              properties: {
                                ...n.properties,
                                notApplicableReason: e.target.value || undefined,
                              },
                            }
                          : n,
                      ),
                    }))
                  }
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                />
              </label>
              {!isBoundaryNode(selectedNode) && (
                <button
                  type="button"
                  onClick={() => handleDrillDown(selectedNode)}
                  className="w-full rounded bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-sky-300 hover:bg-slate-700"
                >
                  Open / Create Sub-Diagram
                </button>
              )}
              <button
                type="button"
                onClick={() => removeNode(selectedNode.id)}
                className="inline-flex w-full items-center justify-center gap-1.5 rounded border border-rose-500/40 px-2.5 py-1.5 text-xs font-semibold text-rose-300 hover:bg-rose-950/40"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                Remove Element
              </button>
            </div>
          ) : selectedEdge ? (
            <div className="space-y-2.5">
              <h3 className="font-semibold text-white">Data Flow Inspector</h3>
              {(
                [
                  ['label', 'Label'],
                  ['protocol', 'Protocol'],
                  ['authentication', 'Authentication'],
                  ['encryption', 'Encryption'],
                ] as const
              ).map(([field, title]) => (
                <label key={field} className="block">
                  <span className="text-slate-400">{title}</span>
                  <input
                    value={selectedEdge[field]}
                    onChange={(e) =>
                      commitDiagramChange((d) => ({
                        ...d,
                        edges: d.edges.map((ed) =>
                          ed.id === selectedEdge.id ? { ...ed, [field]: e.target.value } : ed,
                        ),
                      }))
                    }
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                  />
                </label>
              ))}
              <label className="block">
                <span className="text-slate-400">Data Classification</span>
                <select
                  value={selectedEdge.dataClassification}
                  onChange={(e) =>
                    commitDiagramChange((d) => ({
                      ...d,
                      edges: d.edges.map((ed) =>
                        ed.id === selectedEdge.id
                          ? { ...ed, dataClassification: e.target.value }
                          : ed,
                      ),
                    }))
                  }
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                >
                  <option value="public">Public</option>
                  <option value="internal">Internal</option>
                  <option value="confidential">Confidential</option>
                  <option value="restricted">Restricted</option>
                </select>
              </label>
              <label className="block">
                <span className="text-slate-400">Description</span>
                <textarea
                  rows={2}
                  value={selectedEdge.description ?? ''}
                  onChange={(e) =>
                    commitDiagramChange((d) => ({
                      ...d,
                      edges: d.edges.map((ed) =>
                        ed.id === selectedEdge.id ? { ...ed, description: e.target.value } : ed,
                      ),
                    }))
                  }
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                />
              </label>
              <label className="block">
                <span className="text-slate-400">Not-Applicable Reason</span>
                <input
                  value={selectedEdge.notApplicableReason ?? ''}
                  placeholder="Optional reason if excluded from threat assessment"
                  onChange={(e) =>
                    commitDiagramChange((d) => ({
                      ...d,
                      edges: d.edges.map((ed) =>
                        ed.id === selectedEdge.id
                          ? { ...ed, notApplicableReason: e.target.value || undefined }
                          : ed,
                      ),
                    }))
                  }
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                />
              </label>
              <button
                type="button"
                onClick={() => removeEdge(selectedEdge.id)}
                className="inline-flex w-full items-center justify-center gap-1.5 rounded border border-rose-500/40 px-2.5 py-1.5 text-xs font-semibold text-rose-300 hover:bg-rose-950/40"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                Remove Flow
              </button>
            </div>
          ) : (
            <p className="text-slate-400">Select an element or flow to inspect properties.</p>
          )}

          <div className="border-t border-slate-800 pt-3">
            <h4 className="flex items-center gap-1.5 font-semibold text-white">
              <AlertTriangle className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
              Diagram Linting ({lintFindings.length})
            </h4>
            {lintFindings.length === 0 ? (
              <p className="mt-1.5 text-emerald-300">No lint issues detected.</p>
            ) : (
              <ul className="mt-2 max-h-56 space-y-1.5 overflow-y-auto">
                {lintFindings.map((f) => (
                  <li
                    key={f.id}
                    className="rounded border border-amber-500/30 bg-amber-950/30 p-2 text-[11px] text-amber-100"
                  >
                    <div className="font-semibold">{f.rule}</div>
                    <div>{f.message}</div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </aside>
      </div>

      {/* Import Preview Modal */}
      {showImport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-2xl space-y-4 rounded-xl border border-slate-700 bg-slate-900 p-6">
            <h3 className="text-base font-semibold text-white">Import Architecture Diagram</h3>
            <div className="flex gap-2">
              <select
                value={importFormat}
                onChange={(e) => setImportFormat(e.target.value as ImportFormat)}
                aria-label="Import format"
                className="rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
              >
                <option value="mermaid">Mermaid Flowchart</option>
                <option value="openapi">OpenAPI (JSON)</option>
                <option value="terraform">Terraform (.tf)</option>
                <option value="docker_k8s">Docker Compose / Kubernetes</option>
                <option value="threat_dragon">OWASP Threat Dragon (JSON)</option>
                <option value="otm">Open Threat Model (JSON)</option>
                <option value="cyclonedx">CycloneDX BOM (JSON)</option>
              </select>
            </div>
            <textarea
              rows={8}
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder="Paste source content to preview..."
              className="w-full rounded border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-white"
            />
            {importError && <p className="text-xs text-rose-300">{importError}</p>}
            {importPreview && (
              <div className="rounded border border-sky-500/40 bg-sky-950/30 p-3 text-xs text-sky-100">
                Preview: {importPreview.nodes.length} elements and {importPreview.edges.length} flows detected.
                {importPreview.warnings.length > 0 && (
                  <p className="mt-1 text-amber-200">{importPreview.warnings.join(' ')}</p>
                )}
              </div>
            )}
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setShowImport(false);
                  setImportPreview(null);
                  setImportError('');
                }}
                className="rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  try {
                    setImportError('');
                    setImportPreview(previewDiagramImport(importFormat, importText));
                  } catch (err) {
                    setImportError(err instanceof Error ? err.message : 'Parse error');
                  }
                }}
                className="rounded bg-slate-800 px-3 py-1.5 text-xs font-medium text-white"
              >
                Preview Import
              </button>
              {importPreview && (
                <button
                  type="button"
                  onClick={() => {
                    commitDiagramChange(
                      (d) => ({
                        ...d,
                        nodes: [...d.nodes, ...importPreview.nodes],
                        edges: [...d.edges, ...importPreview.edges],
                      }),
                      true,
                    );
                    setShowImport(false);
                    setImportPreview(null);
                    setImportText('');
                  }}
                  className="rounded bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white"
                >
                  Accept Import
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Version Diff Modal */}
      {showDiff && diffResult && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg space-y-3 rounded-xl border border-slate-700 bg-slate-900 p-6 text-xs text-slate-200">
            <h3 className="text-base font-semibold text-white">Diagram Version Diff</h3>
            <p>Added elements: {diffResult.addedNodes.length}</p>
            <p>Removed elements: {diffResult.removedNodes.length}</p>
            <p>Changed elements: {diffResult.changedNodes.length}</p>
            <p>Added flows: {diffResult.addedEdges.length}</p>
            <p>Removed flows: {diffResult.removedEdges.length}</p>
            <p>Changed flows: {diffResult.changedEdges.length}</p>
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setShowDiff(false)}
                className="rounded bg-sky-600 px-3 py-1.5 font-semibold text-white"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Shortcuts Modal */}
      {showShortcuts && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md space-y-2 rounded-xl border border-slate-700 bg-slate-900 p-6 text-xs text-slate-200">
            <h3 className="text-base font-semibold text-white">Keyboard Shortcuts</h3>
            <p>Ctrl/Cmd + Z: Undo</p>
            <p>Ctrl/Cmd + Shift + Z: Redo</p>
            <p>Backspace / Delete: Remove selected element or flow</p>
            <p>Table View button: Full keyboard-accessible alternative to the canvas</p>
            <div className="flex justify-end pt-2">
              <button
                type="button"
                onClick={() => setShowShortcuts(false)}
                className="rounded bg-sky-600 px-3 py-1.5 font-semibold text-white"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function DiagramEditor(props: DiagramEditorProps) {
  return (
    <ReactFlowProvider>
      <DiagramEditorInner {...props} />
    </ReactFlowProvider>
  );
}
