import { memo } from 'react';
import {
  Handle,
  Position,
  NodeResizer,
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  type EdgeProps,
  type NodeProps,
} from '@xyflow/react';
import {
  Cpu,
  Database,
  User,
  Cloud,
  KeyRound,
  Brain,
  Bot,
  Wrench,
  Server,
  HardDrive,
  Sparkles,
  ShieldAlert,
} from 'lucide-react';
import type { NodeKind } from '../../shared/model-schema';

export interface DfdNodeData extends Record<string, unknown> {
  label: string;
  kind: NodeKind;
  threatCount: number;
  maxSeverity?: 'low' | 'medium' | 'high' | 'critical';
  highlighted?: boolean;
  onBadgeClick?: (nodeId: string) => void;
}

export interface DfdEdgeData extends Record<string, unknown> {
  label: string;
  protocol: string;
  authentication: string;
  encryption: string;
  crossesBoundary: boolean;
  highlighted?: boolean;
}

function getNodeIcon(kind: NodeKind) {
  switch (kind) {
    case 'process':
      return Cpu;
    case 'datastore':
      return Database;
    case 'external_entity':
      return User;
    case 'cloud_service':
      return Cloud;
    case 'identity':
      return KeyRound;
    case 'llm':
      return Brain;
    case 'agent':
      return Bot;
    case 'tool':
      return Wrench;
    case 'mcp_server':
      return Server;
    case 'memory':
      return HardDrive;
    case 'vector_store':
      return Sparkles;
    default:
      return Cpu;
  }
}

function getNodeStyle(kind: NodeKind): string {
  switch (kind) {
    case 'external_entity':
      return 'rounded-none border-2 border-double border-amber-400/80 bg-slate-900';
    case 'datastore':
      return 'rounded-md border-y-4 border-x border-emerald-400/80 bg-slate-900';
    case 'llm':
    case 'agent':
    case 'mcp_server':
    case 'vector_store':
    case 'memory':
    case 'tool':
      return 'rounded-xl border-2 border-violet-400/80 bg-slate-900';
    default:
      return 'rounded-xl border-2 border-sky-400/80 bg-slate-900';
  }
}

export const DfdElementNode = memo(({ id, data, selected }: NodeProps) => {
  const nodeData = data as DfdNodeData;
  const Icon = getNodeIcon(nodeData.kind);
  const styleClass = getNodeStyle(nodeData.kind);

  return (
    <div
      className={`relative min-w-[170px] max-w-[230px] px-3 py-2.5 text-slate-100 shadow-md transition ${styleClass} ${
        selected ? 'ring-2 ring-white' : ''
      } ${nodeData.highlighted ? 'ring-2 ring-rose-500 shadow-rose-500/30' : ''}`}
    >
      <Handle type="target" position={Position.Left} className="!h-2.5 !w-2.5 !bg-sky-400" />
      <Handle type="target" position={Position.Top} className="!h-2.5 !w-2.5 !bg-sky-400" />
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2">
          <Icon className="h-4 w-4 shrink-0 text-sky-300" aria-hidden="true" />
          <div>
            <div className="text-xs font-semibold leading-tight text-white">{nodeData.label}</div>
            <div className="text-[10px] uppercase tracking-wider text-slate-400">
              {nodeData.kind.replace('_', ' ')}
            </div>
          </div>
        </div>
        {nodeData.threatCount > 0 && (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              nodeData.onBadgeClick?.(id);
            }}
            aria-label={`${nodeData.threatCount} threats on ${nodeData.label}`}
            className="inline-flex items-center gap-1 rounded-full bg-rose-600 px-1.5 py-0.5 text-[10px] font-bold text-white"
          >
            <ShieldAlert className="h-2.5 w-2.5" aria-hidden="true" />
            {nodeData.threatCount}
          </button>
        )}
      </div>
      <Handle type="source" position={Position.Right} className="!h-2.5 !w-2.5 !bg-sky-400" />
      <Handle type="source" position={Position.Bottom} className="!h-2.5 !w-2.5 !bg-sky-400" />
    </div>
  );
});

export const TrustBoundaryNode = memo(({ data, selected }: NodeProps) => {
  const nodeData = data as DfdNodeData;
  const isZone = nodeData.kind === 'zone';
  return (
    <div
      className={`h-full w-full rounded-xl border-2 border-dashed p-2 ${
        isZone
          ? 'border-indigo-400/70 bg-indigo-950/15'
          : 'border-rose-400/75 bg-rose-950/15'
      } ${selected ? 'ring-2 ring-white/80' : ''}`}
    >
      <NodeResizer
        minWidth={240}
        minHeight={160}
        isVisible={selected}
        lineClassName="!border-sky-400"
        handleClassName="!h-2.5 !w-2.5 !bg-sky-400"
      />
      <div className="inline-flex items-center gap-1.5 rounded bg-slate-900/90 px-2 py-0.5 text-xs font-semibold text-slate-200">
        <span>{isZone ? 'Zone:' : 'Trust Boundary:'}</span>
        <span>{nodeData.label}</span>
      </div>
    </div>
  );
});

export const DfdFlowEdge = memo(
  ({
    id,
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
    data,
    selected,
  }: EdgeProps) => {
    const edgeData = (data ?? {}) as Partial<DfdEdgeData>;
    const [edgePath, labelX, labelY] = getBezierPath({
      sourceX,
      sourceY,
      sourcePosition,
      targetX,
      targetY,
      targetPosition,
    });

    const crosses = Boolean(edgeData.crossesBoundary);
    const stroke = edgeData.highlighted
      ? '#f43f5e'
      : crosses
        ? '#f59e0b'
        : selected
          ? '#38bdf8'
          : '#94a3b8';

    return (
      <>
        <BaseEdge
          id={id}
          path={edgePath}
          style={{
            stroke,
            strokeWidth: selected || edgeData.highlighted ? 2.5 : 1.75,
            strokeDasharray: crosses ? '6 3' : undefined,
          }}
        />
        <EdgeLabelRenderer>
          <div
            style={{
              position: 'absolute',
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: 'all',
            }}
            className={`rounded border px-1.5 py-0.5 text-[10px] shadow ${
              crosses
                ? 'border-amber-500/70 bg-amber-950/90 text-amber-100'
                : 'border-slate-700 bg-slate-900/90 text-slate-200'
            }`}
          >
            <div className="font-semibold">
              {crosses ? '[Boundary] ' : ''}
              {edgeData.label || 'Flow'}
            </div>
            <div className="text-[9px] text-slate-300">
              {edgeData.protocol || 'HTTPS'}
              {edgeData.authentication ? ` | ${edgeData.authentication}` : ' | No auth'}
            </div>
          </div>
        </EdgeLabelRenderer>
      </>
    );
  },
);
