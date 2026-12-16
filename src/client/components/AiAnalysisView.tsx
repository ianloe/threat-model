import { useEffect, useRef, useState } from 'react';
import { Sparkles, Eye, AlertTriangle, CheckCircle2 } from 'lucide-react';
import type { ControlItem, ThreatModel } from '../../shared/model-schema';
import type { AiAnalysisOutput } from '../../shared/ai-analysis';

interface SavedAnalysis {
  id: string;
  aiModel: string;
  provider: string;
  inputHash: string;
  isStale: boolean;
  createdAt: string;
  acceptedIds: string[];
  result: AiAnalysisOutput & {
    redactedCount?: number;
    verifiedIds?: string[];
    unknownIds?: string[];
  };
}

interface AiRuntimeInfo {
  provider: string;
  aiModel: string;
  gatewayId: string | null;
  loggingDisabled: boolean;
}

interface ServerPreview {
  payloadText: string;
  redactedCount: number;
  inputHash: string;
}

interface AiAnalysisViewProps {
  model: ThreatModel;
  isDirty?: boolean;
  turnstileSiteKey: string;
  onChangeModel: (next: ThreatModel) => void;
}

export function AiAnalysisView({
  model,
  isDirty = false,
  turnstileSiteKey,
  onChangeModel,
}: AiAnalysisViewProps) {
  const [analyses, setAnalyses] = useState<SavedAnalysis[]>([]);
  const [aiConfig, setAiConfig] = useState<AiRuntimeInfo | null>(null);
  const [serverPreview, setServerPreview] = useState<ServerPreview | null>(null);
  const [turnstileToken, setTurnstileToken] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');
  const [showPayload, setShowPayload] = useState(false);

  const widgetContainerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | undefined>(undefined);

  useEffect(() => {
    async function loadData() {
      const [analysesRes, cfgRes, prevRes] = await Promise.all([
        fetch(`/api/ai/analyses/${model.metadata.id}`),
        fetch('/api/ai/config'),
        fetch(`/api/ai/preview/${model.metadata.id}`),
      ]);
      if (analysesRes.ok) {
        const data = (await analysesRes.json()) as { analyses: SavedAnalysis[] };
        setAnalyses(data.analyses);
      }
      if (cfgRes.ok) {
        setAiConfig((await cfgRes.json()) as AiRuntimeInfo);
      }
      if (prevRes.ok) {
        setServerPreview((await prevRes.json()) as ServerPreview);
      }
    }
    void loadData();
  }, [model.metadata.id, isDirty]);

  useEffect(() => {
    const container = widgetContainerRef.current;
    if (!container) return;

    const timer = window.setInterval(() => {
      if (window.turnstile && container) {
        window.clearInterval(timer);
        if (widgetIdRef.current) {
          window.turnstile.remove(widgetIdRef.current);
        }
        widgetIdRef.current = window.turnstile.render(container, {
          sitekey: turnstileSiteKey,
          action: 'ai-analysis',
          callback: (token) => setTurnstileToken(token),
          'expired-callback': () => setTurnstileToken(''),
          'error-callback': () => setTurnstileToken(''),
        });
      }
    }, 150);

    return () => {
      window.clearInterval(timer);
      if (widgetIdRef.current && window.turnstile) {
        window.turnstile.remove(widgetIdRef.current);
        widgetIdRef.current = undefined;
      }
    };
  }, [turnstileSiteKey]);

  async function handleRunAnalysis() {
    if (!turnstileToken || isDirty) return;
    setError('');
    setRunning(true);
    try {
      const res = await fetch('/api/ai/analyse', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          modelId: model.metadata.id,
          turnstileToken,
        }),
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { error?: string };
        setError(err.error ?? 'AI analysis failed.');
        return;
      }
      const created = (await res.json()) as SavedAnalysis;
      setAnalyses((prev) => [created, ...prev]);
    } finally {
      setRunning(false);
      setTurnstileToken('');
      if (widgetIdRef.current && window.turnstile) {
        window.turnstile.reset(widgetIdRef.current);
      }
    }
  }

  async function handleAcceptSuggestion(
    analysisId: string,
    item: AiAnalysisOutput['actionPlan'][number],
  ) {
    const res = await fetch(`/api/ai/analyses/${analysisId}/accept`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ suggestionId: item.id }),
    });
    if (!res.ok) return;

    const newControl: ControlItem = {
      id: `ctrl-ai-${crypto.randomUUID().slice(0, 8)}`,
      threatIds: [],
      title: item.title,
      description: item.recommendation,
      owner: model.metadata.authorName,
      dueDate: '',
      status: 'planned',
      requirementRef: 'AI-SUGGESTION',
      verificationTest: '',
      evidenceRef: `Accepted from AI analysis ${analysisId}`,
    };

    onChangeModel({
      ...model,
      controls: [...model.controls, newControl],
    });
    setAnalyses((prev) =>
      prev.map((a) =>
        a.id === analysisId ? { ...a, acceptedIds: [...a.acceptedIds, item.id] } : a,
      ),
    );
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-white">AI Analysis of Threat Model</h2>
            <p className="mt-1 text-xs text-slate-400">
              Advisory review only. Secrets are redacted on the server before sending, and suggestions never modify the model until you accept them.
            </p>
            {aiConfig && (
              <p className="mt-1.5 text-xs text-slate-300">
                <strong>Provider:</strong> {aiConfig.provider} | <strong>Model:</strong>{' '}
                {aiConfig.aiModel} | <strong>Gateway:</strong>{' '}
                {aiConfig.gatewayId ?? 'Not configured'} | <strong>Prompt Logging:</strong>{' '}
                {aiConfig.loggingDisabled
                  ? 'Disabled per request (collectLog: false)'
                  : 'Provider default logging applies (no gateway)'}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={() => setShowPayload((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
            {showPayload
              ? 'Hide Server Payload'
              : `Preview Server Payload (${serverPreview?.redactedCount ?? 0} secrets redacted)`}
          </button>
        </div>

        {showPayload && serverPreview && (
          <div className="mt-4 space-y-1">
            <p className="text-[11px] text-slate-400">
              Server SHA-256 input hash: {serverPreview.inputHash}
            </p>
            <pre className="max-h-64 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] text-slate-300">
              {serverPreview.payloadText}
            </pre>
          </div>
        )}

        {isDirty && (
          <p
            role="status"
            className="mt-4 rounded border border-amber-500/40 bg-amber-950/30 px-3 py-2 text-xs text-amber-200"
          >
            You have unsaved changes. Save the model before running AI analysis so the server previews and analyses your latest version.
          </p>
        )}

        <div className="mt-4 flex flex-wrap items-center gap-4">
          <div ref={widgetContainerRef} className="min-h-[65px] max-w-full overflow-x-auto" />
          <button
            type="button"
            disabled={running || !turnstileToken || isDirty}
            onClick={() => void handleRunAnalysis()}
            className="inline-flex items-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Sparkles className="h-4 w-4" aria-hidden="true" />
            {running ? 'Analysing...' : 'Generate AI analysis'}
          </button>
        </div>

        {error && (
          <p role="alert" className="mt-3 rounded border border-rose-500/40 bg-rose-950/50 px-3 py-2 text-xs text-rose-200">
            {error}
          </p>
        )}
      </div>

      {analyses.map((a) => (
        <article
          key={a.id}
          className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div>
              <span className="font-semibold text-white">Model: {a.aiModel}</span>
              <span className="ml-3 text-slate-400">Date: {a.createdAt}</span>
              <span className="ml-3 text-slate-500">Hash: {a.inputHash.slice(0, 12)}</span>
            </div>
            {a.isStale && (
              <span className="rounded bg-amber-950 px-2 py-0.5 font-semibold text-amber-200">
                Stale (Model modified since analysis)
              </span>
            )}
          </div>

          {a.result.unknownIds && a.result.unknownIds.length > 0 && (
            <div className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-950/30 p-3 text-amber-100">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              <div>
                <strong>Unverified / Unknown Catalogue IDs Flagged:</strong>{' '}
                {a.result.unknownIds.join(', ')}
              </div>
            </div>
          )}

          <div>
            <h3 className="font-semibold text-white">Executive Summary</h3>
            <p className="mt-1 leading-relaxed text-slate-300">{a.result.summary}</p>
          </div>

          {a.result.actionPlan.length > 0 && (
            <div className="space-y-2">
              <h3 className="font-semibold text-white">Prioritised Action Plan</h3>
              {a.result.actionPlan.map((item) => {
                const accepted = a.acceptedIds.includes(item.id);
                return (
                  <div
                    key={item.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3"
                  >
                    <div>
                      <div className="font-semibold text-white">
                        {item.title} (Effort: {item.effort}, Risk Reduction: {item.riskReduction})
                      </div>
                      <p className="mt-0.5 text-slate-400">{item.recommendation}</p>
                    </div>
                    {accepted ? (
                      <span className="inline-flex items-center gap-1 text-emerald-300">
                        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                        Accepted
                      </span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => void handleAcceptSuggestion(a.id, item)}
                        className="rounded bg-emerald-600 px-3 py-1 font-semibold text-white hover:bg-emerald-500"
                      >
                        Accept into Model
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </article>
      ))}
    </div>
  );
}
