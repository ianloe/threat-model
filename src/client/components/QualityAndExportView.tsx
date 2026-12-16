import { useState } from 'react';
import {
  CheckCircle2,
  XCircle,
  Download,
  FileText,
  Upload,
  Sparkles,
} from 'lucide-react';
import type { ThreatModel } from '../../shared/model-schema';
import { evaluateQualityGate } from '../../shared/quality-gate';
import {
  exportCsv,
  exportCycloneDxTmBom,
  exportMarkdown,
  exportOtm,
} from '../../shared/exporters';
import {
  exportModelJson,
  parseAndMigrateUploadedJson,
  type JsonUploadPreview,
} from '../../shared/json-transfer';

interface QualityAndExportViewProps {
  model: ThreatModel;
  onChange: (next: ThreatModel) => void;
  onSaveStatus: (status: ThreatModel['metadata']['status']) => Promise<void>;
  onImportAsNewModel?: (imported: ThreatModel) => Promise<void>;
}

function downloadTextFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function QualityAndExportView({
  model,
  onChange,
  onSaveStatus,
  onImportAsNewModel,
}: QualityAndExportViewProps) {
  const qg = evaluateQualityGate(model);
  const [workshopMode, setWorkshopMode] = useState(false);
  const [retroNote, setRetroNote] = useState('');
  const [uploadPreview, setUploadPreview] = useState<JsonUploadPreview | null>(null);
  const [uploadError, setUploadError] = useState('');
  const [pdfError, setPdfError] = useState('');
  const [exportingPdf, setExportingPdf] = useState(false);

  async function handlePdfDownload() {
    setPdfError('');
    setExportingPdf(true);
    try {
      const res = await fetch(`/api/models/${model.metadata.id}/export/pdf`, {
        method: 'POST',
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { error?: string };
        setPdfError(err.error ?? 'PDF export failed.');
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${model.metadata.slug}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } finally {
      setExportingPdf(false);
    }
  }

  async function handleJsonUploadFile(file: File | undefined) {
    if (!file) return;
    setUploadError('');
    try {
      const text = await file.text();
      const preview = parseAndMigrateUploadedJson(text);
      setUploadPreview(preview);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Invalid model JSON.');
    }
  }

  return (
    <div className="space-y-6">
      {/* Quality Gate Card */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-white">
              4. Did we do a good enough job? Quality Gate
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Approved status is blocked until all mandatory quality checks pass.
            </p>
          </div>
          <div className="flex items-center gap-3">
            <span
              className={`rounded-full px-3 py-1 text-sm font-bold ${
                qg.passed
                  ? 'bg-emerald-950 text-emerald-300 border border-emerald-500/40'
                  : 'bg-amber-950 text-amber-200 border border-amber-500/40'
              }`}
            >
              Score: {qg.score}/100 ({qg.passed ? 'Ready for Approval' : 'Blocked'})
            </span>
          </div>
        </div>

        <div className="mt-4 grid gap-3 md:grid-cols-2">
          <label className="block text-xs">
            <span className="text-slate-400">Author Name (Self-declared)</span>
            <input
              value={model.metadata.authorName}
              onChange={(e) =>
                onChange({
                  ...model,
                  metadata: { ...model.metadata, authorName: e.target.value },
                })
              }
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
            />
          </label>
          <label className="block text-xs">
            <span className="text-slate-400">Reviewer Name (Must differ from Author)</span>
            <input
              value={model.metadata.reviewerName ?? ''}
              onChange={(e) =>
                onChange({
                  ...model,
                  metadata: { ...model.metadata, reviewerName: e.target.value },
                })
              }
              placeholder="Enter distinct reviewer name"
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
            />
          </label>
        </div>

        <ul className="mt-4 space-y-2">
          {qg.checks.map((chk) => (
            <li
              key={chk.id}
              className="flex items-start gap-2.5 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs"
            >
              {chk.passed ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
              ) : (
                <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
              )}
              <div>
                <div className="font-semibold text-white">{chk.label}</div>
                <div className="text-slate-400">{chk.detail}</div>
              </div>
            </li>
          ))}
        </ul>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!qg.passed}
            onClick={() => void onSaveStatus('approved')}
            className="rounded-md bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Approve Threat Model
          </button>
          <button
            type="button"
            onClick={() => setWorkshopMode((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
            {workshopMode ? 'Hide Facilitator Prompts' : 'Workshop & Retrospective'}
          </button>
        </div>

        {workshopMode && (
          <div className="mt-4 space-y-2 rounded-lg border border-sky-500/30 bg-sky-950/20 p-4 text-xs text-slate-200">
            <h3 className="font-semibold text-white">Facilitator Prompts & Retrospective</h3>
            <ul className="list-disc space-y-1 pl-4 text-slate-300">
              <li>Which trust boundary crossing has the weakest authentication or monitoring?</li>
              <li>What business abuse case could an authorised user perform without triggering an alert?</li>
              <li>Are all verification tests actually runnable in CI or staging?</li>
            </ul>
            <textarea
              rows={2}
              value={retroNote}
              onChange={(e) => setRetroNote(e.target.value)}
              placeholder="Record workshop retrospective notes..."
              className="mt-2 w-full rounded border border-slate-700 bg-slate-950 p-2 text-white"
            />
          </div>
        )}
      </div>

      {/* Exports & Lossless JSON Transfer */}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <h3 className="text-base font-semibold text-white">Exports & Reports</h3>
          <p className="text-xs text-slate-400">
            All exports include attribution and work with or without AI analysis.
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => void handlePdfDownload()}
              disabled={exportingPdf}
              className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
            >
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
              {exportingPdf ? 'Generating A4 PDF...' : 'Download A4 PDF'}
            </button>
            <button
              type="button"
              onClick={() => {
                void (async () => {
                  let hydrated = model;
                  try {
                    const res = await fetch(`/api/models/${model.metadata.id}`);
                    if (res.ok) {
                      const data = (await res.json()) as { model?: ThreatModel };
                      if (data.model) {
                        hydrated = {
                          ...model,
                          aiAnalyses: data.model.aiAnalyses,
                          auditHistory: data.model.auditHistory,
                        };
                      }
                    }
                  } catch {
                    // Fall back to in-memory model if offline
                  }
                  downloadTextFile(
                    `${model.metadata.slug}.json`,
                    exportModelJson(hydrated),
                    'application/json',
                  );
                })();
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              JSON (Lossless)
            </button>
            <button
              type="button"
              onClick={() =>
                downloadTextFile(
                  `${model.metadata.slug}.cdx.json`,
                  JSON.stringify(exportCycloneDxTmBom(model), null, 2),
                  'application/json',
                )
              }
              className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
            >
              CycloneDX 2.0-dev TM-BOM
            </button>
            <button
              type="button"
              onClick={() =>
                downloadTextFile(
                  `${model.metadata.slug}.otm.json`,
                  JSON.stringify(exportOtm(model), null, 2),
                  'application/json',
                )
              }
              className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
            >
              Open Threat Model
            </button>
            <button
              type="button"
              onClick={() =>
                downloadTextFile(`${model.metadata.slug}.csv`, exportCsv(model), 'text/csv')
              }
              className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
            >
              CSV
            </button>
            <button
              type="button"
              onClick={() => {
                void (async () => {
                  let hydrated = model;
                  try {
                    const res = await fetch(`/api/models/${model.metadata.id}`);
                    if (res.ok) {
                      const data = (await res.json()) as { model?: ThreatModel };
                      if (data.model) {
                        hydrated = {
                          ...model,
                          aiAnalyses: data.model.aiAnalyses,
                          auditHistory: data.model.auditHistory,
                        };
                      }
                    }
                  } catch {
                    // Fall back to in-memory model if offline
                  }
                  downloadTextFile(
                    `${model.metadata.slug}.md`,
                    exportMarkdown(hydrated),
                    'text/markdown',
                  );
                })();
              }}
              className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
            >
              Markdown
            </button>
          </div>
          {pdfError && <p className="text-xs text-rose-300">{pdfError}</p>}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <h3 className="text-base font-semibold text-white">Upload Model JSON</h3>
          <p className="text-xs text-slate-400">
            Validates schema, enforces size/depth limits, sanitises text, and previews before replacing.
          </p>
          <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800">
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Select JSON file</span>
            <input
              type="file"
              accept=".json,application/json"
              className="sr-only"
              onChange={(e) => void handleJsonUploadFile(e.target.files?.[0])}
            />
          </label>
          {uploadError && <p className="text-xs text-rose-300">{uploadError}</p>}
          {uploadPreview && (
            <div className="space-y-2 rounded border border-sky-500/40 bg-sky-950/30 p-3 text-xs text-sky-100">
              <p>
                Preview: <strong>{uploadPreview.model.metadata.title}</strong> (
                {uploadPreview.model.threats.length} threats,{' '}
                {uploadPreview.model.diagrams[0]?.nodes.length ?? 0} elements)
              </p>
              {uploadPreview.warnings.length > 0 && (
                <p className="text-amber-200">{uploadPreview.warnings.join(' ')}</p>
              )}
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => {
                    onChange({
                      ...uploadPreview.model,
                      metadata: {
                        ...uploadPreview.model.metadata,
                        id: model.metadata.id,
                      },
                    });
                    setUploadPreview(null);
                  }}
                  className="rounded bg-emerald-600 px-3 py-1 font-semibold text-white"
                >
                  Confirm Replace Current Model
                </button>
                {onImportAsNewModel && (
                  <button
                    type="button"
                    onClick={() => {
                      const imported = uploadPreview.model;
                      setUploadPreview(null);
                      void onImportAsNewModel(imported);
                    }}
                    className="rounded bg-sky-600 px-3 py-1 font-semibold text-white"
                  >
                    Import as New Model
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setUploadPreview(null)}
                  className="rounded border border-slate-700 px-3 py-1 text-slate-200"
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
