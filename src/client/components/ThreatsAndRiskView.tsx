import { useState } from 'react';
import { Play, Plus, ShieldAlert, CheckCircle2, Link2 } from 'lucide-react';
import type { ControlItem, ThreatModel, ThreatScenario } from '../../shared/model-schema';
import { runDeterministicRulesEngine } from '../../shared/rules-engine';
import {
  buildTraceabilityMatrix,
  computeMatrixRiskLevel,
  isAcceptanceExpired,
} from '../../shared/risk-and-treatment';

interface ThreatsAndRiskViewProps {
  model: ThreatModel;
  onChange: (next: ThreatModel) => void;
}

export function ThreatsAndRiskView({ model, onChange }: ThreatsAndRiskViewProps) {
  const [subTab, setSubTab] = useState<'register' | 'traceability'>('register');
  const [selectedThreatId, setSelectedThreatId] = useState<string | null>(
    model.threats[0]?.id ?? null,
  );
  const [engineSummary, setEngineSummary] = useState('');

  const [newControlTitle, setNewControlTitle] = useState('');
  const [newControlOwner, setNewControlOwner] = useState('');
  const [newControlDue, setNewControlDue] = useState('');
  const [newControlTest, setNewControlTest] = useState('');

  const selectedThreat = model.threats.find((t) => t.id === selectedThreatId) ?? null;
  const traceabilityRows = buildTraceabilityMatrix(model);

  function handleRunEngine() {
    const res = runDeterministicRulesEngine(model);
    onChange({
      ...model,
      threats: res.threats,
    });
    setEngineSummary(
      `Rules engine complete: ${res.addedCount} new threats added, ${res.deduplicatedCount} deduplicated.`,
    );
    if (!selectedThreatId && res.threats[0]) {
      setSelectedThreatId(res.threats[0].id);
    }
  }

  function handleAddManualAbuseCase() {
    const threat: ThreatScenario = {
      id: `thr-${crypto.randomUUID().slice(0, 8)}`,
      title: 'Business Abuse Case: Unauthorised Workflow Bypass',
      method: 'ABUSE_CASE',
      contributingMethods: ['ABUSE_CASE'],
      ruleId: 'MANUAL-ABUSE-CASE',
      references: [],
      scenario: {
        actor: 'Authenticated malicious user',
        precondition: 'Business state transition lacks server-side invariant check',
        action: 'Skips mandatory verification step via direct API call',
        target: 'Core Business Workflow',
        impact: 'Financial or compliance breach',
      },
      linkedNodeIds: [],
      linkedEdgeIds: [],
      linkedAssetIds: [],
      severity: 'high',
      inherentRisk: { likelihood: 3, impact: 4, level: 'high' },
      residualRisk: { likelihood: 3, impact: 4, level: 'high' },
      targetRisk: { likelihood: 1, impact: 2, level: 'low' },
      treatment: { decision: 'mitigate' },
      status: 'open',
    };
    onChange({ ...model, threats: [...model.threats, threat] });
    setSelectedThreatId(threat.id);
  }

  function updateThreat(updated: ThreatScenario) {
    onChange({
      ...model,
      threats: model.threats.map((t) => (t.id === updated.id ? updated : t)),
    });
  }

  function handleAddControl(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedThreat || !newControlTitle.trim()) return;
    const ctrl: ControlItem = {
      id: `ctrl-${crypto.randomUUID().slice(0, 8)}`,
      threatIds: [selectedThreat.id],
      title: newControlTitle.trim(),
      description: '',
      owner: newControlOwner.trim(),
      dueDate: newControlDue.trim(),
      status: 'planned',
      requirementRef: selectedThreat.references[0]?.id ?? '',
      verificationTest: newControlTest.trim(),
      evidenceRef: '',
    };
    onChange({
      ...model,
      controls: [...model.controls, ctrl],
    });
    setNewControlTitle('');
    setNewControlOwner('');
    setNewControlDue('');
    setNewControlTest('');
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/80 p-4">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setSubTab('register')}
            className={`rounded-md px-3 py-1.5 text-xs font-semibold ${
              subTab === 'register'
                ? 'bg-sky-600 text-white'
                : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            Threat Register & Treatments ({model.threats.length})
          </button>
          <button
            type="button"
            onClick={() => setSubTab('traceability')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold ${
              subTab === 'traceability'
                ? 'bg-sky-600 text-white'
                : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
            Traceability Matrix
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleAddManualAbuseCase}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            Add Abuse Case
          </button>
          <button
            type="button"
            onClick={handleRunEngine}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            Run Rules Engine
          </button>
        </div>
      </div>

      {engineSummary && (
        <p role="status" className="rounded-lg border border-emerald-500/40 bg-emerald-950/30 px-4 py-2 text-xs text-emerald-200">
          {engineSummary}
        </p>
      )}

      {subTab === 'register' ? (
        <div className="grid gap-4 lg:grid-cols-[360px_1fr]">
          <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/70 p-3">
            {model.threats.length === 0 ? (
              <p className="p-4 text-center text-xs text-slate-400">
                No threats yet. Run the deterministic rules engine or add a business abuse case.
              </p>
            ) : (
              model.threats.map((t) => {
                const expired = isAcceptanceExpired(t);
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setSelectedThreatId(t.id)}
                    className={`w-full rounded-lg border p-3 text-left text-xs transition ${
                      t.id === selectedThreatId
                        ? 'border-sky-500 bg-sky-950/30 text-white'
                        : 'border-slate-800 bg-slate-950/60 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-semibold">{t.title}</span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase">
                        {t.severity}
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap gap-1.5 text-[10px] text-slate-400">
                      <span>{t.ruleId}</span>
                      <span>| {t.contributingMethods.join(', ') || t.method}</span>
                      <span>| {t.treatment.decision}</span>
                      {expired && <span className="text-rose-400">| Acceptance Expired</span>}
                    </div>
                  </button>
                );
              })
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-xs">
            {selectedThreat ? (
              <div className="space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <h3 className="text-base font-semibold text-white">{selectedThreat.title}</h3>
                    <p className="text-slate-400">
                      Rule: {selectedThreat.ruleId} | Methods:{' '}
                      {selectedThreat.contributingMethods.join(', ') || selectedThreat.method}
                    </p>
                  </div>
                  <select
                    aria-label="Threat status"
                    value={selectedThreat.status}
                    onChange={(e) =>
                      updateThreat({
                        ...selectedThreat,
                        status: e.target.value as ThreatScenario['status'],
                      })
                    }
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-white"
                  >
                    <option value="open">Open</option>
                    <option value="in_progress">In Progress</option>
                    <option value="verified">Verified</option>
                    <option value="accepted">Accepted</option>
                    <option value="not_applicable">Not Applicable</option>
                  </select>
                </div>

                <div className="grid gap-3 md:grid-cols-2">
                  {(
                    [
                      ['actor', 'Actor'],
                      ['precondition', 'Precondition'],
                      ['action', 'Action'],
                      ['target', 'Target'],
                      ['impact', 'Impact'],
                    ] as const
                  ).map(([field, label]) => (
                    <label key={field} className="block">
                      <span className="text-slate-400">{label}</span>
                      <input
                        value={selectedThreat.scenario[field]}
                        onChange={(e) =>
                          updateThreat({
                            ...selectedThreat,
                            scenario: { ...selectedThreat.scenario, [field]: e.target.value },
                          })
                        }
                        className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                      />
                    </label>
                  ))}
                </div>

                <div className="grid gap-4 border-t border-slate-800 pt-4 md:grid-cols-2">
                  <div>
                    <h4 className="font-semibold text-white">Inherent & Residual Risk (1 to 5)</h4>
                    <div className="mt-2 flex items-center gap-2">
                      <label className="flex items-center gap-1">
                        <span className="text-slate-400">Likelihood</span>
                        <input
                          type="number"
                          min={1}
                          max={5}
                          value={selectedThreat.residualRisk?.likelihood ?? 3}
                          onChange={(e) => {
                            const likelihood = Number(e.target.value);
                            const impact = selectedThreat.residualRisk?.impact ?? 3;
                            const level = computeMatrixRiskLevel(likelihood, impact);
                            updateThreat({
                              ...selectedThreat,
                              severity: level,
                              residualRisk: { likelihood, impact, level },
                            });
                          }}
                          className="w-14 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                        />
                      </label>
                      <label className="flex items-center gap-1">
                        <span className="text-slate-400">Impact</span>
                        <input
                          type="number"
                          min={1}
                          max={5}
                          value={selectedThreat.residualRisk?.impact ?? 3}
                          onChange={(e) => {
                            const impact = Number(e.target.value);
                            const likelihood = selectedThreat.residualRisk?.likelihood ?? 3;
                            const level = computeMatrixRiskLevel(likelihood, impact);
                            updateThreat({
                              ...selectedThreat,
                              severity: level,
                              residualRisk: { likelihood, impact, level },
                            });
                          }}
                          className="w-14 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                        />
                      </label>
                      <span className="rounded bg-slate-800 px-2 py-1 uppercase text-white">
                        {selectedThreat.residualRisk?.level ?? selectedThreat.severity}
                      </span>
                    </div>
                  </div>

                  <div>
                    <h4 className="font-semibold text-white">Treatment Decision</h4>
                    <select
                      aria-label="Treatment decision"
                      value={selectedThreat.treatment.decision}
                      onChange={(e) =>
                        updateThreat({
                          ...selectedThreat,
                          treatment: {
                            ...selectedThreat.treatment,
                            decision: e.target.value as ThreatScenario['treatment']['decision'],
                          },
                        })
                      }
                      className="mt-2 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                    >
                      <option value="mitigate">Mitigate</option>
                      <option value="avoid">Avoid</option>
                      <option value="transfer">Transfer</option>
                      <option value="accept">Accept (Requires Approver, Rationale, Expiry)</option>
                    </select>
                  </div>
                </div>

                {selectedThreat.treatment.decision === 'accept' && (
                  <div className="space-y-2 rounded-lg border border-amber-500/40 bg-amber-950/20 p-3">
                    <div className="grid gap-3 md:grid-cols-3">
                      <input
                        placeholder="Approver name (must differ from author)"
                        value={selectedThreat.treatment.acceptance?.approverName ?? ''}
                        onChange={(e) =>
                          updateThreat({
                            ...selectedThreat,
                            treatment: {
                              decision: 'accept',
                              acceptance: {
                                approverName: e.target.value,
                                rationale: selectedThreat.treatment.acceptance?.rationale ?? '',
                                expiresAt: selectedThreat.treatment.acceptance?.expiresAt ?? '',
                              },
                            },
                          })
                        }
                        className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                      />
                      <input
                        placeholder="Acceptance rationale"
                      value={selectedThreat.treatment.acceptance?.rationale ?? ''}
                      onChange={(e) =>
                        updateThreat({
                          ...selectedThreat,
                          treatment: {
                            decision: 'accept',
                            acceptance: {
                              approverName: selectedThreat.treatment.acceptance?.approverName ?? '',
                              rationale: e.target.value,
                              expiresAt: selectedThreat.treatment.acceptance?.expiresAt ?? '',
                            },
                          },
                        })
                      }
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                    />
                    <input
                      type="date"
                      aria-label="Acceptance expiry date"
                      value={selectedThreat.treatment.acceptance?.expiresAt ?? ''}
                      onChange={(e) =>
                        updateThreat({
                          ...selectedThreat,
                          treatment: {
                            decision: 'accept',
                            acceptance: {
                              approverName: selectedThreat.treatment.acceptance?.approverName ?? '',
                              rationale: selectedThreat.treatment.acceptance?.rationale ?? '',
                              expiresAt: e.target.value,
                            },
                          },
                        })
                      }
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                    />
                    </div>
                    {(selectedThreat.treatment.acceptance?.approverName ?? '').trim().toLowerCase() ===
                      model.metadata.authorName.trim().toLowerCase() && (
                      <p className="text-xs text-rose-300">
                        Approver must be a different person from the model author ({model.metadata.authorName}).
                      </p>
                    )}
                  </div>
                )}

                <div className="border-t border-slate-800 pt-4">
                  <h4 className="font-semibold text-white">Linked Controls & Verification Tests</h4>
                  <form onSubmit={handleAddControl} className="mt-2 grid gap-2 md:grid-cols-4">
                    <input
                      placeholder="Control title"
                      value={newControlTitle}
                      onChange={(e) => setNewControlTitle(e.target.value)}
                      className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                    />
                    <input
                      placeholder="Owner"
                      value={newControlOwner}
                      onChange={(e) => setNewControlOwner(e.target.value)}
                      className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                    />
                    <input
                      type="date"
                      aria-label="Control due date"
                      value={newControlDue}
                      onChange={(e) => setNewControlDue(e.target.value)}
                      className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                    />
                    <input
                      placeholder="Verification test"
                      value={newControlTest}
                      onChange={(e) => setNewControlTest(e.target.value)}
                      className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                    />
                    <button
                      type="submit"
                      className="md:col-span-4 rounded bg-sky-600 px-3 py-1.5 font-semibold text-white hover:bg-sky-500"
                    >
                      Add Control
                    </button>
                  </form>
                  <ul className="mt-3 space-y-2">
                    {model.controls
                      .filter((c) => c.threatIds.includes(selectedThreat.id))
                      .map((c) => (
                        <li
                          key={c.id}
                          className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 p-2.5"
                        >
                          <div>
                            <div className="font-semibold text-white">{c.title}</div>
                            <div className="text-slate-400">
                              Owner: {c.owner || 'Unassigned'} | Due: {c.dueDate || 'TBD'} | Test:{' '}
                              {c.verificationTest || 'Missing'}
                            </div>
                          </div>
                          <span className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-0.5 uppercase">
                            <CheckCircle2 className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                            {c.status}
                          </span>
                        </li>
                      ))}
                  </ul>
                </div>
              </div>
            ) : (
              <div className="flex flex-col items-center justify-center py-12 text-slate-400">
                <ShieldAlert className="mb-2 h-6 w-6" aria-hidden="true" />
                <p>Select a threat from the register to edit scenario, risk, and controls.</p>
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <table className="w-full text-left text-xs text-slate-200">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3">Threat</th>
                <th className="py-2 pr-3">Methods</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Elements / Assets</th>
                <th className="py-2 pr-3">Controls</th>
                <th className="py-2">Test Verified</th>
              </tr>
            </thead>
            <tbody>
              {traceabilityRows.map((row) => (
                <tr key={row.threatId} className="border-b border-slate-800/60">
                  <td className="py-2 pr-3 font-medium text-white">{row.threatTitle}</td>
                  <td className="py-2 pr-3">{row.method}</td>
                  <td className="py-2 pr-3 uppercase">{row.severity}</td>
                  <td className="py-2 pr-3">{[...row.elements, ...row.assets].join(', ') || 'None'}</td>
                  <td className="py-2 pr-3">{row.controls.map((c) => c.title).join(', ') || 'None'}</td>
                  <td className="py-2">{row.hasVerificationTest ? 'Yes' : 'No'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
