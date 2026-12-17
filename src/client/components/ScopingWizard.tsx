import { useState } from 'react';
import { Plus, Trash2, Sparkles, CheckCircle2 } from 'lucide-react';
import {
  recommendMethods,
  type ArchitectureType,
  type MethodId,
  type Scope,
} from '../../shared/model-schema';

interface ScopingWizardProps {
  scope: Scope;
  onChange: (next: Scope) => void;
}

const ARCH_OPTIONS: Array<{ id: ArchitectureType; label: string }> = [
  { id: 'web', label: 'Web Application' },
  { id: 'api', label: 'API / Microservices' },
  { id: 'cloud', label: 'Cloud Infrastructure' },
  { id: 'mobile', label: 'Mobile App' },
  { id: 'ot_iot', label: 'OT / IoT' },
  { id: 'ml', label: 'Machine Learning' },
  { id: 'agentic', label: 'Agentic / Multi-Agent AI' },
];

const METHOD_LABELS: Record<MethodId, string> = {
  STRIDE: 'STRIDE (Technical Elements & Flows)',
  PASTA: 'PASTA (7-Stage Business Risk)',
  LINDDUN: 'LINDDUN (Privacy)',
  ATTACK_TREE: 'Attack Trees & Kill Chains',
  MAESTRO: 'MAESTRO (7-Layer Agentic AI)',
  ABUSE_CASE: 'Abuse & Misuse Cases',
  DREAD: 'DREAD (Subjective, Optional)',
};

export function ScopingWizard({ scope, onChange }: ScopingWizardProps) {
  const [objectiveInput, setObjectiveInput] = useState('');
  const [actorInput, setActorInput] = useState('');
  const [assumptionInput, setAssumptionInput] = useState('');
  const [outOfScopeInput, setOutOfScopeInput] = useState('');
  const [complianceInput, setComplianceInput] = useState('');

  const [assetName, setAssetName] = useState('');
  const [assetClass, setAssetClass] = useState<'public' | 'internal' | 'confidential' | 'restricted'>('confidential');
  const [assetCrit, setAssetCrit] = useState<'low' | 'medium' | 'high' | 'critical'>('high');

  const recommendation = recommendMethods(scope);

  function addListItem(
    field: 'businessObjectives' | 'actors' | 'assumptions' | 'outOfScope' | 'complianceObligations',
    value: string,
    clear: () => void,
  ) {
    const trimmed = value.trim();
    if (!trimmed) return;
    onChange({
      ...scope,
      [field]: [...scope[field], trimmed],
    });
    clear();
  }

  function removeListItem(
    field: 'businessObjectives' | 'actors' | 'assumptions' | 'outOfScope' | 'complianceObligations',
    idx: number,
  ) {
    onChange({
      ...scope,
      [field]: scope[field].filter((_, i) => i !== idx),
    });
  }

  function toggleArch(id: ArchitectureType) {
    const exists = scope.architectureTypes.includes(id);
    const next = exists
      ? scope.architectureTypes.filter((a) => a !== id)
      : [...scope.architectureTypes, id];
    onChange({ ...scope, architectureTypes: next });
  }

  function toggleMethod(id: MethodId) {
    const exists = scope.selectedMethods.includes(id);
    const next = exists
      ? scope.selectedMethods.filter((m) => m !== id)
      : [...scope.selectedMethods, id];
    onChange({
      ...scope,
      selectedMethods: next,
      dreadEnabled: next.includes('DREAD'),
    });
  }

  function applyRecommendedMethods() {
    const rationale = recommendation.reasons
      .map((r) => `${r.method}: ${r.reason}`)
      .join(' | ');
    onChange({
      ...scope,
      selectedMethods: recommendation.recommended,
      methodRationale: rationale,
      dreadEnabled: recommendation.recommended.includes('DREAD'),
    });
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h2 className="text-lg font-semibold text-white">
          1. What are we working on? System Profile & Scope
        </h2>
        <p className="mt-1 text-sm text-slate-400">
          Capture business context, critical assets, actors, assumptions, exclusions, and compliance obligations.
        </p>

        <div className="mt-5 grid gap-6 md:grid-cols-2">
          <div>
            <label className="block text-sm font-medium text-slate-200">Architecture Types</label>
            <div className="mt-2 flex flex-wrap gap-2">
              {ARCH_OPTIONS.map((arch) => {
                const active = scope.architectureTypes.includes(arch.id);
                return (
                  <button
                    key={arch.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => toggleArch(arch.id)}
                    className={`rounded-md border px-3 py-1.5 text-xs font-medium transition ${
                      active
                        ? 'border-sky-500 bg-sky-600/20 text-sky-200'
                        : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-slate-600'
                    }`}
                  >
                    {arch.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label htmlFor="compliance-input" className="block text-sm font-medium text-slate-200">
              Compliance Obligations (e.g. PDPA, MAS TRM, CCoP 2.0, ASVS 5.0.0)
            </label>
            <div className="mt-2 flex gap-2">
              <input
                id="compliance-input"
                value={complianceInput}
                onChange={(e) => setComplianceInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    addListItem('complianceObligations', complianceInput, () => setComplianceInput(''));
                  }
                }}
                placeholder="Add compliance obligation"
                className="flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
              />
              <button
                type="button"
                onClick={() =>
                  addListItem('complianceObligations', complianceInput, () => setComplianceInput(''))
                }
                className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                Add
              </button>
            </div>
            <ul className="mt-2 flex flex-wrap gap-1.5">
              {scope.complianceObligations.map((item, idx) => (
                <li
                  key={`${item}-${idx}`}
                  className="inline-flex items-center gap-1.5 rounded bg-slate-800 px-2.5 py-1 text-xs text-slate-200"
                >
                  {item}
                  <button
                    type="button"
                    aria-label={`Remove ${item}`}
                    onClick={() => removeListItem('complianceObligations', idx)}
                    className="text-slate-400 hover:text-rose-300"
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div className="mt-6 border-t border-slate-800 pt-5">
          <h3 className="text-sm font-semibold text-white">Key Assets & Data Classification</h3>
          <div className="mt-2 flex flex-wrap gap-2">
            <input
              value={assetName}
              onChange={(e) => setAssetName(e.target.value)}
              placeholder="Asset name (e.g. Customer PII Database)"
              aria-label="Asset name"
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white sm:min-w-[220px] sm:flex-1"
            />
            <select
              aria-label="Asset classification"
              value={assetClass}
              onChange={(e) => setAssetClass(e.target.value as typeof assetClass)}
              className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-white"
            >
              <option value="public">Public</option>
              <option value="internal">Internal</option>
              <option value="confidential">Confidential</option>
              <option value="restricted">Restricted</option>
            </select>
            <select
              aria-label="Asset criticality"
              value={assetCrit}
              onChange={(e) => setAssetCrit(e.target.value as typeof assetCrit)}
              className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-white"
            >
              <option value="low">Low criticality</option>
              <option value="medium">Medium criticality</option>
              <option value="high">High criticality</option>
              <option value="critical">Critical</option>
            </select>
            <button
              type="button"
              onClick={() => {
                if (!assetName.trim()) return;
                onChange({
                  ...scope,
                  assets: [
                    ...scope.assets,
                    {
                      id: `asset-${crypto.randomUUID().slice(0, 8)}`,
                      name: assetName.trim(),
                      classification: assetClass,
                      criticality: assetCrit,
                      description: '',
                    },
                  ],
                });
                setAssetName('');
              }}
              className="inline-flex items-center gap-1 rounded-md bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              Add Asset
            </button>
          </div>
          {scope.assets.length > 0 && (
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs text-slate-300">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-1.5 pr-4">Asset</th>
                    <th className="py-1.5 pr-4">Classification</th>
                    <th className="py-1.5 pr-4">Criticality</th>
                    <th className="py-1.5">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {scope.assets.map((asset) => (
                    <tr key={asset.id} className="border-b border-slate-800/60">
                      <td className="py-1.5 pr-4 font-medium text-white">{asset.name}</td>
                      <td className="py-1.5 pr-4 uppercase">{asset.classification}</td>
                      <td className="py-1.5 pr-4 uppercase">{asset.criticality}</td>
                      <td className="py-1.5">
                        <button
                          type="button"
                          onClick={() =>
                            onChange({
                              ...scope,
                              assets: scope.assets.filter((a) => a.id !== asset.id),
                            })
                          }
                          className="text-rose-400 hover:text-rose-300"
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

        <div className="mt-6 grid gap-4 md:grid-cols-2">
          {(
            [
              ['businessObjectives', 'Business Objectives', objectiveInput, setObjectiveInput],
              ['actors', 'Actors & Threat Agents', actorInput, setActorInput],
              ['assumptions', 'Assumptions', assumptionInput, setAssumptionInput],
              ['outOfScope', 'Out of Scope / Exclusions', outOfScopeInput, setOutOfScopeInput],
            ] as const
          ).map(([field, label, val, setter]) => (
            <div key={field} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-300">
                {label}
              </label>
              <div className="mt-2 flex gap-2">
                <input
                  value={val}
                  onChange={(e) => setter(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addListItem(field, val, () => setter(''));
                    }
                  }}
                  placeholder={`Add ${label.toLowerCase()}`}
                  className="flex-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-white"
                />
                <button
                  type="button"
                  onClick={() => addListItem(field, val, () => setter(''))}
                  className="rounded bg-slate-800 px-2.5 py-1 text-xs text-white hover:bg-slate-700"
                >
                  Add
                </button>
              </div>
              <ul className="mt-2 space-y-1">
                {scope[field].map((item, idx) => (
                  <li key={`${field}-${idx}`} className="flex items-center justify-between text-xs text-slate-300">
                    <span>{item}</span>
                    <button
                      type="button"
                      aria-label={`Remove ${item}`}
                      onClick={() => removeListItem(field, idx)}
                      className="text-slate-500 hover:text-rose-300"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-white">Method Selector (Combinable)</h2>
            <p className="mt-1 text-xs text-slate-400">
              Recommended combination is derived from your architecture profile, asset criticality, and compliance obligations.
            </p>
          </div>
          <button
            type="button"
            onClick={applyRecommendedMethods}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
            Apply Recommended Methods
          </button>
        </div>

        <div className="mt-4 grid gap-2 md:grid-cols-2">
          {(Object.keys(METHOD_LABELS) as MethodId[]).map((methodId) => {
            const selected = scope.selectedMethods.includes(methodId);
            const recReason = recommendation.reasons.find((r) => r.method === methodId);
            return (
              <label
                key={methodId}
                className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-xs ${
                  selected
                    ? 'border-sky-500/60 bg-sky-950/30 text-white'
                    : 'border-slate-800 bg-slate-950/60 text-slate-300'
                }`}
              >
                <input
                  type="checkbox"
                  checked={selected}
                  onChange={() => toggleMethod(methodId)}
                  className="mt-0.5"
                />
                <div className="space-y-1">
                  <div className="flex items-center gap-2 font-semibold">
                    <span>{METHOD_LABELS[methodId]}</span>
                    {recReason && (
                      <span className="inline-flex items-center gap-1 rounded bg-emerald-950 px-1.5 py-0.5 text-[10px] text-emerald-300">
                        <CheckCircle2 className="h-2.5 w-2.5" aria-hidden="true" />
                        Recommended
                      </span>
                    )}
                  </div>
                  {recReason && <p className="text-[11px] text-slate-400">{recReason.reason}</p>}
                </div>
              </label>
            );
          })}
        </div>
      </div>
    </div>
  );
}
