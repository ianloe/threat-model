import { useEffect, useRef, useState } from 'react';
import { ShieldCheck, Layers, Info, LogOut, Database, Plus, Sun, Moon, BookOpen, Trash2 } from 'lucide-react';
import type { ThreatModel } from '../shared/model-schema';
import { ScopingWizard } from './components/ScopingWizard';
import { DiagramEditor } from './components/DiagramEditor';
import { ThreatsAndRiskView } from './components/ThreatsAndRiskView';
import { QualityAndExportView } from './components/QualityAndExportView';
import { AiAnalysisView } from './components/AiAnalysisView';
import { UserManualView } from './components/UserManualView';

declare global {
  interface Window {
    turnstile?: {
      render: (
        container: HTMLElement,
        options: {
          sitekey: string;
          action?: string;
          callback: (token: string) => void;
          'expired-callback'?: () => void;
          'error-callback'?: () => void;
        },
      ) => string;
      reset: (widgetId?: string) => void;
      remove: (widgetId?: string) => void;
    };
  }
}

type ViewTab = 'models' | 'packs' | 'manual' | 'about';

interface PackSummary {
  id: string;
  name: string;
  category: string;
  version: string;
  licence: string;
  paywalled: boolean;
  entries: Array<{ id: string; code: string; title: string; verified: boolean }>;
}

interface ModelRow {
  id: string;
  title: string;
  status: string;
  authorName: string;
  qualityScore: number;
  updatedAt: string;
}

const ATTRIBUTION = 'Created by Ian Loe, Tactics Solutions';

export function App() {
  const [authenticated, setAuthenticated] = useState<boolean | null>(null);
  const [siteKey, setSiteKey] = useState<string>('1x00000000000000000000AA');
  const [password, setPassword] = useState('');
  const [turnstileToken, setTurnstileToken] = useState('');
  const [loginError, setLoginError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [activeTab, setActiveTab] = useState<ViewTab>('models');
  const [packs, setPacks] = useState<PackSummary[]>([]);
  const [models, setModels] = useState<ModelRow[]>([]);
  const [newModelTitle, setNewModelTitle] = useState('');
  const [newModelAuthor, setNewModelAuthor] = useState('Ian Loe');
  const [activeModel, setActiveModel] = useState<ThreatModel | null>(null);
  const [modelVersions, setModelVersions] = useState<
    Array<{ id: string; versionNumber: number; changeSummary: string; createdAt: string }>
  >([]);
  const [studioSubTab, setStudioSubTab] = useState<'scope' | 'diagram' | 'threats' | 'quality' | 'ai'>('scope');
  const [savingModel, setSavingModel] = useState(false);
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = window.localStorage.getItem('tms-theme');
    if (saved === 'light' || saved === 'dark') return saved;
    return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  });

  useEffect(() => {
    document.documentElement.classList.toggle('theme-light', theme === 'light');
    window.localStorage.setItem('tms-theme', theme);
  }, [theme]);

  const toggleTheme = () => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));

  const widgetContainerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | undefined>(undefined);

  useEffect(() => {
    async function init() {
      const [sessRes, cfgRes] = await Promise.all([
        fetch('/api/auth/session'),
        fetch('/api/auth/config'),
      ]);
      if (cfgRes.ok) {
        const cfg = (await cfgRes.json()) as { turnstileSiteKey: string };
        setSiteKey(cfg.turnstileSiteKey);
      }
      if (sessRes.ok) {
        const sess = (await sessRes.json()) as { authenticated: boolean };
        setAuthenticated(sess.authenticated);
      } else {
        setAuthenticated(false);
      }
    }
    void init();
  }, []);

  useEffect(() => {
    if (authenticated !== false) return;
    const container = widgetContainerRef.current;
    if (!container) return;

    const timer = window.setInterval(() => {
      if (window.turnstile && container) {
        window.clearInterval(timer);
        if (widgetIdRef.current) {
          window.turnstile.remove(widgetIdRef.current);
        }
        widgetIdRef.current = window.turnstile.render(container, {
          sitekey: siteKey,
          action: 'login',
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
  }, [authenticated, siteKey]);

  useEffect(() => {
    if (!authenticated) return;
    async function loadStudioData() {
      const [packsRes, modelsRes] = await Promise.all([
        fetch('/api/packs'),
        fetch('/api/models'),
      ]);
      if (packsRes.ok) {
        const data = (await packsRes.json()) as { packs: PackSummary[] };
        setPacks(data.packs);
      }
      if (modelsRes.ok) {
        const data = (await modelsRes.json()) as { models: ModelRow[] };
        setModels(data.models);
      }
    }
    void loadStudioData();
  }, [authenticated]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginError('');
    if (!turnstileToken) {
      setLoginError('Please complete the verification check.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password, turnstileToken }),
      });
      if (res.ok) {
        setPassword('');
        setAuthenticated(true);
      } else {
        const err = (await res.json().catch(() => ({}))) as { error?: string };
        setLoginError(err.error ?? 'Authentication failed.');
        setTurnstileToken('');
        if (widgetIdRef.current && window.turnstile) {
          window.turnstile.reset(widgetIdRef.current);
        }
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleLogout() {
    await fetch('/api/auth/logout', { method: 'POST' });
    setAuthenticated(false);
    setModels([]);
    setPacks([]);
  }

  async function refreshModelsList() {
    const modelsRes = await fetch('/api/models');
    if (modelsRes.ok) {
      const data = (await modelsRes.json()) as { models: ModelRow[] };
      setModels(data.models);
    }
  }

  async function handleCreateModel(e: React.FormEvent) {
    e.preventDefault();
    if (!newModelTitle.trim()) return;
    const res = await fetch('/api/models', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: newModelTitle.trim(),
        authorName: newModelAuthor.trim() || 'Team Author',
      }),
    });
    if (res.ok) {
      const data = (await res.json()) as { id: string; model: ThreatModel };
      setNewModelTitle('');
      setActiveModel(data.model);
      setModelVersions([]);
      setStudioSubTab('scope');
      await refreshModelsList();
    }
  }

  async function handleOpenModel(id: string) {
    const res = await fetch(`/api/models/${id}`);
    if (res.ok) {
      const data = (await res.json()) as {
        model: ThreatModel;
        versions: Array<{ id: string; versionNumber: number; changeSummary: string; createdAt: string }>;
      };
      setActiveModel(data.model);
      setModelVersions(data.versions);
      setStudioSubTab('diagram');
    }
  }

  async function handleDeleteModel(id: string, title: string) {
    if (!window.confirm(`Delete "${title}"? This removes all saved versions and AI analyses.`)) {
      return;
    }
    const res = await fetch(`/api/models/${id}`, { method: 'DELETE' });
    if (res.ok) {
      if (activeModel?.metadata.id === id) {
        setActiveModel(null);
      }
      await refreshModelsList();
    }
  }

  async function handleSaveModelVersion(summary: string, modelToSave = activeModel) {
    if (!modelToSave) return;
    setSavingModel(true);
    try {
      const res = await fetch(`/api/models/${modelToSave.metadata.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: modelToSave,
          changeSummary: summary,
          actorName: modelToSave.metadata.authorName,
        }),
      });
      if (res.ok) {
        const refreshed = await fetch(`/api/models/${modelToSave.metadata.id}`);
        if (refreshed.ok) {
          const data = (await refreshed.json()) as {
            versions: Array<{ id: string; versionNumber: number; changeSummary: string; createdAt: string }>;
          };
          setModelVersions(data.versions);
        }
        await refreshModelsList();
      }
    } finally {
      setSavingModel(false);
    }
  }

  if (authenticated === null) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-slate-950 text-slate-300">
        <p>Checking session...</p>
      </main>
    );
  }

  if (!authenticated) {
    return (
      <div className="flex min-h-screen flex-col justify-between bg-slate-950 px-4 py-8">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-sky-600 focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-white"
        >
          Skip to main content
        </a>
        <div className="flex justify-end">
          <button
            type="button"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {theme === 'dark' ? (
              <>
                <Sun className="h-3.5 w-3.5" aria-hidden="true" />
                Light Mode
              </>
            ) : (
              <>
                <Moon className="h-3.5 w-3.5" aria-hidden="true" />
                Dark Mode
              </>
            )}
          </button>
        </div>
        <main id="main-content" className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center">
          <div className="rounded-xl border border-slate-800 bg-slate-900/90 p-8 shadow-xl">
            <div className="mb-6 flex items-center gap-3">
              <img
                src="/logo.jpg"
                alt="Threat Modelling Studio logo"
                className="h-12 w-12 rounded-lg object-cover"
              />
              <div>
                <h1 className="text-xl font-semibold text-white">Threat Modelling Studio</h1>
                <p className="text-xs text-slate-400">Rigorous, traceable, reviewable models</p>
              </div>
            </div>

            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label htmlFor="passphrase" className="mb-1.5 block text-sm font-medium text-slate-200">
                  Workspace Passphrase
                </label>
                <input
                  id="passphrase"
                  type="password"
                  required
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
                  placeholder="Enter shared workspace passphrase"
                />
              </div>

              <div ref={widgetContainerRef} className="min-h-[65px]" />

              {loginError && (
                <p role="alert" className="rounded-md border border-rose-500/40 bg-rose-950/60 px-3 py-2 text-sm text-rose-200">
                  {loginError}
                </p>
              )}

              <button
                type="submit"
                disabled={submitting || !turnstileToken}
                className="w-full rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {submitting ? 'Signing in...' : 'Sign in'}
              </button>
            </form>
          </div>
        </main>
        <footer className="mt-8 text-center text-xs text-slate-400">
          {ATTRIBUTION}
        </footer>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-sky-600 focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-white"
      >
        Skip to main content
      </a>
      <header className="border-b border-slate-800 bg-slate-900/80 px-6 py-3">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <img
              src="/logo.jpg"
              alt="Threat Modelling Studio logo"
              className="h-9 w-9 rounded-md object-cover"
            />
            <span className="text-base font-semibold text-white">Threat Modelling Studio</span>
          </div>

          <nav aria-label="Primary navigation" className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setActiveTab('models')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium ${
                activeTab === 'models' ? 'bg-sky-600 text-white' : 'text-slate-300 hover:bg-slate-800'
              }`}
            >
              <Layers className="h-4 w-4" aria-hidden="true" />
              Models
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('packs')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium ${
                activeTab === 'packs' ? 'bg-sky-600 text-white' : 'text-slate-300 hover:bg-slate-800'
              }`}
            >
              <Database className="h-4 w-4" aria-hidden="true" />
              Data Packs
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('manual')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium ${
                activeTab === 'manual' ? 'bg-sky-600 text-white' : 'text-slate-300 hover:bg-slate-800'
              }`}
            >
              <BookOpen className="h-4 w-4" aria-hidden="true" />
              User Manual
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('about')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium ${
                activeTab === 'about' ? 'bg-sky-600 text-white' : 'text-slate-300 hover:bg-slate-800'
              }`}
            >
              <Info className="h-4 w-4" aria-hidden="true" />
              About
            </button>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              {theme === 'dark' ? (
                <>
                  <Sun className="h-3.5 w-3.5" aria-hidden="true" />
                  Light
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5" aria-hidden="true" />
                  Dark
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleLogout}
              className="ml-2 inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-sm font-medium text-slate-200 hover:bg-slate-800"
            >
              <LogOut className="h-4 w-4" aria-hidden="true" />
              Sign out
            </button>
          </nav>
        </div>
      </header>

      <main id="main-content" className="mx-auto w-full max-w-6xl flex-1 px-6 py-8">
        {activeTab === 'models' && activeModel && (
          <section aria-label="Model workspace" className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/80 px-4 py-3">
              <div>
                <button
                  type="button"
                  onClick={() => setActiveModel(null)}
                  className="text-xs text-sky-400 hover:underline"
                >
                  All Models
                </button>
                <h1 className="text-lg font-semibold text-white">{activeModel.metadata.title}</h1>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setStudioSubTab('scope')}
                  className={`rounded-md px-3 py-1.5 text-xs font-semibold ${
                    studioSubTab === 'scope'
                      ? 'bg-sky-600 text-white'
                      : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  1. Scope & Methods
                </button>
                <button
                  type="button"
                  onClick={() => setStudioSubTab('diagram')}
                  className={`rounded-md px-3 py-1.5 text-xs font-semibold ${
                    studioSubTab === 'diagram'
                      ? 'bg-sky-600 text-white'
                      : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  2. DFD Editor
                </button>
                <button
                  type="button"
                  onClick={() => setStudioSubTab('threats')}
                  className={`rounded-md px-3 py-1.5 text-xs font-semibold ${
                    studioSubTab === 'threats'
                      ? 'bg-sky-600 text-white'
                      : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  3. Threats & Risk
                </button>
                <button
                  type="button"
                  onClick={() => setStudioSubTab('quality')}
                  className={`rounded-md px-3 py-1.5 text-xs font-semibold ${
                    studioSubTab === 'quality'
                      ? 'bg-sky-600 text-white'
                      : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  4. Quality & Export
                </button>
                <button
                  type="button"
                  onClick={() => setStudioSubTab('ai')}
                  className={`rounded-md px-3 py-1.5 text-xs font-semibold ${
                    studioSubTab === 'ai'
                      ? 'bg-sky-600 text-white'
                      : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  5. AI Analysis
                </button>
                <button
                  type="button"
                  onClick={() => void handleSaveModelVersion('Saved scope and diagram')}
                  disabled={savingModel}
                  className="rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                >
                  {savingModel ? 'Saving...' : 'Save'}
                </button>
              </div>
            </div>

            {studioSubTab === 'scope' && (
              <ScopingWizard
                scope={activeModel.scope}
                onChange={(nextScope) =>
                  setActiveModel({ ...activeModel, scope: nextScope })
                }
              />
            )}
            {studioSubTab === 'diagram' && (
              <DiagramEditor
                model={activeModel}
                versions={modelVersions}
                theme={theme}
                onUpdateModel={(next) => setActiveModel(next)}
                onSaveVersion={(summary) => handleSaveModelVersion(summary)}
                saving={savingModel}
              />
            )}
            {studioSubTab === 'threats' && (
              <ThreatsAndRiskView
                model={activeModel}
                onChange={(next) => setActiveModel(next)}
              />
            )}
            {studioSubTab === 'quality' && (
              <QualityAndExportView
                model={activeModel}
                onChange={(next) => setActiveModel(next)}
                onSaveStatus={async (nextStatus) => {
                  const updated = {
                    ...activeModel,
                    metadata: { ...activeModel.metadata, status: nextStatus },
                  };
                  setActiveModel(updated);
                  await handleSaveModelVersion(`Status updated to ${nextStatus}`, updated);
                }}
              />
            )}
            {studioSubTab === 'ai' && (
              <AiAnalysisView
                model={activeModel}
                turnstileSiteKey={siteKey}
                onChangeModel={(next) => setActiveModel(next)}
              />
            )}
          </section>
        )}

        {activeTab === 'models' && !activeModel && (
          <section aria-labelledby="models-heading" className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h1 id="models-heading" className="text-2xl font-semibold text-white">
                Threat Models
              </h1>
              <form onSubmit={handleCreateModel} className="flex flex-wrap items-center gap-2">
                <input
                  value={newModelTitle}
                  onChange={(e) => setNewModelTitle(e.target.value)}
                  placeholder="New threat model title"
                  aria-label="New threat model title"
                  className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white"
                />
                <input
                  value={newModelAuthor}
                  onChange={(e) => setNewModelAuthor(e.target.value)}
                  placeholder="Author name"
                  aria-label="Author name"
                  className="w-36 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white"
                />
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-3 py-1.5 text-sm font-semibold text-white hover:bg-sky-500"
                >
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  Create Model
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    const res = await fetch('/api/models/samples/seed', { method: 'POST' });
                    if (res.ok) await refreshModelsList();
                  }}
                  className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm font-medium text-slate-200 hover:bg-slate-800"
                >
                  Load 4 Sample Models
                </button>
              </form>
            </div>

            {models.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-slate-300">
                <ShieldCheck className="mx-auto mb-3 h-8 w-8 text-sky-400" aria-hidden="true" />
                <p className="font-medium text-white">No threat models saved yet.</p>
                <p className="mt-1 text-sm text-slate-400">
                  Create a threat model above to start scoping and building your DFD.
                </p>
              </div>
            ) : (
              <ul className="grid gap-3">
                {models.map((m) => (
                  <li key={m.id} className="rounded-lg border border-slate-800 bg-slate-900/70 p-4">
                    <div className="flex items-center justify-between gap-3">
                      <div>
                        <span className="font-medium text-white">{m.title}</span>
                        <p className="text-xs text-slate-400">
                          Author: {m.authorName} | Status: {m.status}
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void handleOpenModel(m.id)}
                          className="rounded-md bg-slate-800 px-3 py-1.5 text-xs font-semibold text-sky-300 hover:bg-slate-700"
                        >
                          Open Studio
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteModel(m.id, m.title)}
                          aria-label={`Delete ${m.title}`}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 px-2.5 py-1.5 text-xs font-semibold text-rose-400 hover:bg-rose-950/40"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Delete
                        </button>
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}

        {activeTab === 'packs' && (
          <section aria-labelledby="packs-heading" className="space-y-4">
            <h1 id="packs-heading" className="text-2xl font-semibold text-white">
              Versioned Data Packs
            </h1>
            <div className="grid gap-4 md:grid-cols-2">
              {packs.map((pack) => (
                <article key={pack.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
                  <div className="flex items-start justify-between gap-2">
                    <h2 className="font-semibold text-white">{pack.name}</h2>
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-200">
                      v{pack.version}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">
                    Category: {pack.category} | Entries: {pack.entries.length}
                    {pack.paywalled ? ' | Paywalled: identifiers only' : ''}
                  </p>
                  <p className="mt-2 text-xs text-slate-400">Licence: {pack.licence}</p>
                </article>
              ))}
            </div>
          </section>
        )}

        {activeTab === 'manual' && <UserManualView />}

        {activeTab === 'about' && (
          <section aria-labelledby="about-heading" className="max-w-3xl space-y-4">
            <h1 id="about-heading" className="text-2xl font-semibold text-white">
              About Threat Modelling Studio
            </h1>
            <p className="text-sm leading-relaxed text-slate-300">
              Threat Modelling Studio guides engineering and security teams to produce rigorous,
              traceable, and reviewable threat models anchored on the Threat Modeling Manifesto.
            </p>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-sm text-slate-300">
              <p className="font-semibold text-white">Attribution</p>
              <p className="mt-1">{ATTRIBUTION}</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-sm text-slate-300">
              <p className="font-semibold text-white">Security Model Note</p>
              <p className="mt-1">
                Access is protected by a shared workspace passphrase hashed with PBKDF2-SHA256
                (100,000 iterations), Cloudflare Turnstile verification, and signed HttpOnly
                SameSite=Strict session cookies.
              </p>
            </div>
          </section>
        )}
      </main>

      <footer className="border-t border-slate-800 bg-slate-900/50 px-6 py-4 text-center text-xs text-slate-400">
        {ATTRIBUTION}
      </footer>
    </div>
  );
}
