import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { ShieldCheck, Layers, Info, LogOut, Database, Plus, Sun, Moon, BookOpen, Trash2, Menu, X } from 'lucide-react';
import type { ThreatModel } from '../shared/model-schema';

const ScopingWizard = lazy(() =>
  import('./components/ScopingWizard').then((m) => ({ default: m.ScopingWizard })),
);
const DiagramEditor = lazy(() =>
  import('./components/DiagramEditor').then((m) => ({ default: m.DiagramEditor })),
);
const ThreatsAndRiskView = lazy(() =>
  import('./components/ThreatsAndRiskView').then((m) => ({ default: m.ThreatsAndRiskView })),
);
const QualityAndExportView = lazy(() =>
  import('./components/QualityAndExportView').then((m) => ({ default: m.QualityAndExportView })),
);
const AiAnalysisView = lazy(() =>
  import('./components/AiAnalysisView').then((m) => ({ default: m.AiAnalysisView })),
);
const UserManualView = lazy(() =>
  import('./components/UserManualView').then((m) => ({ default: m.UserManualView })),
);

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

interface PackEntrySummary {
  id: string;
  code: string;
  year?: number;
  title: string;
  description: string;
  verified: boolean;
  tags: string[];
}

interface PackSummary {
  id: string;
  name: string;
  category: string;
  version: string;
  releasedAt: string;
  sourceUrl: string;
  licence: string;
  paywalled: boolean;
  entries: PackEntrySummary[];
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
  const [lastSavedSnapshot, setLastSavedSnapshot] = useState<string>('');
  const [currentVersionNumber, setCurrentVersionNumber] = useState<number>(1);
  const [saveError, setSaveError] = useState<string>('');
  const [conflictVersion, setConflictVersion] = useState<number | null>(null);
  const [repairNotices, setRepairNotices] = useState<string[]>([]);
  const [draftNotice, setDraftNotice] = useState<string>('');
  const [modelVersions, setModelVersions] = useState<
    Array<{ id: string; versionNumber: number; changeSummary: string; createdAt: string }>
  >([]);
  const [studioSubTab, setStudioSubTab] = useState<'scope' | 'diagram' | 'threats' | 'quality' | 'ai'>('scope');
  const [savingModel, setSavingModel] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [selectedPackId, setSelectedPackId] = useState<string | null>(null);
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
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

  const isDirty = Boolean(
    activeModel && lastSavedSnapshot && JSON.stringify(activeModel) !== lastSavedSnapshot,
  );

  useEffect(() => {
    if (!isDirty || !activeModel) return;
    const timer = window.setTimeout(() => {
      try {
        window.localStorage.setItem(
          `tms-draft-${activeModel.metadata.id}`,
          JSON.stringify({
            model: activeModel,
            baseVersion: currentVersionNumber,
            savedAt: new Date().toISOString(),
          }),
        );
        setDraftNotice(`Local draft autosaved at ${new Date().toLocaleTimeString()}`);
      } catch {
        // Ignore storage quota errors
      }
    }, 1500);
    return () => window.clearTimeout(timer);
  }, [activeModel, isDirty, currentVersionNumber]);

  useEffect(() => {
    function handleBeforeUnload(e: BeforeUnloadEvent) {
      if (!isDirty) return;
      e.preventDefault();
      e.returnValue = '';
    }
    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => window.removeEventListener('beforeunload', handleBeforeUnload);
  }, [isDirty]);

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
      const data = (await res.json()) as { id: string; model: ThreatModel; versionNumber: number };
      setNewModelTitle('');
      setActiveModel(data.model);
      setLastSavedSnapshot(JSON.stringify(data.model));
      setCurrentVersionNumber(data.versionNumber ?? 1);
      setSaveError('');
      setConflictVersion(null);
      setRepairNotices([]);
      setDraftNotice('');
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
        versionNumber: number;
        repairedWarnings?: string[];
        versions: Array<{ id: string; versionNumber: number; changeSummary: string; createdAt: string }>;
      };
      setActiveModel(data.model);
      setLastSavedSnapshot(JSON.stringify(data.model));
      setCurrentVersionNumber(data.versionNumber);
      setSaveError('');
      setConflictVersion(null);
      setRepairNotices(data.repairedWarnings ?? []);
      setDraftNotice('');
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

  async function handleSaveModelVersion(
    summary: string,
    modelToSave = activeModel,
    overrideBaseVersion?: number,
  ): Promise<boolean> {
    if (!modelToSave) return false;
    setSavingModel(true);
    setSaveError('');
    setConflictVersion(null);
    try {
      const res = await fetch(`/api/models/${modelToSave.metadata.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: modelToSave,
          baseVersion: overrideBaseVersion ?? currentVersionNumber,
          changeSummary: summary,
          actorName: modelToSave.metadata.authorName,
        }),
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as {
          error?: string;
          latestVersionNumber?: number;
        };
        setSaveError(err.error ?? `Save failed (HTTP ${res.status}).`);
        if (res.status === 409 && typeof err.latestVersionNumber === 'number') {
          setConflictVersion(err.latestVersionNumber);
        }
        return false;
      }

      const saved = (await res.json()) as { versionNumber: number };
      setCurrentVersionNumber(saved.versionNumber);
      setLastSavedSnapshot(JSON.stringify(modelToSave));
      window.localStorage.removeItem(`tms-draft-${modelToSave.metadata.id}`);
      setDraftNotice('');
      const refreshed = await fetch(`/api/models/${modelToSave.metadata.id}`);
      if (refreshed.ok) {
        const data = (await refreshed.json()) as {
          versions: Array<{ id: string; versionNumber: number; changeSummary: string; createdAt: string }>;
        };
        setModelVersions(data.versions);
      }
      await refreshModelsList();
      return true;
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
      <header className="border-b border-slate-800 bg-slate-900/80 px-3 py-3 sm:px-6">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <img
              src="/logo.jpg"
              alt="Threat Modelling Studio logo"
              className="h-8 w-8 rounded-md object-cover sm:h-9 sm:w-9"
            />
            <span className="text-sm font-semibold text-white sm:text-base">
              Threat Modelling Studio
            </span>
          </div>

          <button
            type="button"
            onClick={() => setMobileNavOpen((v) => !v)}
            aria-expanded={mobileNavOpen}
            aria-label="Toggle navigation menu"
            className="inline-flex items-center rounded-md border border-slate-700 p-2 text-slate-200 hover:bg-slate-800 md:hidden"
          >
            {mobileNavOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>

          <nav
            aria-label="Primary navigation"
            className={`${
              mobileNavOpen ? 'flex' : 'hidden'
            } w-full flex-col gap-1.5 pt-2 md:flex md:w-auto md:flex-row md:flex-wrap md:items-center md:gap-2 md:pt-0`}
          >
            <button
              type="button"
              onClick={() => {
                setActiveTab('models');
                setMobileNavOpen(false);
              }}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-2 text-sm font-medium md:py-1.5 ${
                activeTab === 'models' ? 'bg-sky-600 text-white' : 'text-slate-300 hover:bg-slate-800'
              }`}
            >
              <Layers className="h-4 w-4" aria-hidden="true" />
              Models
            </button>
            <button
              type="button"
              onClick={() => {
                setActiveTab('packs');
                setMobileNavOpen(false);
              }}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-2 text-sm font-medium md:py-1.5 ${
                activeTab === 'packs' ? 'bg-sky-600 text-white' : 'text-slate-300 hover:bg-slate-800'
              }`}
            >
              <Database className="h-4 w-4" aria-hidden="true" />
              Data Packs
            </button>
            <button
              type="button"
              onClick={() => {
                setActiveTab('manual');
                setMobileNavOpen(false);
              }}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-2 text-sm font-medium md:py-1.5 ${
                activeTab === 'manual' ? 'bg-sky-600 text-white' : 'text-slate-300 hover:bg-slate-800'
              }`}
            >
              <BookOpen className="h-4 w-4" aria-hidden="true" />
              User Manual
            </button>
            <button
              type="button"
              onClick={() => {
                setActiveTab('about');
                setMobileNavOpen(false);
              }}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-2 text-sm font-medium md:py-1.5 ${
                activeTab === 'about' ? 'bg-sky-600 text-white' : 'text-slate-300 hover:bg-slate-800'
              }`}
            >
              <Info className="h-4 w-4" aria-hidden="true" />
              About
            </button>
            <div className="flex items-center gap-2 pt-1 md:pt-0">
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
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-sm font-medium text-slate-200 hover:bg-slate-800"
              >
                <LogOut className="h-4 w-4" aria-hidden="true" />
                Sign out
              </button>
            </div>
          </nav>
        </div>
      </header>

      <main id="main-content" className="mx-auto w-full max-w-6xl flex-1 px-3 py-4 sm:px-6 sm:py-8">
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
              <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">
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
                  {savingModel ? 'Saving...' : isDirty ? 'Save*' : 'Saved'}
                </button>
              </div>
            </div>

            {(isDirty || draftNotice) && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-1.5 text-xs text-slate-300">
                <span>
                  {isDirty ? 'Unsaved changes (version ' + currentVersionNumber + ')' : 'All changes saved (version ' + currentVersionNumber + ')'}
                </span>
                {draftNotice && <span className="text-slate-400">{draftNotice}</span>}
              </div>
            )}

            {repairNotices.length > 0 && (
              <div role="status" className="rounded-lg border border-amber-500/40 bg-amber-950/30 px-4 py-2 text-xs text-amber-200">
                <strong>Repaired dangling diagram references on load:</strong> {repairNotices.join(' ')}
              </div>
            )}

            {saveError && (
              <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/50 bg-rose-950/50 px-4 py-2.5 text-xs text-rose-100">
                <span>{saveError}</span>
                {conflictVersion !== null && (
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => void handleOpenModel(activeModel.metadata.id)}
                      className="rounded bg-slate-800 px-2.5 py-1 font-semibold text-white"
                    >
                      Reload Latest (v{conflictVersion})
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void handleSaveModelVersion('Conflict overwrite', activeModel, conflictVersion)
                      }
                      className="rounded bg-rose-600 px-2.5 py-1 font-semibold text-white"
                    >
                      Overwrite v{conflictVersion}
                    </button>
                  </div>
                )}
              </div>
            )}

            <Suspense fallback={<div className="p-6 text-xs text-slate-400">Loading workspace...</div>}>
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
                onSaveVersion={async (summary) => {
                  await handleSaveModelVersion(summary);
                }}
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
                  const ok = await handleSaveModelVersion(`Status updated to ${nextStatus}`, updated);
                  if (ok) {
                    setActiveModel(updated);
                  }
                }}
                onImportAsNewModel={async (imported) => {
                  const createRes = await fetch('/api/models', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                      title: imported.metadata.title,
                      authorName: imported.metadata.authorName,
                    }),
                  });
                  if (!createRes.ok) {
                    setSaveError('Failed to create new model for import.');
                    return;
                  }
                  const created = (await createRes.json()) as {
                    id: string;
                    model: ThreatModel;
                    versionNumber: number;
                  };
                  const nextModel: ThreatModel = {
                    ...imported,
                    metadata: {
                      ...imported.metadata,
                      id: created.id,
                      slug: created.model.metadata.slug,
                    },
                  };
                  setActiveModel(nextModel);
                  setCurrentVersionNumber(created.versionNumber ?? 1);
                  await handleSaveModelVersion('Imported from JSON', nextModel, created.versionNumber ?? 1);
                }}
              />
            )}
            {studioSubTab === 'ai' && (
              <AiAnalysisView
                model={activeModel}
                isDirty={isDirty}
                turnstileSiteKey={siteKey}
                onChangeModel={(next) => setActiveModel(next)}
              />
            )}
            </Suspense>
          </section>
        )}

        {activeTab === 'models' && !activeModel && (
          <section aria-labelledby="models-heading" className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h1 id="models-heading" className="text-2xl font-semibold text-white">
                Threat Models
              </h1>
              <form onSubmit={handleCreateModel} className="flex w-full flex-col gap-2 sm:w-auto sm:flex-row sm:flex-wrap sm:items-center">
                <input
                  value={newModelTitle}
                  onChange={(e) => setNewModelTitle(e.target.value)}
                  placeholder="New threat model title"
                  aria-label="New threat model title"
                  className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white sm:w-auto"
                />
                <input
                  value={newModelAuthor}
                  onChange={(e) => setNewModelAuthor(e.target.value)}
                  placeholder="Author name"
                  aria-label="Author name"
                  className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white sm:w-36"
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
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                      <div>
                        <span className="font-medium text-white">{m.title}</span>
                        <p className="text-xs text-slate-400">
                          Author: {m.authorName} | Status: {m.status}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">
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
            <p className="text-xs text-slate-400">
              Select a data pack to inspect its entries, descriptions, verification status, and tags.
            </p>
            <div className="grid gap-4 md:grid-cols-2">
              {packs.map((pack) => {
                const isSelected = selectedPackId === pack.id;
                return (
                  <article
                    key={pack.id}
                    className={`rounded-xl border p-5 transition ${
                      isSelected
                        ? 'border-sky-500 bg-sky-950/20'
                        : 'border-slate-800 bg-slate-900/70'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedPackId(isSelected ? null : pack.id);
                        setSelectedEntryId(null);
                      }}
                      aria-expanded={isSelected}
                      className="w-full text-left"
                    >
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
                      <p className="mt-1 text-xs text-slate-400">Licence: {pack.licence}</p>
                      <p className="mt-2 text-xs font-medium text-sky-400">
                        {isSelected ? 'Hide entries' : 'Click to inspect entries'}
                      </p>
                    </button>

                    {isSelected && (
                      <div className="mt-4 space-y-2 border-t border-slate-800 pt-3">
                        {pack.sourceUrl && (
                          <p className="text-xs text-slate-400">
                            Source:{' '}
                            <a
                              href={pack.sourceUrl}
                              target="_blank"
                              rel="noreferrer"
                              className="text-sky-400 underline"
                            >
                              {pack.sourceUrl}
                            </a>
                          </p>
                        )}
                        <ul className="space-y-1.5">
                          {pack.entries.map((entry) => {
                            const entryOpen = selectedEntryId === entry.id;
                            return (
                              <li
                                key={entry.id}
                                className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5 text-xs"
                              >
                                <button
                                  type="button"
                                  onClick={() =>
                                    setSelectedEntryId(entryOpen ? null : entry.id)
                                  }
                                  aria-expanded={entryOpen}
                                  className="flex w-full items-center justify-between gap-2 text-left"
                                >
                                  <span className="font-medium text-white">
                                    {entry.code}
                                    {entry.year ? ` (${entry.year})` : ''}: {entry.title}
                                  </span>
                                  <span
                                    className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] ${
                                      entry.verified
                                        ? 'bg-emerald-950 text-emerald-300'
                                        : 'bg-amber-950 text-amber-200'
                                    }`}
                                  >
                                    {entry.verified ? 'Verified' : 'Unverified'}
                                  </span>
                                </button>
                                {entryOpen && (
                                  <div className="mt-2 space-y-1 border-t border-slate-800/70 pt-2 text-slate-300">
                                    <p>{entry.description}</p>
                                    <p className="text-[11px] text-slate-400">
                                      ID: {entry.id}
                                      {entry.tags.length > 0
                                        ? ` | Tags: ${entry.tags.join(', ')}`
                                        : ''}
                                    </p>
                                  </div>
                                )}
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          </section>
        )}

        {activeTab === 'manual' && (
          <Suspense fallback={<div className="p-6 text-xs text-slate-400">Loading user manual...</div>}>
            <UserManualView />
          </Suspense>
        )}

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
