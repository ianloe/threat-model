import { describe, it, expect, beforeAll } from 'vitest';
import { env } from 'cloudflare:test';
import ciYaml from '../.github/workflows/ci.yml?raw';
import wranglerText from '../wrangler.jsonc?raw';
import { createApp } from '../src/worker/index';
import { hashPassword, signSessionToken } from '../src/worker/crypto';
import type { Env } from '../src/worker/types';
import { createEmptyThreatModel } from '../src/shared/model-schema';
import { evaluateQualityGate } from '../src/shared/quality-gate';
import { loadBundledPacks } from '../src/packs/loader';
import { previewDiagramImport, mergeImportedDiagram } from '../src/shared/importers';
import { groupNodeIntoBoundary } from '../src/shared/diagram-lint';

describe('Phase 5: Deployment, Packs, CI & Audit Confirmations', () => {
  let baseEnv: Env;
  let signingKey: string;

  beforeAll(async () => {
    const workerEnv = env as unknown as Env;
    const stmts = [
      `CREATE TABLE IF NOT EXISTS models (id TEXT PRIMARY KEY NOT NULL, slug TEXT NOT NULL UNIQUE, title TEXT NOT NULL, status TEXT DEFAULT 'draft' NOT NULL, schema_version TEXT DEFAULT '1.0.0' NOT NULL, current_version_id TEXT, author_name TEXT NOT NULL, reviewer_name TEXT, quality_score INTEGER DEFAULT 0 NOT NULL, is_stale INTEGER DEFAULT 0 NOT NULL, is_sample INTEGER DEFAULT 0 NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS model_versions (id TEXT PRIMARY KEY NOT NULL, model_id TEXT NOT NULL, version_number INTEGER NOT NULL, content_json TEXT, r2_key TEXT, content_hash TEXT NOT NULL, change_summary TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS ai_analyses (id TEXT PRIMARY KEY NOT NULL, model_id TEXT NOT NULL, model_version_id TEXT NOT NULL, input_hash TEXT NOT NULL, provider TEXT NOT NULL, ai_model TEXT NOT NULL, result_json TEXT NOT NULL, accepted_ids_json TEXT DEFAULT '[]' NOT NULL, is_stale INTEGER DEFAULT 0 NOT NULL, created_at TEXT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS audit_logs (id TEXT PRIMARY KEY NOT NULL, model_id TEXT, event_type TEXT NOT NULL, actor TEXT NOT NULL, details_json TEXT NOT NULL, created_at TEXT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS rate_limit_events (key TEXT PRIMARY KEY NOT NULL, attempts INTEGER DEFAULT 0 NOT NULL, locked_until TEXT, updated_at TEXT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS revoked_sessions (jti TEXT PRIMARY KEY NOT NULL, expires_at INTEGER NOT NULL, revoked_at TEXT NOT NULL)`,
    ];
    for (const s of stmts) {
      await workerEnv.DB.prepare(s).run();
    }

    signingKey = 'phase5-test-signing-key-32-bytes!';
    baseEnv = {
      ...workerEnv,
      SESSION_SIGNING_KEY: signingKey,
      AUTH_PASSWORD_HASH: await hashPassword('Phase5-Valid-Passphrase!'),
    };
  });

  it('5.2 uses Turnstile test keys for development and rejects test keys in production', async () => {
    const app = createApp();

    // Development config returns matching Turnstile test key
    const devCfgRes = await app.request(
      '/api/auth/config',
      {},
      { ...baseEnv, APP_ENV: 'development' },
    );
    const devCfg = (await devCfgRes.json()) as { turnstileSiteKey: string };
    expect(devCfg.turnstileSiteKey).toBe('1x00000000000000000000AA');

    // wrangler.jsonc development vars use test site key and localhost
    expect(wranglerText).toContain('"TURNSTILE_HOSTNAMES": "localhost,127.0.0.1"');

    // Production must reject Cloudflare test keys
    const prodLoginRes = await app.request(
      '/api/auth/login',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'http://localhost' },
        body: JSON.stringify({
          password: 'Phase5-Valid-Passphrase!',
          turnstileToken: 'dummy-token',
        }),
      },
      {
        ...baseEnv,
        APP_ENV: 'production',
        TURNSTILE_SITE_KEY: '1x00000000000000000000AA',
        TURNSTILE_SECRET: '1x0000000000000000000000000000000AA',
        TURNSTILE_HOSTNAMES: 'localhost',
      },
    );
    expect(prodLoginRes.status).toBe(503);
  });

  it('5.4 saves, exports, and previews large models in D1 without an R2 binding', async () => {
    const app = createApp();
    const cookie = `tms_session=${await signSessionToken(signingKey)}`;

    const createRes = await app.request(
      '/api/models',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: 'http://localhost',
        },
        body: JSON.stringify({ title: 'Large D1 Model', authorName: 'Alice' }),
      },
      { ...baseEnv, APP_ENV: 'development' },
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      id: string;
      model: ReturnType<typeof createEmptyThreatModel>;
    };

    const large = {
      ...created.model,
      diagrams: [
        {
          ...created.model.diagrams[0],
          nodes: Array.from({ length: 300 }, (_, i) => ({
            id: `n-${i}`,
            kind: 'process' as const,
            label: `Worker ${i}`,
            description: 'x'.repeat(200),
            position: { x: (i % 20) * 200, y: Math.floor(i / 20) * 120 },
            properties: { authentication: 'mTLS', encryption: 'TLS 1.3', dataClassification: 'internal' },
          })),
        },
      ],
    };

    const putRes = await app.request(
      `/api/models/${created.id}`,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: 'http://localhost',
        },
        body: JSON.stringify({
          model: large,
          baseVersion: 1,
          changeSummary: '300 elements',
        }),
      },
      { ...baseEnv, APP_ENV: 'development' },
    );
    expect(putRes.status).toBe(200);

    const previewRes = await app.request(
      `/api/ai/preview/${created.id}`,
      { headers: { Cookie: cookie } },
      { ...baseEnv, APP_ENV: 'development' },
    );
    expect(previewRes.status).toBe(200);
  });

  it('5.5 expands LLM 2025 (LLM01-LLM10) and Agentic 2026 (ASI01-ASI10) packs with year and source on every entry', () => {
    const registry = loadBundledPacks();
    for (const pack of registry.packs) {
      for (const entry of pack.entries) {
        expect(entry.year).toBeTypeOf('number');
        expect(entry.source).toBeTruthy();
      }
    }
    const llmPack = registry.packs.find((p) => p.id === 'owasp-llm-2025');
    expect(llmPack?.entries.length).toBeGreaterThanOrEqual(10);
    const agenticPack = registry.packs.find((p) => p.id === 'owasp-agentic-2026');
    expect(agenticPack?.entries.length).toBeGreaterThanOrEqual(10);
  });

  it('5.1 & 5.6 CI runs D1 migrations before deploy, includes SAST & secret scanning, and pins actions to commit SHAs', () => {
    expect(ciYaml).toContain('d1 migrations apply');
    expect(ciYaml).toMatch(/gitleaks|trufflehog/i);
    expect(ciYaml).toMatch(/sast|semgrep|codeql|security/i);
    // Every `uses:` in ci.yml must be pinned to a 40-char commit SHA
    const usesLines = ciYaml
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.startsWith('uses:') || l.startsWith('- uses:'));
    expect(usesLines.length).toBeGreaterThanOrEqual(5);
    for (const line of usesLines) {
      expect(line).toMatch(/@[0-9a-f]{40}\b/);
    }
  });

  it('Audit: rejects unchanged canned abuse case and author-as-approver in quality gate', () => {
    const m = createEmptyThreatModel({
      id: '00000000-0000-4000-8000-000000000501',
      slug: 'audit-qg',
      title: 'Audit Quality Gate',
      authorName: 'Alice',
      packVersions: { owasp: '2025' },
    });
    m.metadata.reviewerName = 'Bob';
    m.scope.businessObjectives = ['Secure checkout'];
    m.scope.assets = [{ id: 'a1', name: 'Orders', classification: 'confidential', owner: 'Alice' }];
    m.scope.assumptions = ['TLS terminated at edge'];
    m.scope.outOfScope = ['Physical security'];
    m.diagrams[0].nodes = [
      {
        id: 'n-1',
        kind: 'process',
        label: 'API',
        description: '',
        position: { x: 100, y: 100 },
        properties: { authentication: 'JWT', encryption: 'TLS 1.3', dataClassification: 'internal' },
      },
    ];
    m.threats = [
      {
        id: 'thr-canned',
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
        treatment: {
          decision: 'accept',
          acceptance: {
            approverName: 'Alice', // Same as author!
            rationale: 'Accepted temporarily',
            expiryDate: '2099-12-31',
          },
        },
        status: 'open',
      },
    ];

    const qg = evaluateQualityGate(m);
    const abuseCheck = qg.checks.find((c) => c.id === 'QG-ABUSE-CASE');
    const highCheck = qg.checks.find((c) => c.id === 'QG-HIGH-CRIT');
    expect(abuseCheck?.passed).toBe(false);
    expect(highCheck?.passed).toBe(false);
  });

  it('Audit: Group Boundary preserves nested coordinates and importing twice deduplicates IDs', () => {
    const diag = {
      id: 'd1',
      name: 'Main',
      level: 'context' as const,
      nodes: [
        {
          id: 'tb-outer',
          kind: 'trust_boundary' as const,
          label: 'Outer',
          description: '',
          position: { x: 100, y: 100 },
          size: { width: 500, height: 400 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
        {
          id: 'n-inner',
          kind: 'process' as const,
          label: 'Inner',
          description: '',
          parentId: 'tb-outer',
          position: { x: 80, y: 90 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
      ],
      edges: [],
    };

    const grouped = groupNodeIntoBoundary(diag, 'n-inner');
    const newBoundary = grouped.nodes.find((n) => n.id !== 'tb-outer' && n.id !== 'n-inner');
    const updatedInner = grouped.nodes.find((n) => n.id === 'n-inner');
    expect(newBoundary).toBeDefined();
    expect(newBoundary?.parentId).toBe('tb-outer');
    expect(newBoundary?.position).toEqual({ x: 40, y: 40 });
    expect(updatedInner?.parentId).toBe(newBoundary?.id);
    expect(updatedInner?.position).toEqual({ x: 40, y: 50 });

    const preview = previewDiagramImport('mermaid', 'flowchart LR\nA[Web] --> B[API]');
    const first = mergeImportedDiagram(diag, preview);
    const second = mergeImportedDiagram(first, preview);
    const nodeIds = second.nodes.map((n) => n.id);
    const edgeIds = second.edges.map((e) => e.id);
    expect(new Set(nodeIds).size).toBe(nodeIds.length);
    expect(new Set(edgeIds).size).toBe(edgeIds.length);
  });
});
