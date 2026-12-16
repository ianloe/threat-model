import { describe, it, expect, beforeAll } from 'vitest';
import { env } from 'cloudflare:test';
import { drizzle } from 'drizzle-orm/d1';
import { createApp } from '../src/worker/index';
import { buildPdfHtmlForModelId } from '../src/worker/pdf-export';
import { signSessionToken } from '../src/worker/crypto';
import type { Env } from '../src/worker/types';
import { createEmptyThreatModel, type ThreatModel } from '../src/shared/model-schema';
import { getWorkedSampleModels } from '../src/shared/sample-models';
import {
  buildPdfHtml,
  exportCycloneDxTmBom,
  exportMarkdown,
  exportModelJson,
  exportOtm,
  renderDiagramSvg,
  CycloneDxTmBomSchema,
  OtmSchema,
} from '../src/shared/exporters';

function buildMultiDiagramModel(idSuffix = '1'): ThreatModel {
  const base = createEmptyThreatModel({
    id: `00000000-0000-4000-8000-00000000000${idSuffix}`,
    slug: `multi-diagram-app-${idSuffix}`,
    title: 'Multi Diagram App',
    authorName: 'Alice',
    packVersions: { owasp: '2025' },
  });
  const m: ThreatModel = {
    ...base,
    diagrams: [
      {
        id: 'diag-context',
        name: 'Context Diagram',
        level: 'context',
        nodes: [
          {
            id: 'tb-ext',
            kind: 'trust_boundary',
            label: 'DMZ Boundary',
            position: { x: 100, y: 80 },
            size: { width: 420, height: 260 },
            properties: {
              authentication: '',
              encryption: '',
              dataClassification: 'confidential',
            },
          },
          {
            id: 'n-gw',
            kind: 'process',
            label: 'API Gateway',
            position: { x: 40, y: 60 },
            parentId: 'tb-ext',
            properties: {
              authentication: 'mTLS',
              encryption: 'TLS 1.3',
              dataClassification: 'restricted',
            },
          },
          {
            id: 'n-db',
            kind: 'datastore',
            label: 'Primary DB',
            position: { x: 640, y: 140 },
            properties: {
              authentication: 'IAM',
              encryption: 'AES-256',
              dataClassification: 'restricted',
            },
          },
        ],
        edges: [
          {
            id: 'e-1',
            source: 'n-gw',
            target: 'n-db',
            label: 'SQL Query',
            protocol: 'TLS 1.3',
            authentication: 'mTLS',
            encryption: 'AES-256',
            dataClassification: 'confidential',
            crossesBoundary: true,
          },
        ],
      },
      {
        id: 'diag-container',
        name: 'Container Drilldown',
        level: 'container',
        parentDiagramId: 'diag-context',
        parentNodeId: 'n-gw',
        nodes: [
          {
            id: 'n-auth',
            kind: 'identity',
            label: 'Token Verifier',
            position: { x: 80, y: 90 },
            properties: {
              authentication: 'OIDC',
              encryption: 'TLS 1.3',
              dataClassification: 'internal',
            },
          },
        ],
        edges: [],
      },
    ],
    threats: [
      {
        id: 'thr-1',
        ruleId: 'STRIDE-T-01',
        title: 'SQL Injection on Gateway',
        method: 'STRIDE',
        contributingMethods: ['STRIDE'],
        category: 'Tampering',
        linkedNodeIds: ['n-gw'],
        linkedEdgeIds: ['e-1'],
        linkedAssetIds: [],
        scenario: {
          actor: 'External attacker',
          precondition: 'Unsanitised query input',
          action: 'Injects SQL payload',
          target: 'Primary DB',
          impact: 'Data exfiltration',
        },
        references: [{ catalogue: 'CWE', id: 'CWE-89', title: 'SQL Injection' }],
        severity: 'high',
        status: 'open',
        inherentRisk: { likelihood: 4, impact: 5, level: 'high' },
        residualRisk: { likelihood: 1, impact: 4, level: 'low' },
        treatment: {
          decision: 'mitigate',
          rationale: 'Parameterised queries enforced',
          expiryDate: '',
        },
      },
    ],
    controls: [
      {
        id: 'ctrl-1',
        threatIds: ['thr-1'],
        title: 'Parameterised SQL Statements',
        description: 'Use prepared statements for all D1/SQL queries',
        owner: 'Alice',
        dueDate: '2026-12-31',
        status: 'verified',
        requirementRef: 'ASVS-5.3.4',
        verificationTest: 'Integration test verifies bind parameters',
        evidenceRef: 'tests/sql.test.ts',
      },
    ],
  };
  return m;
}

describe('Phase 3: Outputs, Diagrams, AI Results & Schema Validation', () => {
  let testEnv: Env;
  let sessionCookie = '';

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

    const signingKey = 'phase3-test-signing-key-32-bytes!';
    testEnv = {
      ...workerEnv,
      APP_ENV: 'production',
      SESSION_SIGNING_KEY: signingKey,
      TURNSTILE_SECRET: '1x0000000000000000000000000000000AA',
      TURNSTILE_HOSTNAMES: 'localhost',
      AI_GATEWAY_ID: 'threat-model',
    };
    sessionCookie = `tms_session=${await signSessionToken(signingKey)}`;
  });

  it('3.1 renders flows, arrowheads, labels, nested positions, all diagrams, all 4 samples, and splits 300-element diagrams across landscape pages', () => {
    const m = buildMultiDiagramModel();
    const svg = renderDiagramSvg(m.diagrams[0], m);
    // Arrowhead marker & flow line/path & flow label
    expect(svg).toContain('<marker');
    expect(svg).toContain('marker-end="url(#');
    expect(svg).toContain('SQL Query');
    // Nested child position resolved: tb-ext(100,80) + n-gw(40,60) => x=140, y=140
    expect(svg).toContain('x="140"');
    expect(svg).toContain('y="140"');

    const html = buildPdfHtml(m);
    expect(html).toContain('Context Diagram');
    expect(html).toContain('Container Drilldown');
    expect(html).toContain('Token Verifier');

    // All 4 sample models render without error and include their diagrams
    const samples = getWorkedSampleModels({ owasp: '2025' });
    expect(samples.length).toBeGreaterThanOrEqual(4);
    for (const sample of samples) {
      const sampleHtml = buildPdfHtml(sample);
      expect(sampleHtml).toContain('<svg');
      expect(sampleHtml).toContain(sample.diagrams[0].nodes[0].label);
    }

    // 300-element model splits across multiple landscape pages
    const large = createEmptyThreatModel({
      id: '00000000-0000-4000-8000-000000000300',
      slug: 'large-300',
      title: 'Large 300 Element System',
      authorName: 'Alice',
      packVersions: { owasp: '2025' },
    });
    large.diagrams[0].nodes = Array.from({ length: 300 }, (_, idx) => ({
      id: `n-${idx}`,
      kind: 'process',
      label: `Service ${idx}`,
      position: { x: (idx % 20) * 220, y: Math.floor(idx / 20) * 140 },
      properties: {
        authentication: '',
        encryption: '',
        dataClassification: 'internal',
      },
    }));
    large.diagrams[0].edges = [
      {
        id: 'e-large-1',
        source: 'n-0',
        target: 'n-1',
        label: 'gRPC',
        protocol: 'HTTP/2',
        authentication: 'mTLS',
        encryption: 'TLS 1.3',
        dataClassification: 'internal',
        crossesBoundary: false,
      },
    ];
    const largeHtml = buildPdfHtml(large);
    const landscapeMatches = largeHtml.match(/class="landscape-page"/g) ?? [];
    expect(landscapeMatches.length).toBeGreaterThan(1);
    expect(largeHtml).toContain('Service 299');
  });

  it('3.3 attaches D1 ai_analyses (with model, date, inputHash, isStale) and audit_logs to PDF, Markdown, and JSON exports', async () => {
    const app = createApp();
    const m = buildMultiDiagramModel('2');

    const createRes = await app.request(
      '/api/models',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: sessionCookie,
          Origin: 'http://localhost',
        },
        body: JSON.stringify({ title: m.metadata.title, authorName: m.metadata.authorName }),
      },
      testEnv,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { id: string; model: ThreatModel };
    const seededModel: ThreatModel = {
      ...m,
      metadata: { ...m.metadata, id: created.id, slug: created.model.metadata.slug },
    };
    const putRes = await app.request(
      `/api/models/${created.id}`,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Cookie: sessionCookie,
          Origin: 'http://localhost',
        },
        body: JSON.stringify({
          model: seededModel,
          changeSummary: 'Seed test model',
          baseVersion: 1,
        }),
      },
      testEnv,
    );
    expect(putRes.status, await putRes.clone().text()).toBe(200);
    m.metadata.id = created.id;

    // Insert an AI analysis (marked stale) and an audit log in D1
    await testEnv.DB.prepare(
      `INSERT INTO ai_analyses (id, model_id, model_version_id, input_hash, provider, ai_model, result_json, accepted_ids_json, is_stale, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        'ai-33-1',
        m.metadata.id,
        'ver-placeholder',
        'deadbeefcafebabe1234',
        'workers-ai',
        '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
        JSON.stringify({
          summary: 'Advisory AI summary for export.',
          topRisks: [{ title: 'DB Exposure', attackChain: 'GW -> DB', severity: 'high', citedIds: [] }],
          coverageGaps: [{ gap: 'Missing WAF', recommendation: 'Add WAF', citedIds: [] }],
          contradictions: [{ issue: 'Low likelihood vs open', detail: 'Check rating' }],
          actionPlan: [
            {
              id: 'act-33-1',
              title: 'Enforce mTLS rotation',
              effort: 'medium',
              riskReduction: 'high',
              recommendation: 'Rotate client certs every 24h',
            },
          ],
        }),
        '[]',
        1,
        '2026-12-17T06:00:00.000Z',
      )
      .run();

    await testEnv.DB.prepare(
      `INSERT INTO audit_logs (id, model_id, event_type, actor, details_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        'aud-33-1',
        m.metadata.id,
        'model.reviewed',
        'Bob',
        JSON.stringify({ note: 'Initial review completed' }),
        '2026-12-17T06:05:00.000Z',
      )
      .run();

    // GET /api/models/:id attaches D1 aiAnalyses and auditHistory
    const getRes = await app.request(
      `/api/models/${m.metadata.id}`,
      { headers: { Cookie: sessionCookie } },
      testEnv,
    );
    expect(getRes.status).toBe(200);
    const getBody = (await getRes.json()) as { model: ThreatModel };
    expect(getBody.model.aiAnalyses.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(getBody.model.aiAnalyses)).toContain('deadbeefcafebabe1234');
    expect(getBody.model.auditHistory.some((a) => a.event === 'model.reviewed')).toBe(true);

    // Markdown & JSON exports include AI metadata (model, date, hash, stale) and audit history
    const md = exportMarkdown(getBody.model);
    expect(md).toContain('@cf/meta/llama-3.3-70b-instruct-fp8-fast');
    expect(md).toContain('deadbeefcafebabe1234');
    expect(md).toContain('Stale');
    expect(md).toContain('model.reviewed');

    const jsonText = exportModelJson(getBody.model);
    expect(jsonText).toContain('deadbeefcafebabe1234');
    expect(jsonText).toContain('model.reviewed');

    // PDF builder also attaches D1 ai_analyses and audit_logs at export time
    const builtPdf = await buildPdfHtmlForModelId(drizzle(testEnv.DB), m.metadata.id);
    expect(builtPdf).not.toBeNull();
    const pdfHtml = builtPdf?.html ?? '';
    expect(pdfHtml).toContain('deadbeefcafebabe1234');
    expect(pdfHtml).toContain('Stale');
    expect(pdfHtml).toContain('model.reviewed');
  }, 15000);

  it('3.5 requires at least one linked threat on accept and atomically persists both control and accepted status in D1', async () => {
    const app = createApp();
    const m = buildMultiDiagramModel('3');
    const createRes = await app.request(
      '/api/models',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: sessionCookie,
          Origin: 'http://localhost',
        },
        body: JSON.stringify({ title: m.metadata.title, authorName: m.metadata.authorName }),
      },
      testEnv,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { id: string; model: ThreatModel };
    const seededModel: ThreatModel = {
      ...m,
      metadata: { ...m.metadata, id: created.id, slug: created.model.metadata.slug },
    };
    const putRes = await app.request(
      `/api/models/${created.id}`,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Cookie: sessionCookie,
          Origin: 'http://localhost',
        },
        body: JSON.stringify({
          model: seededModel,
          changeSummary: 'Seed test model',
          baseVersion: 1,
        }),
      },
      testEnv,
    );
    expect(putRes.status, await putRes.clone().text()).toBe(200);
    m.metadata.id = created.id;

    const versionRow = await testEnv.DB.prepare(
      'SELECT id FROM model_versions WHERE model_id = ? LIMIT 1',
    )
      .bind(m.metadata.id)
      .first<{ id: string }>();
    if (!versionRow) {
      throw new Error('Expected model version row');
    }

    await testEnv.DB.prepare(
      `INSERT INTO ai_analyses (id, model_id, model_version_id, input_hash, provider, ai_model, result_json, accepted_ids_json, is_stale, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        'ai-35-1',
        m.metadata.id,
        versionRow.id,
        'hash-35',
        'workers-ai',
        '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
        JSON.stringify({
          summary: 'Summary',
          topRisks: [],
          coverageGaps: [],
          contradictions: [],
          actionPlan: [
            {
              id: 'act-35-1',
              title: 'Add Query Allowlist',
              effort: 'low',
              riskReduction: 'high',
              recommendation: 'Restrict gateway SQL queries to allowlisted templates',
            },
          ],
        }),
        '[]',
        0,
        '2026-12-17T06:10:00.000Z',
      )
      .run();

    // Missing or empty threatIds must fail 400
    const badRes = await app.request(
      '/api/ai/analyses/ai-35-1/accept',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: sessionCookie,
          Origin: 'http://localhost',
        },
        body: JSON.stringify({ suggestionId: 'act-35-1', threatIds: [] }),
      },
      testEnv,
    );
    expect(badRes.status).toBe(400);

    // Valid threatIds persists both acceptedIds and new control atomically
    const okRes = await app.request(
      '/api/ai/analyses/ai-35-1/accept',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: sessionCookie,
          Origin: 'http://localhost',
        },
        body: JSON.stringify({ suggestionId: 'act-35-1', threatIds: ['thr-1'] }),
      },
      testEnv,
    );
    expect(okRes.status).toBe(200);

    // Reload model and analyses from D1 and verify both persisted
    const reloadModel = await app.request(
      `/api/models/${m.metadata.id}`,
      { headers: { Cookie: sessionCookie } },
      testEnv,
    );
    const reloaded = (await reloadModel.json()) as { model: ThreatModel };
    const addedControl = reloaded.model.controls.find((c) => c.title === 'Add Query Allowlist');
    expect(addedControl).toBeDefined();
    expect(addedControl?.threatIds).toEqual(['thr-1']);

    const reloadAnalyses = await app.request(
      `/api/ai/analyses/${m.metadata.id}`,
      { headers: { Cookie: sessionCookie } },
      testEnv,
    );
    const analysesBody = (await reloadAnalyses.json()) as {
      analyses: Array<{ id: string; acceptedIds: string[] }>;
    };
    expect(analysesBody.analyses[0].acceptedIds).toContain('act-35-1');
  });

  it('3.6 validates CycloneDX TM-BOM and OTM outputs against pinned schemas and uses real OTM data instead of hard-coded defaults', () => {
    const m = buildMultiDiagramModel();
    const cdx = exportCycloneDxTmBom(m);
    const cdxParsed = CycloneDxTmBomSchema.safeParse(cdx);
    expect(cdxParsed.success).toBe(true);
    expect(cdx.specVersion).toBe('2.0-dev');
    expect(cdx.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/i);

    const otm = exportOtm(m);
    const otmParsed = OtmSchema.safeParse(otm);
    expect(otmParsed.success).toBe(true);
    expect(otm.otmVersion).toBe('0.2.0');
    // thr-1 has inherent score 20 and residual score 4 => 80% risk reduction (not hard-coded 50)
    expect(otm.mitigations[0].riskReduction).toBe(80);
    // trustRating must be derived from boundary/model risk, not hard-coded 5
    expect(otm.trustZones[0].risk.trustRating).not.toBe(5);
  });
});
