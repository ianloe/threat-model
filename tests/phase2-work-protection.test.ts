import { describe, it, expect, beforeAll } from 'vitest';
import { env } from 'cloudflare:test';
import { createEmptyThreatModel } from '../src/shared/model-schema';
import { parseAndMigrateUploadedJson, exportModelJson } from '../src/shared/json-transfer';
import { removeNodeFromDiagram, repairDiagramReferences } from '../src/shared/diagram-lint';
import { signSessionToken } from '../src/worker/crypto';
import { createApp } from '../src/worker/index';
import type { Env } from '../src/worker/types';

describe('Phase 2: Work Protection, Integrity, Concurrency & Lossless JSON', () => {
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
    const signingKey = 'phase2-test-signing-key-32-bytes!';
    testEnv = { ...workerEnv, SESSION_SIGNING_KEY: signingKey };
    sessionCookie = `tms_session=${await signSessionToken(signingKey)}`;
  });

  it('2.1 re-parents children with converted positions, removes connected flows, and flags linked threats', () => {
    const model = createEmptyThreatModel({
      id: 'm-del',
      slug: 'm-del',
      title: 'Delete Test',
      authorName: 'Ian Loe',
      packVersions: {},
    });
    model.diagrams[0] = {
      id: 'diagram-context',
      name: 'Context',
      level: 'context',
      nodes: [
        {
          id: 'b1',
          kind: 'trust_boundary',
          label: 'VPC',
          description: '',
          position: { x: 100, y: 200 },
          size: { width: 400, height: 300 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
        {
          id: 'n1',
          kind: 'process',
          label: 'API',
          description: '',
          parentId: 'b1',
          position: { x: 40, y: 50 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
        {
          id: 'n2',
          kind: 'datastore',
          label: 'DB',
          description: '',
          position: { x: 500, y: 200 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
      ],
      edges: [
        {
          id: 'e1',
          source: 'n1',
          target: 'n2',
          label: 'Query',
          protocol: 'HTTPS',
          dataClassification: 'internal',
          authentication: 'JWT',
          encryption: 'TLS 1.3',
          crossesBoundary: true,
        },
      ],
    };
    model.threats = [
      {
        id: 't1',
        title: 'API Injection',
        method: 'STRIDE',
        contributingMethods: ['STRIDE'],
        ruleId: 'STRIDE-T-03',
        references: [],
        scenario: { actor: 'A', precondition: 'P', action: 'Act', target: 'API', impact: 'I' },
        linkedNodeIds: ['n1'],
        linkedEdgeIds: ['e1'],
        linkedAssetIds: [],
        severity: 'high',
        treatment: { decision: 'mitigate' },
        status: 'verified',
      },
    ];

    const afterBoundaryDel = removeNodeFromDiagram(model, 'diagram-context', 'b1');
    const n1AfterBoundary = afterBoundaryDel.diagrams[0]?.nodes.find((n) => n.id === 'n1');
    expect(n1AfterBoundary?.parentId).toBeUndefined();
    expect(n1AfterBoundary?.position).toEqual({ x: 140, y: 250 });

    const afterNodeDel = removeNodeFromDiagram(afterBoundaryDel, 'diagram-context', 'n1');
    expect(afterNodeDel.diagrams[0]?.edges).toHaveLength(0);
    expect(afterNodeDel.threats).toHaveLength(1);
    expect(afterNodeDel.threats[0]?.needsReview).toBe(true);
    expect(afterNodeDel.threats[0]?.status).toBe('open');
  });

  it('2.1 repairs dangling references on load and rejects invalid references on PUT', async () => {
    const brokenDiag = {
      id: 'd1',
      name: 'Broken',
      level: 'context' as const,
      nodes: [
        {
          id: 'n1',
          kind: 'process' as const,
          label: 'API',
          description: '',
          parentId: 'missing-boundary',
          position: { x: 0, y: 0 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
      ],
      edges: [
        {
          id: 'e-bad',
          source: 'n1',
          target: 'missing-node',
          label: 'Bad',
          protocol: 'HTTPS',
          dataClassification: 'internal',
          authentication: '',
          encryption: 'TLS 1.3',
          crossesBoundary: false,
        },
      ],
    };

    const repaired = repairDiagramReferences(brokenDiag);
    expect(repaired.warnings.length).toBe(2);
    expect(repaired.diagram.nodes[0]?.parentId).toBeUndefined();
    expect(repaired.diagram.edges).toHaveLength(0);

    const app = createApp();
    const createRes = await app.request(
      'http://localhost/api/models',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://localhost',
          Cookie: sessionCookie,
        },
        body: JSON.stringify({ title: 'Ref Check', authorName: 'Ian Loe' }),
      },
      testEnv,
    );
    const created = (await createRes.json()) as {
      id: string;
      model: ReturnType<typeof createEmptyThreatModel>;
    };
    created.model.diagrams[0] = brokenDiag;

    const putRes = await app.request(
      `http://localhost/api/models/${created.id}`,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://localhost',
          Cookie: sessionCookie,
        },
        body: JSON.stringify({
          model: created.model,
          baseVersion: 1,
          changeSummary: 'Invalid refs',
        }),
      },
      testEnv,
    );
    expect(putRes.status).toBe(400);
  });

  it('2.4 enforces baseVersion and returns 409 Conflict on stale concurrent save', async () => {
    const app = createApp();
    const createRes = await app.request(
      'http://localhost/api/models',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://localhost',
          Cookie: sessionCookie,
        },
        body: JSON.stringify({ title: 'Concurrency Test', authorName: 'Ian Loe' }),
      },
      testEnv,
    );
    const created = (await createRes.json()) as {
      id: string;
      model: ReturnType<typeof createEmptyThreatModel>;
    };

    const okSave = await app.request(
      `http://localhost/api/models/${created.id}`,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://localhost',
          Cookie: sessionCookie,
        },
        body: JSON.stringify({
          model: created.model,
          baseVersion: 1,
          changeSummary: 'Save v2',
        }),
      },
      testEnv,
    );
    expect(okSave.status).toBe(200);

    const staleSave = await app.request(
      `http://localhost/api/models/${created.id}`,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://localhost',
          Cookie: sessionCookie,
        },
        body: JSON.stringify({
          model: created.model,
          baseVersion: 1,
          changeSummary: 'Stale overwrite attempt',
        }),
      },
      testEnv,
    );
    expect(staleSave.status).toBe(409);
  });

  it('2.5 preserves =, <, >, newlines, Unicode verbatim and rejects future schema versions', () => {
    const model = createEmptyThreatModel({
      id: 'm-json',
      slug: 'm-json',
      title: 'Lossless JSON',
      authorName: 'Ian Loe',
      packVersions: { 'owasp-top10-2025': '2025' },
    });
    model.scope.assumptions = [
      'connection=encrypted; region=<SG>\nLine 2 with Unicode: 日本語 & émoji',
    ];
    const exported = exportModelJson(model);
    const reimported = parseAndMigrateUploadedJson(exported);
    expect(reimported.model).toEqual(model);

    const futureJson = exported.replace('"schemaVersion": "1.0.0"', '"schemaVersion": "2.0.0"');
    expect(() => parseAndMigrateUploadedJson(futureJson)).toThrow(/Unsupported schemaVersion/i);
  });
});
