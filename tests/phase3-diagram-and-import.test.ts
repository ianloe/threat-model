import { describe, it, expect, beforeAll } from 'vitest';
import { env } from 'cloudflare:test';
import { recommendMethods, createEmptyThreatModel } from '../src/shared/model-schema';
import { lintDiagram, computeBoundaryCrossings } from '../src/shared/diagram-lint';
import { diffDiagrams } from '../src/shared/diagram-diff';
import { previewDiagramImport } from '../src/shared/importers';
import { signSessionToken } from '../src/worker/crypto';
import { createApp } from '../src/worker/index';
import type { Env } from '../src/worker/types';

describe('Method Selector', () => {
  it('recommends MAESTRO for agentic AI and LINDDUN for PDPA / restricted assets', () => {
    const rec = recommendMethods({
      architectureTypes: ['api', 'agentic'],
      complianceObligations: ['PDPA'],
      assets: [
        {
          id: 'a1',
          name: 'User Records',
          classification: 'restricted',
          criticality: 'critical',
          description: '',
        },
      ],
    });
    expect(rec.recommended).toContain('STRIDE');
    expect(rec.recommended).toContain('MAESTRO');
    expect(rec.recommended).toContain('LINDDUN');
    expect(rec.recommended).toContain('ATTACK_TREE');
    expect(rec.recommended).not.toContain('DREAD');
  });
});

describe('Diagram Linting & Diffing', () => {
  it('flags boundary-crossing flows without authentication and AI nodes outside boundaries', () => {
    const diagram = {
      id: 'd1',
      name: 'Context',
      level: 'context' as const,
      nodes: [
        {
          id: 'b1',
          kind: 'trust_boundary' as const,
          label: 'VPC',
          description: '',
          position: { x: 0, y: 0 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
        {
          id: 'n1',
          kind: 'external_entity' as const,
          label: 'User',
          description: '',
          position: { x: 10, y: 10 },
          properties: { authentication: '', encryption: '', dataClassification: 'public' },
        },
        {
          id: 'n2',
          kind: 'llm' as const,
          label: 'Core LLM',
          description: '',
          parentId: 'b1',
          position: { x: 50, y: 50 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
        {
          id: 'n3',
          kind: 'agent' as const,
          label: 'Unbounded Agent',
          description: '',
          position: { x: 300, y: 50 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
      ],
      edges: [
        {
          id: 'e1',
          source: 'n1',
          target: 'n2',
          label: 'Prompt',
          protocol: 'HTTPS',
          dataClassification: 'internal',
          authentication: '',
          encryption: 'TLS 1.3',
          crossesBoundary: false,
        },
      ],
    };

    const checked = computeBoundaryCrossings(diagram.nodes, diagram.edges);
    expect(checked[0]?.crossesBoundary).toBe(true);

    const findings = lintDiagram(diagram);
    expect(findings.some((f) => f.rule === 'LINT-BOUNDARY-AUTH')).toBe(true);
    expect(findings.some((f) => f.rule === 'LINT-AI-BOUNDARY')).toBe(true);
  });

  it('computes added, removed, and changed elements between diagram versions', () => {
    const before = {
      id: 'd1',
      name: 'Context',
      level: 'context' as const,
      nodes: [
        {
          id: 'n1',
          kind: 'process' as const,
          label: 'API',
          description: '',
          position: { x: 0, y: 0 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
      ],
      edges: [],
    };
    const firstNode = before.nodes[0];
    if (!firstNode) throw new Error('missing node');
    const after = {
      ...before,
      nodes: [
        { ...firstNode, label: 'Gateway API' },
        {
          id: 'n2',
          kind: 'datastore' as const,
          label: 'D1',
          description: '',
          position: { x: 200, y: 0 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
      ],
    };
    const diff = diffDiagrams(before, after);
    expect(diff.changedNodes).toHaveLength(1);
    expect(diff.addedNodes).toHaveLength(1);
  });
});

describe('Architecture Importers & Sanitisation', () => {
  it('parses Mermaid, OpenAPI, Terraform, Docker/K8s, Threat Dragon, OTM, and CycloneDX safely', () => {
    const mermaid = previewDiagramImport(
      'mermaid',
      'flowchart LR\nsubgraph VPC\nA[Web<script>alert(1)</script>] -->|HTTPS| B[API]\nend',
    );
    expect(mermaid.nodes.length).toBeGreaterThanOrEqual(3);
    expect(mermaid.nodes.some((n) => n.label.includes('<script>'))).toBe(false);

    const openapi = previewDiagramImport(
      'openapi',
      JSON.stringify({ info: { title: 'Studio' }, paths: { '/models': {} } }),
    );
    expect(openapi.nodes.length).toBeGreaterThanOrEqual(3);

    const tf = previewDiagramImport(
      'terraform',
      'resource "cloudflare_d1_database" "main" {}\nresource "aws_iam_role" "app" {}',
    );
    expect(tf.nodes).toHaveLength(2);

    const docker = previewDiagramImport('docker_k8s', 'services:\n  api:\n  postgres:\n');
    expect(docker.nodes).toHaveLength(2);

    const td = previewDiagramImport(
      'threat_dragon',
      JSON.stringify({
        detail: {
          diagrams: [
            {
              cells: [
                { id: 'c1', shape: 'actor', data: { name: 'User', type: 'tm.Actor' } },
                { id: 'c2', shape: 'store', data: { name: 'DB', type: 'tm.Store' } },
                { id: 'f1', shape: 'flow', source: { cell: 'c1' }, target: { cell: 'c2' } },
              ],
            },
          ],
        },
      }),
    );
    expect(td.nodes).toHaveLength(2);
    expect(td.edges).toHaveLength(1);

    const otm = previewDiagramImport(
      'otm',
      JSON.stringify({
        trustZones: [{ id: 'tz1', name: 'DMZ' }],
        components: [{ id: 'c1', name: 'Proxy', parent: { trustZone: 'tz1' } }],
        dataflows: [],
      }),
    );
    expect(otm.nodes).toHaveLength(2);

    const cdx = previewDiagramImport(
      'cyclonedx',
      JSON.stringify({
        components: [
          { 'bom-ref': 'app', name: 'App', type: 'application' },
          { 'bom-ref': 'db', name: 'Database', type: 'data' },
        ],
        dependencies: [{ ref: 'app', dependsOn: ['db'] }],
      }),
    );
    expect(cdx.nodes).toHaveLength(2);
    expect(cdx.edges).toHaveLength(1);
  });
});

describe('Models Persistence API (D1)', () => {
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
    testEnv = { ...workerEnv, SESSION_SIGNING_KEY: signingKey };
    const token = await signSessionToken(signingKey);
    sessionCookie = `tms_session=${token}`;
  });

  it('creates, reads, and saves a new version of a threat model in D1', async () => {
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
        body: JSON.stringify({ title: 'Payment Gateway', authorName: 'Ian Loe' }),
      },
      testEnv,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      id: string;
      model: ReturnType<typeof createEmptyThreatModel>;
    };

    const firstDiag = created.model.diagrams[0];
    if (!firstDiag) throw new Error('missing diagram');
    const updated = {
      ...created.model,
      diagrams: [
        {
          ...firstDiag,
          nodes: [
            {
              id: 'n1',
              kind: 'process' as const,
              label: 'Checkout API',
              description: '',
              position: { x: 120, y: 120 },
              properties: { authentication: 'JWT', encryption: 'TLS 1.3', dataClassification: 'confidential' },
            },
          ],
        },
      ],
    };

    const putRes = await app.request(
      `http://localhost/api/models/${created.id}`,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://localhost',
          Cookie: sessionCookie,
        },
        body: JSON.stringify({ model: updated, baseVersion: 1, changeSummary: 'Added Checkout API' }),
      },
      testEnv,
    );
    expect(putRes.status).toBe(200);
    const saved = (await putRes.json()) as { versionNumber: number };
    expect(saved.versionNumber).toBe(2);

    const getRes = await app.request(
      `http://localhost/api/models/${created.id}`,
      { headers: { Cookie: sessionCookie } },
      testEnv,
    );
    expect(getRes.status).toBe(200);
    const loaded = (await getRes.json()) as { versionNumber: number; versions: unknown[] };
    expect(loaded.versionNumber).toBe(2);
    expect(loaded.versions).toHaveLength(2);

    const delRes = await app.request(
      `http://localhost/api/models/${created.id}`,
      {
        method: 'DELETE',
        headers: { Origin: 'http://localhost', Cookie: sessionCookie },
      },
      testEnv,
    );
    expect(delRes.status).toBe(200);

    const afterDel = await app.request(
      `http://localhost/api/models/${created.id}`,
      { headers: { Cookie: sessionCookie } },
      testEnv,
    );
    expect(afterDel.status).toBe(404);
  });
});
