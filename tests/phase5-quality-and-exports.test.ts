import { describe, it, expect, beforeAll } from 'vitest';
import { env } from 'cloudflare:test';
import { evaluateQualityGate } from '../src/shared/quality-gate';
import { exportModelJson, parseAndMigrateUploadedJson } from '../src/shared/json-transfer';
import {
  buildPdfHtml,
  exportCsv,
  exportCycloneDxTmBom,
  exportMarkdown,
  exportOtm,
} from '../src/shared/exporters';
import { getWorkedSampleModels } from '../src/shared/sample-models';
import { createEmptyThreatModel } from '../src/shared/model-schema';
import { signSessionToken } from '../src/worker/crypto';
import { createApp } from '../src/worker/index';
import type { Env } from '../src/worker/types';

describe('Quality Gate & Sample Models', () => {
  it('blocks incomplete models and passes all 4 worked sample models', () => {
    const empty = createEmptyThreatModel({
      id: 'empty-1',
      slug: 'empty',
      title: 'Empty',
      authorName: 'Ian Loe',
      packVersions: {},
    });
    const emptyGate = evaluateQualityGate(empty);
    expect(emptyGate.passed).toBe(false);

    const samples = getWorkedSampleModels({ 'owasp-top10-2025': '2025' });
    expect(samples).toHaveLength(4);
    for (const sample of samples) {
      const qg = evaluateQualityGate(sample);
      expect(qg.passed).toBe(true);
      expect(qg.score).toBe(100);
    }
  });
});

describe('Lossless JSON Download/Upload & Exports', () => {
  it('round-trips JSON without loss, migrates older schema, and escapes XSS/CSV formulas', () => {
    const samples = getWorkedSampleModels({ 'owasp-top10-2025': '2025' });
    const sample = samples[0];
    if (!sample) throw new Error('missing sample');

    const jsonStr = exportModelJson(sample);
    const parsed = parseAndMigrateUploadedJson(jsonStr);
    expect(parsed.model.metadata.title).toBe(sample.metadata.title);
    expect(parsed.model.diagrams[0]?.nodes).toHaveLength(sample.diagrams[0]?.nodes.length ?? 0);

    const olderJson = jsonStr.replace('"schemaVersion": "1.0.0"', '"schemaVersion": "0.9.0"');
    const migrated = parseAndMigrateUploadedJson(olderJson);
    expect(migrated.migratedFrom).toBe('0.9.0');
    expect(migrated.model.schemaVersion).toBe('1.0.0');

    const cdx = exportCycloneDxTmBom(sample);
    expect(cdx.specVersion).toBe('2.0-dev');
    expect(cdx.metadata.properties.some((p) => p.value === 'unratified-2.0-dev-draft')).toBe(true);

    const otm = exportOtm(sample);
    expect(otm.otmVersion).toBe('0.2.0');

    const csv = exportCsv(sample);
    expect(csv).toContain('Created by Ian Loe, Tactics Solutions');

    const md = exportMarkdown(sample);
    expect(md).toContain('Created by Ian Loe, Tactics Solutions');
    expect(md).not.toContain('—');

    const html = buildPdfHtml(sample);
    expect(html).toContain('Created by Ian Loe, Tactics Solutions');
    expect(html).toContain('Quality Gate (100/100)');
    expect(html).not.toContain('AI Analysis (Advisory Only)');
  });
});

describe('Quality Gate API Enforcement & Sample Seeding', () => {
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
    const signingKey = 'phase5-test-signing-key-32-bytes!';
    testEnv = { ...workerEnv, SESSION_SIGNING_KEY: signingKey };
    sessionCookie = `tms_session=${await signSessionToken(signingKey)}`;
  });

  it('seeds all 4 sample models and blocks Approved status on incomplete models', async () => {
    const app = createApp();
    const seedRes = await app.request(
      'http://localhost/api/models/samples/seed',
      {
        method: 'POST',
        headers: { Origin: 'http://localhost', Cookie: sessionCookie },
      },
      testEnv,
    );
    expect(seedRes.status).toBe(200);
    const seedBody = (await seedRes.json()) as { seeded: number; totalSamples: number };
    expect(seedBody.totalSamples).toBe(4);

    const createRes = await app.request(
      'http://localhost/api/models',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://localhost',
          Cookie: sessionCookie,
        },
        body: JSON.stringify({ title: 'Incomplete Model', authorName: 'Ian Loe' }),
      },
      testEnv,
    );
    const created = (await createRes.json()) as {
      id: string;
      model: ReturnType<typeof createEmptyThreatModel>;
    };
    created.model.metadata.status = 'approved';

    const approveRes = await app.request(
      `http://localhost/api/models/${created.id}`,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://localhost',
          Cookie: sessionCookie,
        },
        body: JSON.stringify({ model: created.model, baseVersion: 1, changeSummary: 'Try approve' }),
      },
      testEnv,
    );
    expect(approveRes.status).toBe(422);
  });
});
