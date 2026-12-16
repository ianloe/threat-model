import { describe, it, expect, beforeAll, vi } from 'vitest';
import { env } from 'cloudflare:test';
import headersText from '../public/_headers?raw';
import { createApp } from '../src/worker/index';
import { hashPassword, signSessionToken } from '../src/worker/crypto';
import type { Env } from '../src/worker/types';
import { createEmptyThreatModel, type ThreatModel } from '../src/shared/model-schema';
import { runDeterministicRulesEngine } from '../src/shared/rules-engine';

describe('Phase 4: Security, Session Revocation, Stale Check, Rate Limits & AI STRIDE', () => {
  let testEnv: Env;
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

    signingKey = 'phase4-test-signing-key-32-bytes!';
    const pwHash = await hashPassword('Correct-Passphrase-2026!');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('turnstile/v0/siteverify')) {
        const bodyText = typeof init?.body === 'string' ? init.body : init?.body?.toString() ?? '';
        const action = bodyText.includes('login') ? 'login' : 'ai-analysis';
        return new Response(
          JSON.stringify({ success: true, action, hostname: 'localhost' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      throw new Error(`Unexpected fetch in test: ${url}`);
    });
    testEnv = {
      ...workerEnv,
      APP_ENV: 'production',
      SESSION_SIGNING_KEY: signingKey,
      AUTH_PASSWORD_HASH: pwHash,
      TURNSTILE_SITE_KEY: '0x4AAAAAAGynm9MOSnSPIyNj',
      TURNSTILE_SECRET: 'prod-turnstile-secret-mock',
      TURNSTILE_HOSTNAMES: 'localhost',
      AI_GATEWAY_ID: 'threat-model',
      WORKERS_AI_MODEL: '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
      AI: {
        run: async () => {
          throw new Error('Simulated Workers AI upstream failure');
        },
      } as unknown as Ai,
    };
  });

  it('4.1 provides public/_headers with CSP, frame, HSTS, referrer and nosniff headers for static pages', () => {
    expect(headersText).toContain('Content-Security-Policy:');
    expect(headersText).toContain('https://challenges.cloudflare.com');
    expect(headersText).toContain('X-Frame-Options: DENY');
    expect(headersText).toContain('X-Content-Type-Options: nosniff');
    expect(headersText).toContain('Referrer-Policy:');
    expect(headersText).toContain('Strict-Transport-Security:');
  });

  it('4.2 revokes session token server-side on logout so old cookies return 401', async () => {
    const app = createApp();
    const token = await signSessionToken(signingKey);
    const cookie = `tms_session=${token}`;

    // Valid before logout
    const okBefore = await app.request(
      '/api/models',
      { headers: { Cookie: cookie } },
      testEnv,
    );
    expect(okBefore.status).toBe(200);

    // Logout revokes token
    const logoutRes = await app.request(
      '/api/auth/logout',
      {
        method: 'POST',
        headers: { Cookie: cookie, Origin: 'http://localhost' },
      },
      testEnv,
    );
    expect(logoutRes.status).toBe(200);

    // Old cookie must now return 401
    const afterLogout = await app.request(
      '/api/models',
      { headers: { Cookie: cookie } },
      testEnv,
    );
    expect(afterLogout.status).toBe(401);

    const sessionRes = await app.request(
      '/api/auth/session',
      { headers: { Cookie: cookie } },
      testEnv,
    );
    const sessionBody = (await sessionRes.json()) as { authenticated: boolean };
    expect(sessionBody.authenticated).toBe(false);
  });

  it('4.5 generates STRIDE threats for llm, agent, tool, and mcp_server elements', () => {
    const m = createEmptyThreatModel({
      id: '00000000-0000-4000-8000-000000000405',
      slug: 'ai-stride-only',
      title: 'Agentic STRIDE Test',
      authorName: 'Alice',
      packVersions: { owasp: '2025' },
    });
    m.scope.selectedMethods = ['STRIDE'];
    m.diagrams[0].nodes = [
      {
        id: 'n-llm',
        kind: 'llm',
        label: 'Core LLM',
        position: { x: 100, y: 100 },
        properties: { authentication: '', encryption: '', dataClassification: 'confidential' },
      },
      {
        id: 'n-agent',
        kind: 'agent',
        label: 'Planner Agent',
        position: { x: 300, y: 100 },
        properties: { authentication: '', encryption: '', dataClassification: 'internal' },
      },
      {
        id: 'n-tool',
        kind: 'tool',
        label: 'Shell Tool',
        position: { x: 500, y: 100 },
        properties: { authentication: '', encryption: '', dataClassification: 'internal' },
      },
      {
        id: 'n-mcp',
        kind: 'mcp_server',
        label: 'Repo MCP Server',
        position: { x: 700, y: 100 },
        properties: { authentication: '', encryption: '', dataClassification: 'internal' },
      },
    ];
    m.diagrams[0].edges = [];

    const result = runDeterministicRulesEngine(m);
    expect(result.threats.length).toBeGreaterThanOrEqual(4);
    for (const nodeId of ['n-llm', 'n-agent', 'n-tool', 'n-mcp']) {
      expect(result.threats.some((t) => t.linkedNodeIds.includes(nodeId))).toBe(true);
    }
  });

  it('4.6 marks an approved/reviewed model stale and resets Approved when diagram or scope changes', async () => {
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
        body: JSON.stringify({ title: 'Stale Check App', authorName: 'Alice' }),
      },
      testEnv,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { id: string; model: ThreatModel };

    // Simulate an approved model in D1
    await testEnv.DB.prepare(
      `UPDATE models SET status = 'approved', reviewer_name = 'Bob', is_stale = 0 WHERE id = ?`,
    )
      .bind(created.id)
      .run();

    // Modify diagram and save
    const modified: ThreatModel = {
      ...created.model,
      metadata: {
        ...created.model.metadata,
        status: 'approved',
        reviewerName: 'Bob',
      },
      diagrams: [
        {
          ...created.model.diagrams[0],
          nodes: [
            {
              id: 'n-new',
              kind: 'process',
              label: 'New Service',
              position: { x: 120, y: 120 },
              properties: { authentication: '', encryption: '', dataClassification: 'internal' },
            },
          ],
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
          model: modified,
          baseVersion: 1,
          changeSummary: 'Added service after approval',
        }),
      },
      testEnv,
    );
    expect(putRes.status).toBe(200);
    const putBody = (await putRes.json()) as { model: ThreatModel; isStale: boolean };
    expect(putBody.isStale).toBe(true);
    expect(putBody.model.metadata.status).toBe('in_review');

    const dbRow = await testEnv.DB.prepare('SELECT status, is_stale FROM models WHERE id = ?')
      .bind(created.id)
      .first<{ status: string; is_stale: number }>();
    expect(dbRow?.is_stale).toBe(1);
    expect(dbRow?.status).toBe('in_review');
  });

  it('4.7 counts failed AI attempts in an atomic daily counter surviving model deletion, and rate-limits PDF exports', async () => {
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
        body: JSON.stringify({ title: 'Counter Survival App', authorName: 'Alice' }),
      },
      testEnv,
    );
    const created = (await createRes.json()) as { id: string };
    const todayKey = `ai_daily:${new Date().toISOString().slice(0, 10)}`;

    // Run AI analyse (which fails upstream with 502)
    const aiRes = await app.request(
      '/api/ai/analyse',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: 'http://localhost',
          'cf-connecting-ip': '203.0.113.47',
        },
        body: JSON.stringify({
          modelId: created.id,
          turnstileToken: 'ai-analysis-dummy-token',
        }),
      },
      testEnv,
    );
    expect(aiRes.status).toBe(502);

    // Delete the model
    const delRes = await app.request(
      `/api/models/${created.id}`,
      {
        method: 'DELETE',
        headers: { Cookie: cookie, Origin: 'http://localhost' },
      },
      testEnv,
    );
    expect(delRes.status).toBe(200);

    // Counter must still be >= 1 in rate_limit_events
    const counterRow = await testEnv.DB.prepare(
      'SELECT attempts FROM rate_limit_events WHERE key = ?',
    )
      .bind(todayKey)
      .first<{ attempts: number }>();
    expect(counterRow?.attempts ?? 0).toBeGreaterThanOrEqual(1);

    // PDF rate limiting: seed rate limit at cap for IP and verify 429
    const pdfCreateRes = await app.request(
      '/api/models',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: 'http://localhost',
        },
        body: JSON.stringify({ title: 'PDF Rate App', authorName: 'Alice' }),
      },
      testEnv,
    );
    const pdfCreated = (await pdfCreateRes.json()) as { id: string };

    // Exceed PDF rate limit by calling repeatedly from same IP
    let got429 = false;
    for (let i = 0; i < 25; i++) {
      const r = await app.request(
        `/api/models/${pdfCreated.id}/export/pdf`,
        {
          method: 'POST',
          headers: {
            Cookie: cookie,
            Origin: 'http://localhost',
            'cf-connecting-ip': '203.0.113.99',
          },
        },
        testEnv,
      );
      if (r.status === 429) {
        got429 = true;
        break;
      }
    }
    expect(got429).toBe(true);
  });

  it('4.8 atomically locks out after 5 failed logins and writes auth.login.locked to audit_logs', async () => {
    const app = createApp();
    for (let i = 0; i < 5; i++) {
      const r = await app.request(
        '/api/auth/login',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'http://localhost',
            'cf-connecting-ip': '198.51.100.48',
          },
          body: JSON.stringify({
            password: 'Wrong-Password!',
            turnstileToken: 'login-dummy-token',
          }),
        },
        testEnv,
      );
      expect(r.status).toBe(401);
    }

    // 6th attempt must be locked out (429)
    const lockedRes = await app.request(
      '/api/auth/login',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'http://localhost',
          'cf-connecting-ip': '198.51.100.48',
        },
        body: JSON.stringify({
          password: 'Correct-Passphrase-2026!',
          turnstileToken: 'login-dummy-token',
        }),
      },
      testEnv,
    );
    expect(lockedRes.status).toBe(429);

    const lockoutLog = await testEnv.DB.prepare(
      `SELECT event_type FROM audit_logs WHERE event_type = 'auth.login.locked' LIMIT 1`,
    ).first<{ event_type: string }>();
    expect(lockoutLog?.event_type).toBe('auth.login.locked');
  });

  it('4.9 sanitises server-side PDF filename', async () => {
    const { sanitisePdfFilename } = await import('../src/worker/pdf-export');
    expect(sanitisePdfFilename('my"bad\r\n../slug!')).toBe('my-bad-slug.pdf');
    expect(sanitisePdfFilename('///...')).toBe('threat-model.pdf');
  });
});
