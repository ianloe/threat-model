import { describe, it, expect, beforeAll, vi } from 'vitest';
import { env } from 'cloudflare:test';
import { createAiProvider, WorkersAiProvider } from '../src/worker/ai-provider';
import { AiAnalysisOutputSchema } from '../src/shared/ai-analysis';
import { signSessionToken } from '../src/worker/crypto';
import { createApp } from '../src/worker/index';
import type { Env } from '../src/worker/types';

describe('Phase 1: AI Privacy, Provider Selection, Gateway & Server Preview', () => {
  let testEnv: Env;
  let sessionCookie = '';
  const aiRunSpy = vi.fn(async () => ({
    response: JSON.stringify({
      summary: 'Workers AI analysis summary.',
      topRisks: [],
      coverageGaps: [],
      contradictions: [],
      actionPlan: [],
    }),
  }));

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

    const signingKey = 'phase1-test-signing-key-32-bytes!';
    testEnv = {
      ...workerEnv,
      APP_ENV: 'production',
      SESSION_SIGNING_KEY: signingKey,
      TURNSTILE_SITE_KEY: '0x4AAAAAAGynm9MOSnSPIyNj',
      TURNSTILE_SECRET: 'prod-turnstile-secret-mock',
      TURNSTILE_HOSTNAMES: 'localhost',
      AI_GATEWAY_ID: 'threat-model',
      OPENROUTER_API_KEY: 'sk-or-should-be-ignored-when-provider-unset',
      WORKERS_AI_MODEL: '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
      AI: { run: aiRunSpy } as unknown as Ai,
    };
    sessionCookie = `tms_session=${await signSessionToken(signingKey)}`;

    const app = createApp();
    await app.request(
      'http://localhost/api/models/samples/seed',
      {
        method: 'POST',
        headers: { Origin: 'http://localhost', Cookie: sessionCookie },
      },
      testEnv,
    );
  });

  it('1.1 selects Workers AI even when OPENROUTER_API_KEY exists and fails closed on unknown AI_PROVIDER', () => {
    const provider = createAiProvider(testEnv);
    expect(provider).toBeInstanceOf(WorkersAiProvider);

    expect(() =>
      createAiProvider({ ...testEnv, AI_PROVIDER: 'unknown-provider' }),
    ).toThrow(/Unsupported AI_PROVIDER/i);
  });

  it('1.1 refuses AI analysis in production when AI_GATEWAY_ID is missing', async () => {
    aiRunSpy.mockClear();
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      new Response(
        JSON.stringify({ success: true, action: 'ai-analysis', hostname: 'localhost' }),
        { status: 200 },
      ),
    );

    try {
      const app = createApp();
      const noGatewayEnv = { ...testEnv, AI_GATEWAY_ID: '' };
      const res = await app.request(
        'http://localhost/api/ai/analyse',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'http://localhost',
            Cookie: sessionCookie,
          },
          body: JSON.stringify({
            modelId: 'sample-self-threat-model',
            turnstileToken: 'tok-valid',
          }),
        },
        noGatewayEnv,
      );
      expect(res.status).toBe(503);
      expect(aiRunSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('1.1 passes AI Gateway options with collectLog: false and never calls OpenRouter', async () => {
    aiRunSpy.mockClear();
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (String(url).includes('openrouter.ai')) {
        throw new Error('OpenRouter must not be called when AI_PROVIDER is unset');
      }
      return new Response(
        JSON.stringify({ success: true, action: 'ai-analysis', hostname: 'localhost' }),
        { status: 200 },
      );
    });

    try {
      const app = createApp();
      const res = await app.request(
        'http://localhost/api/ai/analyse',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'http://localhost',
            Cookie: sessionCookie,
          },
          body: JSON.stringify({
            modelId: 'sample-self-threat-model',
            turnstileToken: 'tok-valid',
          }),
        },
        testEnv,
      );
      expect(res.status).toBe(200);
      expect(aiRunSpy).toHaveBeenCalledTimes(1);
      const thirdArg = aiRunSpy.mock.calls[0]?.[2];
      expect(thirdArg).toEqual({
        gateway: {
          id: 'threat-model',
          skipCache: true,
          collectLog: false,
        },
      });
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('1.1 returns a clear 429 message when Workers AI daily free allocation is exhausted', async () => {
    aiRunSpy.mockRejectedValueOnce(new Error('429 Daily neuron allocation exceeded'));
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      new Response(
        JSON.stringify({ success: true, action: 'ai-analysis', hostname: 'localhost' }),
        { status: 200 },
      ),
    );

    try {
      const app = createApp();
      const res = await app.request(
        'http://localhost/api/ai/analyse',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'http://localhost',
            Cookie: sessionCookie,
          },
          body: JSON.stringify({
            modelId: 'sample-self-threat-model',
            turnstileToken: 'tok-valid',
          }),
        },
        testEnv,
      );
      expect(res.status).toBe(429);
      const body = (await res.json()) as { error: string };
      expect(body.error.toLowerCase()).toContain('daily');
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('1.2 & 1.3 expose honest AI config and server-built preview matching the sent payload', async () => {
    const app = createApp();
    const cfgRes = await app.request(
      'http://localhost/api/ai/config',
      { headers: { Cookie: sessionCookie } },
      testEnv,
    );
    expect(cfgRes.status).toBe(200);
    const cfg = (await cfgRes.json()) as {
      provider: string;
      aiModel: string;
      gatewayId: string | null;
      loggingDisabled: boolean;
    };
    expect(cfg.provider).toBe('workers-ai');
    expect(cfg.aiModel).toBe('@cf/meta/llama-3.3-70b-instruct-fp8-fast');
    expect(cfg.gatewayId).toBe('threat-model');
    expect(cfg.loggingDisabled).toBe(true);

    const prevRes = await app.request(
      'http://localhost/api/ai/preview/sample-self-threat-model',
      { headers: { Cookie: sessionCookie } },
      testEnv,
    );
    expect(prevRes.status).toBe(200);
    const preview = (await prevRes.json()) as {
      payloadText: string;
      inputHash: string;
      redactedCount: number;
    };
    expect(preview.payloadText).toContain('Threat Modelling Studio (Self Threat Model)');

    aiRunSpy.mockClear();
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      new Response(
        JSON.stringify({ success: true, action: 'ai-analysis', hostname: 'localhost' }),
        { status: 200 },
      ),
    );
    try {
      const runRes = await app.request(
        'http://localhost/api/ai/analyse',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'http://localhost',
            Cookie: sessionCookie,
          },
          body: JSON.stringify({
            modelId: 'sample-self-threat-model',
            turnstileToken: 'tok-valid',
          }),
        },
        testEnv,
      );
      expect(runRes.status).toBe(200);
      const runBody = (await runRes.json()) as { inputHash: string };
      expect(runBody.inputHash).toBe(preview.inputHash);
      const callInput = aiRunSpy.mock.calls[0]?.[1] as unknown as {
        messages: Array<{ content: string }>;
      };
      expect(callInput.messages[1]?.content).toContain(preview.payloadText);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('normalises string items and null arrays from Workers AI structured output', () => {
    const parsed = AiAnalysisOutputSchema.parse({
      summary: 'Executive summary.',
      topRisks: ['Unauthenticated boundary crossing'],
      coverageGaps: ['Missing rate limit on login'],
      contradictions: null,
      actionPlan: ['Enforce mTLS', 'Add WAF rules'],
    });
    expect(parsed.topRisks[0].title).toBe('Unauthenticated boundary crossing');
    expect(parsed.coverageGaps[0].gap).toBe('Missing rate limit on login');
    expect(parsed.contradictions).toEqual([]);
    expect(parsed.actionPlan).toHaveLength(2);
    expect(parsed.actionPlan[0].title).toBe('Enforce mTLS');
  });
});
