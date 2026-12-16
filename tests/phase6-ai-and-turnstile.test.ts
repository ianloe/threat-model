import { describe, it, expect, beforeAll, vi } from 'vitest';
import { env } from 'cloudflare:test';
import {
  AiAnalysisOutputSchema,
  buildRedactedAiPayload,
  redactSecrets,
  verifyCitedIdsAgainstPacks,
} from '../src/shared/ai-analysis';
import { loadBundledPacks } from '../src/packs/loader';
import { getWorkedSampleModels } from '../src/shared/sample-models';
import { signSessionToken } from '../src/worker/crypto';
import { createApp } from '../src/worker/index';
import { OpenRouterAiProvider } from '../src/worker/ai-provider';
import type { Env } from '../src/worker/types';

describe('AI Secret Redaction & Citation Verification', () => {
  it('redacts secret tokens and flags unknown catalogue IDs', () => {
    const { redacted, count } = redactSecrets(
      'key=sk-1234567890abcdef123456 and Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
    );
    expect(count).toBe(2);
    expect(redacted).not.toContain('sk-1234567890');

    const registry = loadBundledPacks();
    const parsed = AiAnalysisOutputSchema.parse({
      summary: 'Model reviewed.',
      topRisks: [
        {
          title: 'Prompt injection',
          attackChain: 'User -> LLM -> MCP',
          severity: 'critical',
          citedIds: ['LLM01:2025', 'LLM99:2099'],
        },
      ],
      coverageGaps: [],
      contradictions: [],
      actionPlan: [
        {
          id: 'act-1',
          title: 'Add MCP approval gate',
          effort: 'medium',
          riskReduction: 'high',
          recommendation: 'Require explicit user approval for write tools.',
        },
      ],
    });

    const check = verifyCitedIdsAgainstPacks(parsed, registry, getWorkedSampleModels({})[2]);
    expect(check.verifiedIds).toContain('LLM01:2025');
    expect(check.unknownIds).toContain('LLM99:2099');
    expect(check.unknownIds).not.toContain('n-llm');
  });

  it('redacts sample models cleanly for AI submission', () => {
    const samples = getWorkedSampleModels({ 'owasp-top10-2025': '2025' });
    for (const sample of samples) {
      const { payloadText } = buildRedactedAiPayload(sample);
      expect(payloadText).toContain(sample.metadata.title);
    }
  });
});

describe('Turnstile Gate Before Every LLM Call', () => {
  let testEnv: Env;
  let sessionCookie = '';
  const aiRunSpy = vi.fn(async () => ({
    response: JSON.stringify({
      summary: 'Strong baseline with shared-password limitations noted.',
      topRisks: [
        {
          title: 'Prompt injection',
          attackChain: 'Untrusted import -> LLM',
          severity: 'high',
          citedIds: ['LLM01:2025'],
        },
      ],
      coverageGaps: [],
      contradictions: [],
      actionPlan: [
        {
          id: 'ap-1',
          title: 'Add automated regression test',
          effort: 'low',
          riskReduction: 'medium',
          recommendation: 'Verify secret redaction in CI.',
        },
      ],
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
    const signingKey = 'phase6-test-signing-key-32-bytes!';
    testEnv = {
      ...workerEnv,
      SESSION_SIGNING_KEY: signingKey,
      TURNSTILE_SECRET: '1x0000000000000000000000000000000AA',
      TURNSTILE_HOSTNAMES: 'localhost',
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

  it('never calls LLM when Turnstile token is missing, invalid, or wrong action', async () => {
    aiRunSpy.mockClear();
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      new Response(
        JSON.stringify({ success: true, action: 'login', hostname: 'localhost' }),
        { status: 200 },
      ),
    );

    try {
      const app = createApp();
      const missingRes = await app.request(
        'http://localhost/api/ai/analyse',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'http://localhost',
            Cookie: sessionCookie,
          },
          body: JSON.stringify({ modelId: 'sample-self-threat-model' }),
        },
        testEnv,
      );
      expect(missingRes.status).toBe(400);
      expect(aiRunSpy).not.toHaveBeenCalled();

      const wrongActionRes = await app.request(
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
            turnstileToken: 'tok-wrong-action',
          }),
        },
        testEnv,
      );
      expect(wrongActionRes.status).toBe(403);
      expect(aiRunSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('executes AI analysis when Turnstile succeeds for action ai-analysis and stores result', async () => {
    aiRunSpy.mockClear();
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
            turnstileToken: 'tok-valid-ai',
          }),
        },
        testEnv,
      );
      expect(res.status).toBe(200);
      expect(aiRunSpy).toHaveBeenCalledTimes(1);
      const body = (await res.json()) as {
        id: string;
        result: { verifiedIds: string[]; unknownIds: string[] };
      };
      expect(body.result.verifiedIds).toContain('LLM01:2025');
      expect(body.result.unknownIds).toHaveLength(0);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('supports OpenRouter nvidia/nemotron-3-ultra-550b-a55b:free provider', async () => {
    const provider = new OpenRouterAiProvider(
      'test-openrouter-key',
      'nvidia/nemotron-3-ultra-550b-a55b:free',
      async (url, init) => {
        expect(String(url)).toBe('https://openrouter.ai/api/v1/chat/completions');
        const body = JSON.parse(String(init?.body)) as { model: string };
        expect(body.model).toBe('nvidia/nemotron-3-ultra-550b-a55b:free');
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    summary: 'OpenRouter analysis summary.',
                    topRisks: [],
                    coverageGaps: [],
                    contradictions: [],
                    actionPlan: [],
                  }),
                },
              },
            ],
          }),
          { status: 200 },
        );
      },
    );

    const result = await provider.analyse('{"title":"Sample"}');
    expect(result.provider).toBe('openrouter');
    expect(result.aiModel).toBe('nvidia/nemotron-3-ultra-550b-a55b:free');
    expect(result.output.summary).toBe('OpenRouter analysis summary.');
  });
});
