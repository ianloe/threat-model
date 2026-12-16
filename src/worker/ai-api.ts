import type { Hono } from 'hono';
import { drizzle } from 'drizzle-orm/d1';
import { desc, eq } from 'drizzle-orm';
import { z } from 'zod';
import type { Env } from './types';
import { aiAnalyses, auditLogs, models, modelVersions } from '../db/schema';
import { parseAllowedHostnames, verifyTurnstileToken } from './turnstile';
import { sha256Hex } from './crypto';
import { buildRedactedAiPayload, verifyCitedIdsAgainstPacks } from '../shared/ai-analysis';
import { createAiProvider, getAiRuntimeConfig } from './ai-provider';
import { loadBundledPacks } from '../packs/loader';
import type { ThreatModel } from '../shared/model-schema';

const AnalyseRequestSchema = z.object({
  modelId: z.string().min(1),
  turnstileToken: z.string().min(1).max(2048),
});

const AcceptSuggestionSchema = z.object({
  suggestionId: z.string().min(1),
});

const DAILY_AI_LIMIT = 50;

export function registerAiRoutes(app: Hono<{ Bindings: Env }>) {
  app.get('/api/ai/config', (c) => {
    try {
      const cfg = getAiRuntimeConfig(c.env);
      return c.json(cfg);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : 'Invalid AI configuration' },
        500,
      );
    }
  });

  app.get('/api/ai/preview/:modelId', async (c) => {
    const modelId = c.req.param('modelId');
    const db = drizzle(c.env.DB);
    const modelRow = await db.select().from(models).where(eq(models.id, modelId)).get();
    if (!modelRow || !modelRow.currentVersionId) {
      return c.json({ error: 'Threat model not found' }, 404);
    }
    const version = await db
      .select()
      .from(modelVersions)
      .where(eq(modelVersions.id, modelRow.currentVersionId))
      .get();
    if (!version?.contentJson) {
      return c.json({ error: 'Model version unavailable' }, 404);
    }

    const modelDoc = JSON.parse(version.contentJson) as ThreatModel;
    const { payloadText, redactedCount } = buildRedactedAiPayload(modelDoc);
    const inputHash = await sha256Hex(payloadText);

    return c.json({
      modelId: modelRow.id,
      versionId: version.id,
      payloadText,
      redactedCount,
      inputHash,
    });
  });

  app.get('/api/ai/analyses/:modelId', async (c) => {
    const modelId = c.req.param('modelId');
    const db = drizzle(c.env.DB);
    const rows = await db
      .select()
      .from(aiAnalyses)
      .where(eq(aiAnalyses.modelId, modelId))
      .orderBy(desc(aiAnalyses.createdAt))
      .all();

    return c.json({
      analyses: rows.map((r) => ({
        id: r.id,
        modelId: r.modelId,
        modelVersionId: r.modelVersionId,
        inputHash: r.inputHash,
        provider: r.provider,
        aiModel: r.aiModel,
        result: JSON.parse(r.resultJson),
        acceptedIds: JSON.parse(r.acceptedIdsJson),
        isStale: Boolean(r.isStale),
        createdAt: r.createdAt,
      })),
    });
  });

  app.post('/api/ai/analyse', async (c) => {
    const rawBody = await c.req.json().catch(() => null);
    const parsed = AnalyseRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid AI analysis request payload' }, 400);
    }

    const clientIp =
      c.req.header('cf-connecting-ip') ?? c.req.header('x-forwarded-for') ?? null;

    const turnstileResult = await verifyTurnstileToken({
      secret: c.env.TURNSTILE_SECRET ?? '',
      token: parsed.data.turnstileToken,
      remoteIp: clientIp,
      expectedAction: 'ai-analysis',
      expectedHostnames: parseAllowedHostnames(c.env.TURNSTILE_HOSTNAMES),
    });

    if (!turnstileResult.ok) {
      return c.json(
        { error: 'Turnstile verification failed', reason: turnstileResult.reason },
        403,
      );
    }

    const db = drizzle(c.env.DB);
    const todayPrefix = new Date().toISOString().slice(0, 10);
    const recentRuns = await db
      .select({ createdAt: aiAnalyses.createdAt })
      .from(aiAnalyses)
      .all();
    const todayCount = recentRuns.filter((r) => r.createdAt.startsWith(todayPrefix)).length;
    if (todayCount >= DAILY_AI_LIMIT) {
      return c.json({ error: 'Daily AI analysis cap reached' }, 429);
    }

    const modelRow = await db
      .select()
      .from(models)
      .where(eq(models.id, parsed.data.modelId))
      .get();
    if (!modelRow || !modelRow.currentVersionId) {
      return c.json({ error: 'Threat model not found' }, 404);
    }

    const version = await db
      .select()
      .from(modelVersions)
      .where(eq(modelVersions.id, modelRow.currentVersionId))
      .get();
    if (!version?.contentJson) {
      return c.json({ error: 'Model version unavailable' }, 404);
    }

    const modelDoc = JSON.parse(version.contentJson) as ThreatModel;
    const { payloadText, redactedCount } = buildRedactedAiPayload(modelDoc);
    const inputHash = await sha256Hex(payloadText);

    if (c.env.APP_ENV === 'production' && !(c.env.AI_GATEWAY_ID ?? '').trim()) {
      return c.json(
        { error: 'AI Gateway is required in production (AI_GATEWAY_ID is missing).' },
        503,
      );
    }

    let provider;
    try {
      provider = createAiProvider(c.env);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : 'Invalid AI provider configuration' },
        503,
      );
    }

    let aiResult;
    try {
      aiResult = await provider.analyse(payloadText);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'AI analysis provider failed';
      if (/(429|quota|neuron|allocation|rate limit|daily)/i.test(msg)) {
        return c.json(
          {
            error:
              'Workers AI daily free allocation has been used up. Please try again tomorrow or upgrade your Workers AI plan.',
          },
          429,
        );
      }
      return c.json({ error: msg }, 502);
    }
    const registry = loadBundledPacks();
    const citationCheck = verifyCitedIdsAgainstPacks(aiResult.output, registry, modelDoc);

    const analysisId = crypto.randomUUID();
    const now = new Date().toISOString();
    const storedResult = {
      ...aiResult.output,
      redactedCount,
      verifiedIds: citationCheck.verifiedIds,
      modelEntityIds: citationCheck.modelEntityIds,
      unknownIds: citationCheck.unknownIds,
    };

    await db.insert(aiAnalyses).values({
      id: analysisId,
      modelId: modelRow.id,
      modelVersionId: version.id,
      inputHash,
      provider: aiResult.provider,
      aiModel: aiResult.aiModel,
      resultJson: JSON.stringify(storedResult),
      acceptedIdsJson: '[]',
      isStale: 0,
      createdAt: now,
    });

    await db.insert(auditLogs).values({
      id: crypto.randomUUID(),
      modelId: modelRow.id,
      eventType: 'ai.run',
      actor: modelDoc.metadata.authorName,
      detailsJson: JSON.stringify({
        aiModel: aiResult.aiModel,
        inputHash,
        unknownIdsCount: citationCheck.unknownIds.length,
      }),
      createdAt: now,
    });

    return c.json({
      id: analysisId,
      modelId: modelRow.id,
      modelVersionId: version.id,
      inputHash,
      provider: aiResult.provider,
      aiModel: aiResult.aiModel,
      result: storedResult,
      acceptedIds: [],
      isStale: false,
      createdAt: now,
    });
  });

  app.post('/api/ai/analyses/:analysisId/accept', async (c) => {
    const analysisId = c.req.param('analysisId');
    const raw = await c.req.json().catch(() => null);
    const parsed = AcceptSuggestionSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid suggestion acceptance payload' }, 400);
    }

    const db = drizzle(c.env.DB);
    const row = await db
      .select()
      .from(aiAnalyses)
      .where(eq(aiAnalyses.id, analysisId))
      .get();
    if (!row) {
      return c.json({ error: 'Analysis not found' }, 404);
    }

    const accepted = new Set<string>(JSON.parse(row.acceptedIdsJson) as string[]);
    accepted.add(parsed.data.suggestionId);

    await db
      .update(aiAnalyses)
      .set({ acceptedIdsJson: JSON.stringify(Array.from(accepted)) })
      .where(eq(aiAnalyses.id, analysisId));

    return c.json({ acceptedIds: Array.from(accepted) });
  });
}
