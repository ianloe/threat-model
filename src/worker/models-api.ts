import { Hono } from 'hono';
import { drizzle } from 'drizzle-orm/d1';
import { and, asc, desc, eq } from 'drizzle-orm';
import { z } from 'zod';
import type { Env } from './types';
import { aiAnalyses, auditLogs, models, modelVersions } from '../db/schema';
import { createEmptyThreatModel, ThreatModelSchema, type ThreatModel } from '../shared/model-schema';
import { repairDiagramReferences, validateDiagramReferences } from '../shared/diagram-lint';
import { evaluateQualityGate } from '../shared/quality-gate';
import { getWorkedSampleModels } from '../shared/sample-models';
import { loadBundledPacks } from '../packs/loader';
import { sha256Hex } from './crypto';

const MAX_MODEL_BYTES = 5 * 1024 * 1024;
const D1_ROW_SOFT_LIMIT = 1_500_000;

const CreateModelRequestSchema = z.object({
  title: z.string().min(1).max(200),
  authorName: z.string().min(1).max(120),
});

function slugify(input: string): string {
  const base = input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
  return base || 'threat-model';
}

export async function attachHistoryAndAnalyses(
  db: ReturnType<typeof drizzle>,
  modelId: string,
  model: ThreatModel,
): Promise<ThreatModel> {
  const [aiRows, auditRows] = await Promise.all([
    db
      .select()
      .from(aiAnalyses)
      .where(eq(aiAnalyses.modelId, modelId))
      .orderBy(asc(aiAnalyses.createdAt))
      .all(),
    db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.modelId, modelId))
      .orderBy(asc(auditLogs.createdAt))
      .all(),
  ]);

  const hydratedAi = aiRows.map((r) => {
    const parsed = JSON.parse(r.resultJson) as Record<string, unknown>;
    return {
      id: r.id,
      aiModel: r.aiModel,
      provider: r.provider,
      inputHash: r.inputHash,
      isStale: Boolean(r.isStale),
      acceptedIds: JSON.parse(r.acceptedIdsJson) as string[],
      createdAt: r.createdAt,
      ...parsed,
    };
  });

  const dbAudit = auditRows.map((r) => ({
    timestamp: r.createdAt,
    actor: r.actor,
    event: r.eventType,
    detail: r.detailsJson,
  }));

  const mergedAudit =
    dbAudit.length > 0 ? dbAudit : model.auditHistory;

  return {
    ...model,
    aiAnalyses: hydratedAi.length > 0 ? hydratedAi : model.aiAnalyses,
    auditHistory: mergedAudit,
  };
}

export function registerModelsRoutes(app: Hono<{ Bindings: Env }>) {
  app.post('/api/models/samples/seed', async (c) => {
    const db = drizzle(c.env.DB);
    const registry = loadBundledPacks();
    const samples = getWorkedSampleModels(registry.packVersions);
    let seeded = 0;

    for (const sample of samples) {
      const existing = await db.select().from(models).where(eq(models.id, sample.metadata.id)).get();
      if (existing) continue;

      const versionId = crypto.randomUUID();
      const serialised = JSON.stringify(sample);
      const contentHash = await sha256Hex(serialised);
      const qg = evaluateQualityGate(sample);
      const now = sample.metadata.createdAt;

      await db.insert(models).values({
        id: sample.metadata.id,
        slug: sample.metadata.slug,
        title: sample.metadata.title,
        status: sample.metadata.status,
        schemaVersion: sample.schemaVersion,
        currentVersionId: versionId,
        authorName: sample.metadata.authorName,
        reviewerName: sample.metadata.reviewerName ?? null,
        qualityScore: qg.score,
        isStale: 0,
        isSample: 1,
        createdAt: now,
        updatedAt: now,
      });

      await db.insert(modelVersions).values({
        id: versionId,
        modelId: sample.metadata.id,
        versionNumber: 1,
        contentJson: serialised,
        r2Key: null,
        contentHash,
        changeSummary: 'Seeded worked sample model',
        createdBy: sample.metadata.authorName,
        createdAt: now,
      });
      seeded += 1;
    }

    return c.json({ seeded, totalSamples: samples.length });
  });

  app.post('/api/models', async (c) => {
    const raw = await c.req.json().catch(() => null);
    const parsed = CreateModelRequestSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid model creation payload' }, 400);
    }

    const db = drizzle(c.env.DB);
    const id = crypto.randomUUID();
    const versionId = crypto.randomUUID();
    const slug = `${slugify(parsed.data.title)}-${id.slice(0, 8)}`;
    const registry = loadBundledPacks();

    const modelDoc = createEmptyThreatModel({
      id,
      slug,
      title: parsed.data.title,
      authorName: parsed.data.authorName,
      packVersions: registry.packVersions,
    });

    const jsonText = JSON.stringify(modelDoc);
    const contentHash = await sha256Hex(jsonText);
    const now = modelDoc.metadata.createdAt;

    await db.insert(models).values({
      id,
      slug,
      title: parsed.data.title,
      status: 'draft',
      schemaVersion: '1.0.0',
      currentVersionId: versionId,
      authorName: parsed.data.authorName,
      qualityScore: 0,
      isStale: 0,
      isSample: 0,
      createdAt: now,
      updatedAt: now,
    });

    await db.insert(modelVersions).values({
      id: versionId,
      modelId: id,
      versionNumber: 1,
      contentJson: jsonText,
      r2Key: null,
      contentHash,
      changeSummary: 'Initial creation',
      createdBy: parsed.data.authorName,
      createdAt: now,
    });

    await db
      .update(aiAnalyses)
      .set({ isStale: 1 })
      .where(eq(aiAnalyses.modelId, id));

    await db.insert(auditLogs).values({
      id: crypto.randomUUID(),
      modelId: id,
      eventType: 'model.create',
      actor: parsed.data.authorName,
      detailsJson: JSON.stringify({ title: parsed.data.title }),
      createdAt: now,
    });

    return c.json({ id, model: modelDoc, versionNumber: 1 }, 201);
  });

  app.get('/api/models/:id', async (c) => {
    const id = c.req.param('id');
    const db = drizzle(c.env.DB);
    const row = await db.select().from(models).where(eq(models.id, id)).get();
    if (!row || !row.currentVersionId) {
      return c.json({ error: 'Model not found' }, 404);
    }

    const version = await db
      .select()
      .from(modelVersions)
      .where(eq(modelVersions.id, row.currentVersionId))
      .get();

    if (!version) {
      return c.json({ error: 'Model version not found' }, 404);
    }

    let contentText = version.contentJson;
    if (!contentText && version.r2Key && c.env.R2) {
      const obj = await c.env.R2.get(version.r2Key);
      contentText = obj ? await obj.text() : null;
    }

    if (!contentText) {
      return c.json({ error: 'Model content unavailable' }, 404);
    }

    const versionsList = await db
      .select({
        id: modelVersions.id,
        versionNumber: modelVersions.versionNumber,
        contentHash: modelVersions.contentHash,
        changeSummary: modelVersions.changeSummary,
        createdBy: modelVersions.createdBy,
        createdAt: modelVersions.createdAt,
      })
      .from(modelVersions)
      .where(eq(modelVersions.modelId, id))
      .orderBy(desc(modelVersions.versionNumber))
      .all();

    const parsedModel = JSON.parse(contentText) as ThreatModel;
    const repairedWarnings: string[] = [];
    const repairedDiagrams = parsedModel.diagrams.map((diag) => {
      const res = repairDiagramReferences(diag);
      repairedWarnings.push(...res.warnings);
      return res.diagram;
    });

    const hydrated = await attachHistoryAndAnalyses(db, id, {
      ...parsedModel,
      diagrams: repairedDiagrams,
    });

    return c.json({
      model: hydrated,
      versionNumber: version.versionNumber,
      versions: versionsList,
      repairedWarnings,
    });
  });

  app.put('/api/models/:id', async (c) => {
    const id = c.req.param('id');
    const contentLength = Number(c.req.header('content-length') ?? 0);
    if (contentLength > MAX_MODEL_BYTES) {
      return c.json({ error: 'Payload exceeds 5 MB limit' }, 413);
    }

    const bodyText = await c.req.text();
    if (new TextEncoder().encode(bodyText).byteLength > MAX_MODEL_BYTES) {
      return c.json({ error: 'Payload exceeds 5 MB limit' }, 413);
    }

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(bodyText);
    } catch {
      return c.json({ error: 'Invalid JSON payload' }, 400);
    }

    const UpdatePayloadSchema = z.object({
      model: ThreatModelSchema,
      baseVersion: z.number().int().positive(),
      changeSummary: z.string().min(1).max(300).default('Save'),
      actorName: z.string().min(1).max(120).optional(),
    });

    const parsed = UpdatePayloadSchema.safeParse(rawJson);
    if (!parsed.success) {
      return c.json({ error: 'Schema validation failed', issues: parsed.error.issues }, 400);
    }

    const referenceErrors: string[] = [];
    for (const diag of parsed.data.model.diagrams) {
      referenceErrors.push(...validateDiagramReferences(diag));
    }
    if (referenceErrors.length > 0) {
      return c.json(
        {
          error: referenceErrors[0] ?? 'Diagram contains invalid element references.',
          referenceErrors,
        },
        400,
      );
    }

    const db = drizzle(c.env.DB);
    const existing = await db.select().from(models).where(eq(models.id, id)).get();
    if (!existing || !existing.currentVersionId) {
      return c.json({ error: 'Model not found' }, 404);
    }

    const latestVersion = await db
      .select()
      .from(modelVersions)
      .where(eq(modelVersions.modelId, id))
      .orderBy(desc(modelVersions.versionNumber))
      .get();

    const currentVersionNum = latestVersion?.versionNumber ?? 0;
    if (parsed.data.baseVersion !== currentVersionNum) {
      return c.json(
        {
          error: `Save conflict: model is currently at version ${currentVersionNum}, but you edited version ${parsed.data.baseVersion}.`,
          latestVersionNumber: currentVersionNum,
        },
        409,
      );
    }

    let prevContentText = latestVersion?.contentJson ?? null;
    if (!prevContentText && latestVersion?.r2Key && c.env.R2) {
      const prevObj = await c.env.R2.get(latestVersion.r2Key);
      prevContentText = prevObj ? await prevObj.text() : null;
    }

    let nextIsStale = existing.isStale;
    let nextStatus = parsed.data.model.metadata.status;
    if (prevContentText) {
      const prevModel = JSON.parse(prevContentText) as ThreatModel;
      const diagramOrScopeChanged =
        JSON.stringify(prevModel.diagrams) !== JSON.stringify(parsed.data.model.diagrams) ||
        JSON.stringify(prevModel.scope) !== JSON.stringify(parsed.data.model.scope);
      const wasReviewedOrApproved =
        existing.status === 'approved' || Boolean(existing.reviewerName);
      if (diagramOrScopeChanged && wasReviewedOrApproved) {
        nextIsStale = 1;
        if (nextStatus === 'approved') {
          nextStatus = 'in_review';
        }
      }
    }

    const modelToValidate: ThreatModel = {
      ...parsed.data.model,
      metadata: {
        ...parsed.data.model.metadata,
        status: nextStatus,
      },
    };

    const qg = evaluateQualityGate(modelToValidate, Boolean(nextIsStale));
    if (nextStatus === 'approved' && !qg.passed) {
      return c.json(
        {
          error: 'Quality Gate blocked Approved status until mandatory checks pass.',
          qualityGate: qg,
        },
        422,
      );
    }

    const nextVersionNum = currentVersionNum + 1;
    const now = new Date().toISOString();
    const actor = parsed.data.actorName ?? modelToValidate.metadata.authorName;

    const updatedModel = {
      ...modelToValidate,
      metadata: {
        ...modelToValidate.metadata,
        id,
        updatedAt: now,
      },
    };

    const serialised = JSON.stringify(updatedModel);
    const contentHash = await sha256Hex(serialised);
    const versionId = crypto.randomUUID();

    let contentJson: string | null = serialised;
    let r2Key: string | null = null;
    if (new TextEncoder().encode(serialised).byteLength > D1_ROW_SOFT_LIMIT) {
      if (!c.env.R2) {
        return c.json({ error: 'Model exceeds D1 row limit and R2 overflow is not configured' }, 413);
      }
      r2Key = `models/${id}/v${nextVersionNum}.json`;
      await c.env.R2.put(r2Key, serialised);
      contentJson = null;
    }

    await db.insert(modelVersions).values({
      id: versionId,
      modelId: id,
      versionNumber: nextVersionNum,
      contentJson,
      r2Key,
      contentHash,
      changeSummary: parsed.data.changeSummary,
      createdBy: actor,
      createdAt: now,
    });

    const updateResult = await db
      .update(models)
      .set({
        title: updatedModel.metadata.title,
        status: updatedModel.metadata.status,
        currentVersionId: versionId,
        reviewerName: updatedModel.metadata.reviewerName ?? null,
        qualityScore: qg.score,
        isStale: nextIsStale,
        updatedAt: now,
      })
      .where(and(eq(models.id, id), eq(models.currentVersionId, existing.currentVersionId)))
      .run();

    if ((updateResult.meta?.changes ?? 0) !== 1) {
      await db.delete(modelVersions).where(eq(modelVersions.id, versionId));
      return c.json(
        {
          error: 'Concurrent save conflict detected. Please reload the latest version.',
          latestVersionNumber: currentVersionNum,
        },
        409,
      );
    }

    await db
      .update(aiAnalyses)
      .set({ isStale: 1 })
      .where(eq(aiAnalyses.modelId, id));

    await db.insert(auditLogs).values({
      id: crypto.randomUUID(),
      modelId: id,
      eventType: 'model.save',
      actor,
      detailsJson: JSON.stringify({
        versionNumber: nextVersionNum,
        changeSummary: parsed.data.changeSummary,
      }),
      createdAt: now,
    });

    return c.json({
      id,
      versionNumber: nextVersionNum,
      contentHash,
      updatedAt: now,
      isStale: Boolean(nextIsStale),
      model: updatedModel,
    });
  });

  app.get('/api/models/:id/versions/:versionId', async (c) => {
    const id = c.req.param('id');
    const versionId = c.req.param('versionId');
    const db = drizzle(c.env.DB);
    const version = await db
      .select()
      .from(modelVersions)
      .where(eq(modelVersions.id, versionId))
      .get();

    if (!version || version.modelId !== id) {
      return c.json({ error: 'Version not found' }, 404);
    }

    let contentText = version.contentJson;
    if (!contentText && version.r2Key && c.env.R2) {
      const obj = await c.env.R2.get(version.r2Key);
      contentText = obj ? await obj.text() : null;
    }

    if (!contentText) {
      return c.json({ error: 'Version content unavailable' }, 404);
    }

    return c.json({
      versionNumber: version.versionNumber,
      model: JSON.parse(contentText),
    });
  });

  app.delete('/api/models/:id', async (c) => {
    const id = c.req.param('id');
    const db = drizzle(c.env.DB);
    const existing = await db.select().from(models).where(eq(models.id, id)).get();
    if (!existing) {
      return c.json({ error: 'Model not found' }, 404);
    }

    if (c.env.R2) {
      const versions = await db
        .select({ r2Key: modelVersions.r2Key })
        .from(modelVersions)
        .where(eq(modelVersions.modelId, id))
        .all();
      for (const v of versions) {
        if (v.r2Key) {
          await c.env.R2.delete(v.r2Key);
        }
      }
    }

    await db.delete(aiAnalyses).where(eq(aiAnalyses.modelId, id));
    await db.delete(modelVersions).where(eq(modelVersions.modelId, id));
    await db.delete(models).where(eq(models.id, id));

    await db.insert(auditLogs).values({
      id: crypto.randomUUID(),
      modelId: null,
      eventType: 'model.delete',
      actor: existing.authorName,
      detailsJson: JSON.stringify({ deletedModelId: id, title: existing.title }),
      createdAt: new Date().toISOString(),
    });

    return c.json({ deleted: true, id });
  });
}
