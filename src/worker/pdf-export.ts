import type { Hono } from 'hono';
import { drizzle } from 'drizzle-orm/d1';
import { eq } from 'drizzle-orm';
import type { Env } from './types';
import { auditLogs, models, modelVersions } from '../db/schema';
import { sha256Hex } from './crypto';
import { buildPdfHtml } from '../shared/exporters';
import { attachHistoryAndAnalyses } from './models-api';
import type { ThreatModel } from '../shared/model-schema';

const PDF_RATE_LIMIT_MAX = 20;
const PDF_RATE_WINDOW_MINUTES = 10;

export function sanitisePdfFilename(slug: string): string {
  const safe = slug
    .replace(/[^a-zA-Z0-9_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 80);
  return `${safe || 'threat-model'}.pdf`;
}

interface BrowserRunPage {
  setRequestInterception: (enabled: boolean) => Promise<void>;
  on: (event: 'request', handler: (req: { url: () => string; continue: () => Promise<void>; abort: () => Promise<void> }) => void) => void;
  setContent: (html: string, opts: { waitUntil: 'domcontentloaded' }) => Promise<void>;
  pdf: (opts: { format: 'A4'; printBackground: boolean }) => Promise<Uint8Array>;
}

interface BrowserRunInstance {
  newPage: () => Promise<BrowserRunPage>;
  close: () => Promise<void>;
}

export async function buildPdfHtmlForModelId(
  db: ReturnType<typeof drizzle>,
  id: string,
): Promise<{ html: string; slug: string; authorName: string; versionNumber: number } | null> {
  const row = await db.select().from(models).where(eq(models.id, id)).get();
  if (!row || !row.currentVersionId) {
    return null;
  }

  const version = await db
    .select()
    .from(modelVersions)
    .where(eq(modelVersions.id, row.currentVersionId))
    .get();

  if (!version?.contentJson) {
    return null;
  }

  const parsedModel = JSON.parse(version.contentJson) as ThreatModel;
  const model = await attachHistoryAndAnalyses(db, id, parsedModel);
  const html = buildPdfHtml(model);
  return {
    html,
    slug: model.metadata.slug,
    authorName: model.metadata.authorName,
    versionNumber: version.versionNumber,
  };
}

export function registerPdfExportRoute(app: Hono<{ Bindings: Env }>) {
  app.post('/api/models/:id/export/pdf', async (c) => {
    const id = c.req.param('id');
    const clientIp = c.req.header('cf-connecting-ip') ?? c.req.header('x-forwarded-for') ?? 'unknown';
    const windowBucket = Math.floor(Date.now() / (PDF_RATE_WINDOW_MINUTES * 60_000));
    const pdfRateKey = `pdf:${await sha256Hex(clientIp)}:${windowBucket}`;
    const nowIso = new Date().toISOString();
    const rateRow = await c.env.DB.prepare(
      `INSERT INTO rate_limit_events (key, attempts, locked_until, updated_at)
       VALUES (?, 1, NULL, ?)
       ON CONFLICT(key) DO UPDATE SET
         attempts = rate_limit_events.attempts + 1,
         updated_at = excluded.updated_at
       RETURNING attempts`,
    )
      .bind(pdfRateKey, nowIso)
      .first<{ attempts: number }>();
    if ((rateRow?.attempts ?? 1) > PDF_RATE_LIMIT_MAX) {
      return c.json({ error: 'PDF export rate limit exceeded. Please wait a few minutes.' }, 429);
    }

    const db = drizzle(c.env.DB);
    const built = await buildPdfHtmlForModelId(db, id);
    if (!built) {
      return c.json({ error: 'Model not found' }, 404);
    }

    const { html, slug, authorName, versionNumber } = built;

    if (!c.env.BROWSER) {
      return c.json({ error: 'Browser Run binding is not available in this environment' }, 503);
    }

    const puppeteerMod = (await import('@cloudflare/puppeteer')) as {
      default: { launch: (binding: Fetcher) => Promise<BrowserRunInstance> };
    };
    let browser: BrowserRunInstance | null = null;
    try {
      browser = await puppeteerMod.default.launch(c.env.BROWSER);
      const page = await browser.newPage();
      await page.setRequestInterception(true);
      page.on('request', (req) => {
        const url = req.url();
        if (url.startsWith('data:') || url === 'about:blank') {
          void req.continue();
        } else {
          void req.abort();
        }
      });
      await page.setContent(html, { waitUntil: 'domcontentloaded' });
      const pdf = await page.pdf({
        format: 'A4',
        printBackground: true,
      });

      await db.insert(auditLogs).values({
        id: crypto.randomUUID(),
        modelId: id,
        eventType: 'export.pdf',
        actor: authorName,
        detailsJson: JSON.stringify({ versionNumber }),
        createdAt: new Date().toISOString(),
      });

      return new Response(new Uint8Array(pdf), {
        status: 200,
        headers: {
          'Content-Type': 'application/pdf',
          'Content-Disposition': `attachment; filename="${sanitisePdfFilename(slug)}"`,
        },
      });
    } catch (err) {
      return c.json(
        {
          error:
            err instanceof Error
              ? `PDF rendering failed: ${err.message}`
              : 'PDF rendering failed. Please try again.',
        },
        502,
      );
    } finally {
      if (browser) {
        await browser.close().catch(() => {});
      }
    }
  });
}
