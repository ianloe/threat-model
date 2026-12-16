import type { Hono } from 'hono';
import { drizzle } from 'drizzle-orm/d1';
import { eq } from 'drizzle-orm';
import type { Env } from './types';
import { auditLogs, models, modelVersions } from '../db/schema';
import { buildPdfHtml } from '../shared/exporters';
import type { ThreatModel } from '../shared/model-schema';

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

export function registerPdfExportRoute(app: Hono<{ Bindings: Env }>) {
  app.post('/api/models/:id/export/pdf', async (c) => {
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

    if (!version?.contentJson) {
      return c.json({ error: 'Model version unavailable' }, 404);
    }

    const model = JSON.parse(version.contentJson) as ThreatModel;
    const html = buildPdfHtml(model);

    if (!c.env.BROWSER) {
      return c.json({ error: 'Browser Run binding is not available in this environment' }, 503);
    }

    const puppeteerMod = (await import('@cloudflare/puppeteer')) as {
      default: { launch: (binding: Fetcher) => Promise<BrowserRunInstance> };
    };
    const browser = await puppeteerMod.default.launch(c.env.BROWSER);
    try {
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
        actor: model.metadata.authorName,
        detailsJson: JSON.stringify({ versionNumber: version.versionNumber }),
        createdAt: new Date().toISOString(),
      });

      return new Response(new Uint8Array(pdf), {
        status: 200,
        headers: {
          'Content-Type': 'application/pdf',
          'Content-Disposition': `attachment; filename="${model.metadata.slug}.pdf"`,
        },
      });
    } finally {
      await browser.close();
    }
  });
}
