import { Hono } from 'hono';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';
import { drizzle } from 'drizzle-orm/d1';
import { eq, desc } from 'drizzle-orm';
import { z } from 'zod';
import type { Env } from './types';
import {
  sha256Hex,
  signSessionToken,
  verifyPassword,
  verifySessionToken,
} from './crypto';
import { isTurnstileTestKey, parseAllowedHostnames, verifyTurnstileToken } from './turnstile';
import { csrfOriginMiddleware, securityHeadersMiddleware } from './security';
import { auditLogs, models, rateLimitEvents, revokedSessions } from '../db/schema';
import { loadBundledPacks } from '../packs/loader';
import { registerModelsRoutes } from './models-api';
import { registerPdfExportRoute } from './pdf-export';
import { registerAiRoutes } from './ai-api';

const SESSION_COOKIE_NAME = 'tms_session';
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_SECONDS = 300;

const LoginBodySchema = z.object({
  password: z.string().min(1).max(512),
  turnstileToken: z.string().min(1).max(2048),
});

export function createApp() {
  const app = new Hono<{ Bindings: Env }>();

  app.use('*', securityHeadersMiddleware);
  app.use('/api/*', csrfOriginMiddleware);

  app.get('/api/health', (c) => {
    return c.json({
      ok: true,
      environment: c.env.APP_ENV ?? 'development',
      attribution: 'Created by Ian Loe, Tactics Solutions',
    });
  });

  app.get('/api/auth/config', (c) => {
    const isProd = c.env.APP_ENV === 'production';
    return c.json({
      turnstileSiteKey: isProd
        ? (c.env.TURNSTILE_SITE_KEY ?? '')
        : (c.env.TURNSTILE_SITE_KEY ?? '1x00000000000000000000AA'),
    });
  });

  app.get('/api/auth/session', async (c) => {
    const token = getCookie(c, SESSION_COOKIE_NAME);
    const session = await verifySessionToken(token, c.env.SESSION_SIGNING_KEY ?? '');
    if (!session) {
      return c.json({ authenticated: false });
    }
    if (session.jti) {
      const db = drizzle(c.env.DB);
      const revoked = await db
        .select({ jti: revokedSessions.jti })
        .from(revokedSessions)
        .where(eq(revokedSessions.jti, session.jti))
        .get();
      if (revoked) {
        return c.json({ authenticated: false });
      }
    }
    return c.json({ authenticated: true, expiresAt: session.exp });
  });

  app.post('/api/auth/login', async (c) => {
    const rawBody = await c.req.json().catch(() => null);
    const parsed = LoginBodySchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid login payload' }, 400);
    }

    const db = drizzle(c.env.DB);
    const clientIp = c.req.header('cf-connecting-ip') ?? c.req.header('x-forwarded-for') ?? 'unknown';
    const rateKey = await sha256Hex(`login:${clientIp}`);
    const now = new Date();

    const existingLimit = await db
      .select()
      .from(rateLimitEvents)
      .where(eq(rateLimitEvents.key, rateKey))
      .get();

    if (existingLimit?.lockedUntil && new Date(existingLimit.lockedUntil) > now) {
      return c.json(
        { error: 'Too many failed attempts. Please try again later.' },
        429,
      );
    }

    const isProd = c.env.APP_ENV === 'production';
    const turnstileSecret =
      c.env.TURNSTILE_SECRET ?? (isProd ? '' : '1x0000000000000000000000000000000AA');
    if (
      isProd &&
      (isTurnstileTestKey(turnstileSecret) || isTurnstileTestKey(c.env.TURNSTILE_SITE_KEY ?? ''))
    ) {
      return c.json({ error: 'Turnstile test keys are forbidden in production.' }, 503);
    }

    const turnstileOk = await verifyTurnstileToken({
      secret: turnstileSecret,
      token: parsed.data.turnstileToken,
      remoteIp: clientIp === 'unknown' ? null : clientIp,
      expectedAction: 'login',
      expectedHostnames: parseAllowedHostnames(
        c.env.TURNSTILE_HOSTNAMES ?? (isProd ? '' : 'localhost,127.0.0.1'),
      ),
    });

    if (!turnstileOk.ok) {
      return c.json({ error: 'Bot verification failed' }, 403);
    }

    const passwordValid = await verifyPassword(
      parsed.data.password,
      c.env.AUTH_PASSWORD_HASH ?? '',
    );

    if (!passwordValid) {
      const nowIso = now.toISOString();
      const lockoutIso = new Date(now.getTime() + LOCKOUT_SECONDS * 1000).toISOString();
      const atomicRes = await c.env.DB.prepare(
        `INSERT INTO rate_limit_events (key, attempts, locked_until, updated_at)
         VALUES (?, 1, NULL, ?)
         ON CONFLICT(key) DO UPDATE SET
           attempts = rate_limit_events.attempts + 1,
           locked_until = CASE
             WHEN rate_limit_events.attempts + 1 >= ? THEN ?
             ELSE rate_limit_events.locked_until
           END,
           updated_at = excluded.updated_at
         RETURNING attempts, locked_until`,
      )
        .bind(rateKey, nowIso, MAX_FAILED_ATTEMPTS, lockoutIso)
        .first<{ attempts: number; locked_until: string | null }>();

      const nextAttempts = atomicRes?.attempts ?? 1;

      await db.insert(auditLogs).values({
        id: crypto.randomUUID(),
        modelId: null,
        eventType: 'auth.login.fail',
        actor: 'anonymous',
        detailsJson: JSON.stringify({ attempts: nextAttempts }),
        createdAt: nowIso,
      });

      if (nextAttempts >= MAX_FAILED_ATTEMPTS && atomicRes?.locked_until) {
        await db.insert(auditLogs).values({
          id: crypto.randomUUID(),
          modelId: null,
          eventType: 'auth.login.locked',
          actor: 'anonymous',
          detailsJson: JSON.stringify({ attempts: nextAttempts, lockedUntil: atomicRes.locked_until }),
          createdAt: nowIso,
        });
      }

      return c.json({ error: 'Invalid passphrase' }, 401);
    }

    await db.delete(rateLimitEvents).where(eq(rateLimitEvents.key, rateKey));

    const sessionToken = await signSessionToken(c.env.SESSION_SIGNING_KEY ?? '');
    const isHttps = new URL(c.req.url).protocol === 'https:';

    setCookie(c, SESSION_COOKIE_NAME, sessionToken, {
      httpOnly: true,
      secure: isHttps,
      sameSite: 'Strict',
      path: '/',
      maxAge: 8 * 60 * 60,
    });

    await db.insert(auditLogs).values({
      id: crypto.randomUUID(),
      modelId: null,
      eventType: 'auth.login.ok',
      actor: 'studio-user',
      detailsJson: JSON.stringify({}),
      createdAt: now.toISOString(),
    });

    return c.json({ authenticated: true });
  });

  app.post('/api/auth/logout', async (c) => {
    const token = getCookie(c, SESSION_COOKIE_NAME);
    const session = await verifySessionToken(token, c.env.SESSION_SIGNING_KEY ?? '');
    if (session?.jti) {
      const db = drizzle(c.env.DB);
      await db
        .insert(revokedSessions)
        .values({
          jti: session.jti,
          expiresAt: session.exp,
          revokedAt: new Date().toISOString(),
        })
        .onConflictDoNothing();
    }
    deleteCookie(c, SESSION_COOKIE_NAME, { path: '/' });
    return c.json({ authenticated: false });
  });

  app.use('/api/*', async (c, next) => {
    const path = new URL(c.req.url).pathname;
    if (
      path === '/api/health' ||
      path === '/api/auth/config' ||
      path === '/api/auth/session' ||
      path === '/api/auth/login' ||
      path === '/api/auth/logout'
    ) {
      return next();
    }

    const token = getCookie(c, SESSION_COOKIE_NAME);
    const session = await verifySessionToken(token, c.env.SESSION_SIGNING_KEY ?? '');
    if (!session) {
      return c.json({ error: 'Authentication required' }, 401);
    }
    if (session.jti) {
      const db = drizzle(c.env.DB);
      const revoked = await db
        .select({ jti: revokedSessions.jti })
        .from(revokedSessions)
        .where(eq(revokedSessions.jti, session.jti))
        .get();
      if (revoked) {
        return c.json({ error: 'Session has been revoked' }, 401);
      }
    }

    return next();
  });

  app.get('/api/packs', (c) => {
    const registry = loadBundledPacks();
    return c.json({
      packVersions: registry.packVersions,
      packs: registry.packs,
    });
  });

  app.get('/api/models', async (c) => {
    const db = drizzle(c.env.DB);
    const rows = await db
      .select()
      .from(models)
      .orderBy(desc(models.updatedAt))
      .all();
    return c.json({ models: rows });
  });

  registerModelsRoutes(app);
  registerPdfExportRoute(app);
  registerAiRoutes(app);

  app.all('*', async (c) => {
    if (c.env.ASSETS) {
      return c.env.ASSETS.fetch(c.req.raw);
    }
    return c.text('Not Found', 404);
  });

  return app;
}

const app = createApp();
export default app;
