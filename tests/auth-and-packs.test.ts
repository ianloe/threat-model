import { describe, it, expect, beforeAll, vi } from 'vitest';
import { env } from 'cloudflare:test';
import {
  hashPassword,
  verifyPassword,
  signSessionToken,
  verifySessionToken,
} from '../src/worker/crypto';
import { parseAllowedHostnames, verifyTurnstileToken } from '../src/worker/turnstile';
import { loadBundledPacks } from '../src/packs/loader';
import { createApp } from '../src/worker/index';
import type { Env } from '../src/worker/types';

const MIGRATION_SQL = `
CREATE TABLE IF NOT EXISTS models (
  id TEXT PRIMARY KEY NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  status TEXT DEFAULT 'draft' NOT NULL,
  schema_version TEXT DEFAULT '1.0.0' NOT NULL,
  current_version_id TEXT,
  author_name TEXT NOT NULL,
  reviewer_name TEXT,
  quality_score INTEGER DEFAULT 0 NOT NULL,
  is_stale INTEGER DEFAULT 0 NOT NULL,
  is_sample INTEGER DEFAULT 0 NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY NOT NULL,
  model_id TEXT,
  event_type TEXT NOT NULL,
  actor TEXT NOT NULL,
  details_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_limit_events (
  key TEXT PRIMARY KEY NOT NULL,
  attempts INTEGER DEFAULT 0 NOT NULL,
  locked_until TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revoked_sessions (
  jti TEXT PRIMARY KEY NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at TEXT NOT NULL
);
`;

describe('Crypto & Session Security', () => {
  it('hashes and verifies PBKDF2-SHA256 passphrases at 100,000 iterations', async () => {
    const hash = await hashPassword('correct-horse-battery-staple-2026');
    expect(hash.startsWith('pbkdf2_sha256$100000$')).toBe(true);
    expect(await verifyPassword('correct-horse-battery-staple-2026', hash)).toBe(true);
    expect(await verifyPassword('wrong-passphrase', hash)).toBe(false);
  });

  it('signs and verifies session tokens and rejects tampered or expired ones', async () => {
    const key = 'super-secret-signing-key-for-tests';
    const token = await signSessionToken(key, 1000);
    const verified = await verifySessionToken(token, key, 1050);
    expect(verified?.sub).toBe('studio-user');

    const expired = await verifySessionToken(token, key, 1000 + 8 * 60 * 60 + 1);
    expect(expired).toBeNull();

    const lastChar = token.slice(-1);
    const tampered = `${token.slice(0, -1)}${lastChar === 'X' ? 'Y' : 'X'}`;
    expect(await verifySessionToken(tampered, key, 1050)).toBeNull();
  });
});

describe('Turnstile Verification', () => {
  it('fails closed on missing token, error, action mismatch, or hostname mismatch', async () => {
    const allowed = parseAllowedHostnames('localhost,127.0.0.1');

    const empty = await verifyTurnstileToken({
      secret: 'test-secret',
      token: '',
      remoteIp: null,
      expectedAction: 'login',
      expectedHostnames: allowed,
    });
    expect(empty.ok).toBe(false);

    const wrongAction = await verifyTurnstileToken({
      secret: 'test-secret',
      token: 'tok-123',
      remoteIp: '127.0.0.1',
      expectedAction: 'login',
      expectedHostnames: allowed,
      fetchImpl: async () =>
        new Response(JSON.stringify({ success: true, action: 'ai-analysis', hostname: 'localhost' }), {
          status: 200,
        }),
    });
    expect(wrongAction).toEqual({ ok: false, reason: 'action_mismatch' });

    const wrongHost = await verifyTurnstileToken({
      secret: 'test-secret',
      token: 'tok-123',
      remoteIp: '127.0.0.1',
      expectedAction: 'login',
      expectedHostnames: allowed,
      fetchImpl: async () =>
        new Response(JSON.stringify({ success: true, action: 'login', hostname: 'evil.example' }), {
          status: 200,
        }),
    });
    expect(wrongHost).toEqual({ ok: false, reason: 'hostname_mismatch' });

    const netErr = await verifyTurnstileToken({
      secret: 'test-secret',
      token: 'tok-123',
      remoteIp: '127.0.0.1',
      expectedAction: 'login',
      expectedHostnames: allowed,
      fetchImpl: async () => {
        throw new Error('network down');
      },
    });
    expect(netErr).toEqual({ ok: false, reason: 'siteverify_error' });
  });
});

describe('Data Pack Loader', () => {
  it('validates bundled packs with Zod and resolves entries by ID and year', () => {
    const registry = loadBundledPacks();
    expect(registry.packs.length).toBeGreaterThanOrEqual(3);
    expect(registry.packVersions['owasp-top10-2025']).toBe('2025');
    const found = registry.findEntry('A01:2025', 2025);
    expect(found?.entry.title).toBe('Broken Access Control');
  });
});

describe('Auth Gate & Protected Routes', () => {
  let testEnv: Env;

  beforeAll(async () => {
    const workerEnv = env as unknown as Env;
    for (const stmt of MIGRATION_SQL.split(';').map((s) => s.trim()).filter(Boolean)) {
      await workerEnv.DB.prepare(stmt).run();
    }
    const passwordHash = await hashPassword('valid-long-passphrase-2026');
    testEnv = {
      ...workerEnv,
      AUTH_PASSWORD_HASH: passwordHash,
      SESSION_SIGNING_KEY: 'test-session-signing-key-32-bytes!',
      TURNSTILE_SECRET: '1x0000000000000000000000000000000AA',
      TURNSTILE_HOSTNAMES: 'localhost',
    };
  });

  it('blocks unauthenticated access to protected API routes', async () => {
    const app = createApp();
    const res1 = await app.request('http://localhost/api/models', {}, testEnv);
    expect(res1.status).toBe(401);

    const res2 = await app.request('http://localhost/api/packs', {}, testEnv);
    expect(res2.status).toBe(401);
  });

  it('authenticates with valid passphrase and Turnstile, then allows protected routes', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input).includes('turnstile/v0/siteverify')) {
        return new Response(
          JSON.stringify({ success: true, action: 'login', hostname: 'localhost' }),
          { status: 200 },
        );
      }
      return new Response('Not found', { status: 404 });
    });

    try {
      const app = createApp();
      const loginRes = await app.request(
        'http://localhost/api/auth/login',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'http://localhost',
          },
          body: JSON.stringify({
            password: 'valid-long-passphrase-2026',
            turnstileToken: 'mock-valid-token',
          }),
        },
        testEnv,
      );

      expect(loginRes.status).toBe(200);
      const setCookieHeader = loginRes.headers.get('set-cookie') ?? '';
      expect(setCookieHeader).toContain('HttpOnly');
      expect(setCookieHeader).toContain('SameSite=Strict');
      const cookiePair = setCookieHeader.split(';')[0] ?? '';

      const modelsRes = await app.request(
        'http://localhost/api/models',
        { headers: { Cookie: cookiePair } },
        testEnv,
      );
      expect(modelsRes.status).toBe(200);
      expect(modelsRes.headers.get('X-Content-Type-Options')).toBe('nosniff');
      expect(modelsRes.headers.get('Content-Security-Policy')).toContain('challenges.cloudflare.com');
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
