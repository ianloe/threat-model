import type { MiddlewareHandler } from 'hono';

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self' https://challenges.cloudflare.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self' https://challenges.cloudflare.com",
  "frame-src https://challenges.cloudflare.com",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

export const securityHeadersMiddleware: MiddlewareHandler = async (c, next) => {
  await next();
  c.header('Content-Security-Policy', CSP_HEADER);
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('X-Frame-Options', 'DENY');
  c.header('Referrer-Policy', 'strict-origin-when-cross-origin');
  c.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  const url = new URL(c.req.url);
  if (url.protocol === 'https:') {
    c.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
};

export const csrfOriginMiddleware: MiddlewareHandler = async (c, next) => {
  const method = c.req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return next();
  }

  const requestOrigin = new URL(c.req.url).origin;
  const originHeader = c.req.header('origin');
  const refererHeader = c.req.header('referer');

  if (originHeader) {
    if (originHeader !== requestOrigin) {
      return c.json({ error: 'Invalid request origin' }, 403);
    }
    return next();
  }

  if (refererHeader) {
    try {
      if (new URL(refererHeader).origin !== requestOrigin) {
        return c.json({ error: 'Invalid request referer' }, 403);
      }
      return next();
    } catch {
      return c.json({ error: 'Invalid request referer' }, 403);
    }
  }

  return c.json({ error: 'Missing Origin or Referer header' }, 403);
};
