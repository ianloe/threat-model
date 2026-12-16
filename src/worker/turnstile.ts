export interface TurnstileCheckInput {
  secret: string;
  token: string;
  remoteIp: string | null;
  expectedAction: string;
  expectedHostnames: Set<string>;
  fetchImpl?: typeof fetch;
}

export interface TurnstileCheckResult {
  ok: boolean;
  reason?: string;
}

interface SiteverifyResponse {
  success?: boolean;
  action?: string;
  hostname?: string;
  'error-codes'?: string[];
}

export async function verifyTurnstileToken(input: TurnstileCheckInput): Promise<TurnstileCheckResult> {
  const { secret, token, remoteIp, expectedAction, expectedHostnames, fetchImpl = fetch } = input;

  if (!secret || typeof token !== 'string' || token.length === 0 || token.length > 2048) {
    return { ok: false, reason: 'invalid_token_format' };
  }
  if (expectedHostnames.size === 0) {
    return { ok: false, reason: 'missing_expected_hostnames' };
  }

  const body = new URLSearchParams({
    secret,
    response: token,
  });
  if (remoteIp) {
    body.set('remoteip', remoteIp);
  }

  try {
    const res = await fetchImpl('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      signal: AbortSignal.timeout(10_000),
    });

    if (!res.ok) {
      return { ok: false, reason: `siteverify_http_${res.status}` };
    }

    const data = (await res.json()) as SiteverifyResponse;
    if (!data.success) {
      return { ok: false, reason: 'siteverify_rejected' };
    }
    if (data.action !== expectedAction) {
      return { ok: false, reason: 'action_mismatch' };
    }
    if (!data.hostname || !expectedHostnames.has(data.hostname)) {
      return { ok: false, reason: 'hostname_mismatch' };
    }

    return { ok: true };
  } catch {
    return { ok: false, reason: 'siteverify_error' };
  }
}

export function isTurnstileTestKey(key: string): boolean {
  return /^[123]x0000/i.test(key.trim());
}

export function parseAllowedHostnames(raw: string | undefined): Set<string> {
  return new Set(
    (raw ?? '')
      .split(',')
      .map((h) => h.trim())
      .filter(Boolean),
  );
}
