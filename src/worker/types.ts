export interface Env {
  ASSETS: Fetcher;
  DB: D1Database;
  AI: Ai;
  BROWSER: Fetcher;
  R2?: R2Bucket;
  APP_ENV: string;
  TURNSTILE_SITE_KEY: string;
  TURNSTILE_HOSTNAMES: string;
  TURNSTILE_SECRET: string;
  AUTH_PASSWORD_HASH: string;
  SESSION_SIGNING_KEY: string;
  WORKERS_AI_MODEL: string;
  AI_GATEWAY_ID?: string;
  AI_PROVIDER?: string;
  OPENROUTER_MODEL?: string;
  OPENROUTER_API_KEY?: string;
}
