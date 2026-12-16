import type { CloudflareConfig } from '@cloudflare/vite-plugin';

export default {
  worker: {
    name: 'threat-modelling-studio',
    compatibilityDate: '2026-12-16',
    compatibilityFlags: ['nodejs_compat'],
    assets: {
      notFoundHandling: 'single-page-application',
      runWorkerFirst: ['/api/*'],
    },
  },
} satisfies Partial<CloudflareConfig>;
