import {
  createBaseLabApp,
  verifyRouterSecret,
  type BaseCloudRunEnv,
  type StateStore
} from '@c2pig/lab-runtime';
import { onRequestPost as dnsResolvePost } from './routes/dns-resolve';
import { onRequestPost as evaluateAccessPost } from './routes/evaluate-access';
import { onRequestGet as healthGet } from './routes/health';
import type { SaseAdapterEnv } from './lib/saseAdapter';

export { verifyRouterSecret };

export interface CloudRunEnv extends BaseCloudRunEnv, SaseAdapterEnv {}

export function createCloudRunApp(options?: {
  env?: CloudRunEnv;
  kv?: StateStore;
}) {
  return createBaseLabApp<CloudRunEnv>({
    labSlug: 'sase-tunnel',
    env: options?.env,
    kv: options?.kv,
    extraEnv: {
      SASE_INTEGRATION_MODE: process.env.SASE_INTEGRATION_MODE,
      CLOUDFLARE_ACCOUNT_ID: process.env.CLOUDFLARE_ACCOUNT_ID,
      CF_TUNNEL_ID: process.env.CF_TUNNEL_ID,
      CLOUDFLARE_API_TOKEN: process.env.CLOUDFLARE_API_TOKEN,
      CF_ACCESS_TEAM_DOMAIN: process.env.CF_ACCESS_TEAM_DOMAIN,
      CF_ACCESS_AUD: process.env.CF_ACCESS_AUD,
      ORIGIN_DIRECT_PROBE_URL: process.env.ORIGIN_DIRECT_PROBE_URL
    },
    registerRoutes(app, wrap) {
      app.get('/api/sase-tunnel/health', wrap(healthGet));
      app.post('/api/sase-tunnel/evaluate-access', wrap(evaluateAccessPost));
      app.post('/api/sase-tunnel/dns-resolve', wrap(dnsResolvePost));
    }
  });
}
