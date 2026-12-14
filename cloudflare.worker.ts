/**
 * Worker settings shared by cloudflare.config.ts and Node tooling (create_d1_schema.sh, scripts/release/staging.mjs).
 * Plain Node can import this module (type stripping); cloudflare.config.ts adds the typed `cf-worker` entrypoint,
 * which only `cf`, the Cloudflare Vite plugin and the Workers Vitest integration can load.
 * Reference: https://developers.cloudflare.com/cf/projects/cloudflare-config/
 */
import { bindings, exports } from 'cf/config';

/** Scoped document routing: CSS/JS/images and static discovery files stay asset-first (free). */
export const RUN_WORKER_FIRST = [
	'/',
	'/index.md',
	'/catalog',
	'/catalog.md',
	'/families/*',
	'/practices/*',
	'/sitemap.xml',
	'/llms.txt',
	'/llms-full.txt',
	'/api-docs',
	'/api/*',
	'/dashboard/api/*',
];

/** Production identifiers (public values, not secrets). An isolated staging target replaces every one of them. */
export const PRODUCTION = {
	name: 'cf-best-practices-repository',
	domain: 'db.automatic-demo.com',
	d1: { name: 'D1_DB_L7_BEST_PRACTICES', id: 'fff37b78-990d-423c-a110-5cf786549f6f' },
	rateLimitNamespace: '1001',
	// Cloudflare Access application protecting /dashboard; writes require a valid Access JWT for it.
	accessTeamDomain: 'https://do-droplet-dt.cloudflareaccess.com',
	accessAud: '68d3403eaf61ed41d3a8e0d46f04a9f1de96a9d278115ef934e4be9f0e990f06',
};

/** Worker settings for one target, without the entrypoint. Only the identifiers in `target` differ between targets. */
export function workerSettings(target = PRODUCTION) {
	return {
		name: target.name,
		compatibilityDate: '2026-10-01',
		compatibilityFlags: ['nodejs_compat'],
		workersDev: false,
		previewUrls: false,
		domains: [target.domain],
		assets: {
			// Unknown paths get public/404.html with a 404 status (navigations are served without invoking the Worker).
			notFoundHandling: '404-page' as const,
			runWorkerFirst: RUN_WORKER_FIRST,
		},
		// Workers Cache (https://developers.cloudflare.com/workers/cache/) only in front of the PublicReads entrypoint
		// (cached D1 reads). The default entrypoint stays uncached: enabling cache for it would also bill static
		// asset requests, which are otherwise free. See the gateway pattern in src/index.ts.
		exports: {
			default: exports.worker({ cache: { enabled: false } }),
			PublicReads: exports.worker({ cache: { enabled: true } }),
		},
		observability: {
			enabled: true,
			logs: { invocationLogs: true, headSamplingRate: 1 },
			traces: { enabled: true, headSamplingRate: 0.1 },
			// Groups uncaught exceptions, 5xx responses and console.error() calls (https://developers.cloudflare.com/workers/observability/issues/)
			issues: { enabled: true },
		},
		env: {
			ASSETS: bindings.assets(),
			ACCESS_TEAM_DOMAIN: bindings.text(target.accessTeamDomain),
			ACCESS_AUD: bindings.text(target.accessAud),
			// Never add `dev: { remote: true }`: local development must not touch production data.
			DB: bindings.d1({ name: target.d1.name, id: target.d1.id }),
			MY_RATE_LIMITER: bindings.rateLimit({ namespace: target.rateLimitNamespace, simple: { limit: 1500, period: 60 } }),
		},
	};
}
