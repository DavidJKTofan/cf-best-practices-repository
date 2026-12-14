// Offline configuration checks only. Passing is NOT provisioning/deployment approval.
//
// Staging is a `cf` mode: `CF_STAGING_CONFIG=/private/abs/staging.json cf build --mode staging`. cloudflare.config.ts
// calls stagingTarget() before using the private file, which may only replace the production identifiers below;
// every other Worker setting is derived from the production settings in cloudflare.worker.ts. The built staging
// Worker is then checked from Build Output (recorded mode `staging`), never from raw source.
import assert from 'node:assert/strict';
import { readFile, realpath } from 'node:fs/promises';
import { isAbsolute, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { PRODUCTION, workerSettings } from '../../cloudflare.worker.ts';
import { checkPublicArtifacts } from './artifacts.mjs';
import { OUTPUT, ROOT, readBuildOutput } from './build-output.mjs';

export { ROOT };
/** The only keys a private staging target may set. Anything else must be reviewed in cloudflare.worker.ts. */
export const TARGET_KEYS = new Set(['name', 'domain', 'd1', 'rateLimitNamespace', 'accessTeamDomain', 'accessAud', 'accountId']);
const WORKER_KEYS = new Set([
	'name',
	'entrypoint',
	'compatibilityDate',
	'compatibilityFlags',
	'workersDev',
	'previewUrls',
	'domains',
	'assets',
	'exports',
	'observability',
	'env',
	'manifest',
]);
const ENV_KEYS = ['ACCESS_AUD', 'ACCESS_TEAM_DOMAIN', 'ASSETS', 'DB', 'MY_RATE_LIMITER'];
const UUID = /^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i;
const HOSTNAME = /^(?:[a-z\d](?:[a-z\d-]*[a-z\d])?\.)+[a-z]{2,}$/i;
const plain = (value) => JSON.parse(JSON.stringify(value));

/** The resolved production Worker settings, in the JSON shape Build Output records. */
export function productionConfig() {
	return plain(workerSettings(PRODUCTION));
}

function noRemote(value) {
	if (!value || typeof value !== 'object') return;
	assert.notEqual(value.remote, true, 'Remote development bindings are forbidden');
	for (const child of Object.values(value)) noRemote(child);
}

function checkIssuer(value) {
	const issuer = new URL(value);
	assert.equal(issuer.protocol, 'https:');
	assert.match(issuer.hostname, /^[a-z\d-]+\.cloudflareaccess\.com$/i);
	assert.ok(!issuer.username && !issuer.password && !issuer.port && !issuer.search && !issuer.hash && issuer.pathname === '/');
}

/** Validates the private replacement identifiers before cloudflare.config.ts uses them. */
export function validateTarget(target, production = PRODUCTION) {
	assert.ok(target && typeof target === 'object' && !Array.isArray(target), 'Staging target must be a JSON object');
	assert.ok(
		Object.keys(target).every((key) => TARGET_KEYS.has(key)),
		'Unsupported staging setting; review rather than inherit hooks/resources',
	);
	assert.match(target.name ?? '', /^[a-z\d-]+-staging$/, 'Explicit staging Worker name required');
	assert.notEqual(target.name, production.name, 'Staging must not target production Worker');
	assert.match(target.domain ?? '', HOSTNAME, 'One explicit staging custom domain (no wildcard/path) required');
	assert.notEqual(target.domain.toLowerCase(), production.domain.toLowerCase(), 'Production domain collision');
	assert.deepEqual(Object.keys(target.d1 ?? {}).sort(), ['id', 'name'], 'Only an explicit isolated D1 name and ID are supported');
	assert.match(target.d1.id, UUID, 'Pre-provisioned staging D1 UUID required; no auto provisioning');
	assert.notEqual(target.d1.id, '00000000-0000-0000-0000-000000000000');
	assert.notEqual(target.d1.id.toLowerCase(), production.d1.id.toLowerCase(), 'Production database collision');
	assert.match(target.d1.name, /^[\w-]+-staging$/, 'Explicit staging database name required');
	assert.notEqual(target.d1.name, production.d1.name, 'Production database name collision');
	assert.match(String(target.rateLimitNamespace ?? ''), /^\d+$/);
	assert.notEqual(BigInt(target.rateLimitNamespace), BigInt(production.rateLimitNamespace), 'Production rate-limit namespace collision');
	assert.match(target.accessAud ?? '', /^[a-f\d]{64}$/i, 'Explicit staging Access audience required');
	assert.notEqual(target.accessAud, production.accessAud, 'Production Access audience collision');
	checkIssuer(target.accessTeamDomain);
	if ('accountId' in target) assert.match(target.accountId, /^[a-f\d]{32}$/i);
	return target;
}

/** Validates a resolved staging Worker (Build Output `worker.config.json` shape) against production. */
export function validateStaging(config, production = productionConfig()) {
	assert.ok(
		Object.keys(config).every((key) => WORKER_KEYS.has(key)),
		'Unexpected Worker setting (triggers, cache, limits, tail consumers, unsafe metadata...)',
	);
	assert.match(config.name, /^[a-z\d-]+-staging$/, 'Explicit staging Worker name required');
	assert.notEqual(config.name, production.name, 'Staging must not target production Worker');
	assert.equal(config.workersDev, false, 'Disable alternative workers.dev access');
	assert.equal(config.previewUrls, false, 'Disable alternative preview URLs');
	assert.equal(config.domains?.length, 1, 'One explicit staging custom domain required');
	const [domain] = config.domains;
	assert.equal(typeof domain, 'string');
	assert.match(domain, HOSTNAME, 'No wildcard/path staging route');
	assert.ok(!production.domains.some((d) => d.toLowerCase() === domain.toLowerCase()), 'Production route collision');
	assert.deepEqual(Object.keys(config.env ?? {}).sort(), ENV_KEYS, 'Only the explicit isolated bindings are supported');
	const { DB: db, ACCESS_AUD: aud, ACCESS_TEAM_DOMAIN: issuer, ASSETS: assets, MY_RATE_LIMITER: limiter } = config.env;
	const live = production.env;
	assert.equal(db.type, 'd1');
	assert.match(db.id ?? '', UUID, 'Pre-provisioned staging D1 UUID required; no auto provisioning');
	assert.notEqual(db.id, '00000000-0000-0000-0000-000000000000');
	assert.notEqual(db.id.toLowerCase(), live.DB.id.toLowerCase(), 'Production database collision');
	assert.match(db.name ?? '', /^[\w-]+-staging$/, 'Explicit staging database name required');
	assert.notEqual(db.name, live.DB.name, 'Production database name collision');
	assert.equal(aud.type, 'text');
	assert.match(aud.value, /^[a-f\d]{64}$/i, 'Explicit staging Access audience required');
	assert.notEqual(aud.value, live.ACCESS_AUD.value, 'Production Access audience collision');
	assert.equal(issuer.type, 'text');
	checkIssuer(issuer.value);
	assert.deepEqual(assets, { type: 'assets' });
	assert.deepEqual(config.exports, production.exports, 'Preserve cache-owning entrypoints');
	assert.equal(config.exports?.default?.cache?.enabled, false);
	assert.equal(config.exports?.PublicReads?.cache?.enabled, true);
	assert.equal(config.assets?.notFoundHandling, '404-page');
	assert.deepEqual(config.assets.runWorkerFirst, production.assets.runWorkerFirst, 'Keep assets free and dynamic routes scoped');
	assert.equal(limiter.type, 'rate-limit');
	assert.match(String(limiter.namespace), /^\d+$/);
	assert.notEqual(BigInt(limiter.namespace), BigInt(live.MY_RATE_LIMITER.namespace), 'Production rate-limit namespace collision');
	assert.deepEqual(limiter.simple, live.MY_RATE_LIMITER.simple);
	assert.equal(config.compatibilityDate, production.compatibilityDate);
	assert.deepEqual(config.compatibilityFlags, production.compatibilityFlags);
	assert.deepEqual(config.observability, production.observability);
	noRemote(config);
	return { scope: 'offline-config-only', accessPolicyVerified: false, remoteEffects: 'none' };
}

/** Loads and validates the private staging target named by CF_STAGING_CONFIG (called by cloudflare.config.ts). */
export async function stagingTarget(path = process.env.CF_STAGING_CONFIG) {
	assert.ok(path, '`--mode staging` requires CF_STAGING_CONFIG=/absolute/private/staging.json');
	assert.ok(isAbsolute(path), 'CF_STAGING_CONFIG must be an absolute private JSON path');
	const absolute = await realpath(path);
	const fromRoot = relative(ROOT, absolute);
	assert.ok(
		fromRoot.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isAbsolute(fromRoot),
		'Keep deployment-specific staging configuration outside the repository',
	);
	const target = validateTarget(JSON.parse(await readFile(absolute, 'utf8')));
	validateStaging(plain(workerSettings(target)));
	return target;
}

/** Checks a staging Build Output: recorded mode, isolated identifiers, scoped cache/assets and public artifacts. */
export async function checkGenerated(output = OUTPUT) {
	const build = await readBuildOutput(output);
	assert.equal(build.mode, 'staging', 'Check a `cf build --mode staging` Build Output, never raw source or a production build');
	assert.equal(build.isPreview, false, 'Preview Build Output is not a staging deployment');
	const result = validateStaging(build.worker);
	await checkPublicArtifacts(build.assets);
	return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
	try {
		assert.ok(process.argv.length <= 3, 'Usage: npm run release:staging:check [-- /path/to/.cloudflare/output/v1]');
		await checkGenerated(process.argv[2] ? resolve(process.argv[2]) : OUTPUT);
		console.log('PASS isolated staging Build Output only. Access/account state and rollout approval remain unverified.');
	} catch {
		console.error(
			'FAIL staging Build Output. Check recorded mode, isolation, explicit bindings, scoped cache/assets and public artifacts; no remote action performed.',
		);
		process.exitCode = 1;
	}
}
