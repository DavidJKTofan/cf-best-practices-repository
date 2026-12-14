import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, writeFile, symlink, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import wrangler from 'wrangler';
import {
	validateStaging,
	validateTarget,
	productionConfig,
	stagingTarget,
	checkGenerated,
	ROOT,
	TARGET_KEYS,
} from '../release/staging.mjs';
import { PRODUCTION, workerSettings } from '../../cloudflare.worker.ts';
import { runSmoke } from '../release/smoke.mjs';
import { filterFixture } from './helpers/release-filter-fixture.mjs';

const production = productionConfig();
function target() {
	return {
		name: `${PRODUCTION.name}-staging`,
		domain: 'staging.example.com',
		d1: { name: 'fixture-staging', id: '00000000-0000-4000-8000-000000000001' },
		rateLimitNamespace: '999999',
		accessTeamDomain: 'https://fixture.cloudflareaccess.com',
		accessAud: 'a'.repeat(64),
	};
}
const staging = () => JSON.parse(JSON.stringify(workerSettings(target())));

test('the Wrangler D1-operations file stays limited to the DB binding and matches cloudflare.config.ts', () => {
	const config = wrangler.unstable_readConfig({ config: resolve(ROOT, 'wrangler.jsonc') });
	assert.equal(config.name, PRODUCTION.name);
	assert.equal(config.main, undefined, 'wrangler.jsonc must not define a deployable Worker');
	assert.equal(config.compatibility_date, production.compatibilityDate);
	assert.deepEqual(
		config.d1_databases.map(({ binding, database_name, database_id, remote }) => ({ binding, database_name, database_id, remote })),
		[{ binding: 'DB', database_name: PRODUCTION.d1.name, database_id: PRODUCTION.d1.id, remote: undefined }],
	);
	for (const key of ['routes', 'vars', 'ratelimits', 'kv_namespaces', 'r2_buckets', 'services'])
		assert.ok(!config[key]?.length && !Object.keys(config[key] ?? {}).length, key);
	assert.equal(config.assets, undefined);
});

test('isolated staging is explicit, preserves scoped assets/cache, and never proves live Access', () => {
	assert.equal(validateTarget(target()).name, `${PRODUCTION.name}-staging`);
	assert.deepEqual(validateStaging(staging(), production), {
		scope: 'offline-config-only',
		accessPolicyVerified: false,
		remoteEffects: 'none',
	});
});

test('staging targets reject production identifiers, malformed values and unreviewed settings', () => {
	for (const mutate of [
		(t) => (t.name = PRODUCTION.name),
		(t) => (t.name = 'no-suffix'),
		(t) => (t.domain = PRODUCTION.domain.toUpperCase()),
		(t) => (t.domain = '*.example.com/*'),
		(t) => (t.d1.id = PRODUCTION.d1.id.toUpperCase()),
		(t) => (t.d1.id = '00000000-0000-0000-0000-000000000000'),
		(t) => delete t.d1.id,
		(t) => (t.d1.name = PRODUCTION.d1.name),
		(t) => (t.d1.dev = { remote: true }),
		(t) => (t.rateLimitNamespace = '0' + PRODUCTION.rateLimitNamespace),
		(t) => (t.accessAud = PRODUCTION.accessAud),
		(t) => (t.accessTeamDomain = 'https://fixture.cloudflareaccess.com@evil.example'),
		(t) => (t.accountId = 'not-an-account'),
		(t) => (t.build = { command: 'unreviewed-hook' }),
		(t) => (t.vars = { ALLOW_LOCAL_WRITES: 'true' }),
	]) {
		const config = target();
		mutate(config);
		assert.throws(() => validateTarget(config));
	}
	assert.deepEqual([...TARGET_KEYS].sort(), ['accessAud', 'accessTeamDomain', 'accountId', 'd1', 'domain', 'name', 'rateLimitNamespace']);
});

test('resolved staging Workers reject production targets, extra resources and security/cache drift', () => {
	for (const mutate of [
		(c) => (c.name = production.name),
		(c) => (c.domains = production.domains),
		(c) => (c.domains = ['staging.example.com', 'other.example.com']),
		(c) => (c.env.DB.id = production.env.DB.id),
		(c) => (c.env.DB.dev = { remote: true }),
		(c) => (c.env.ACCESS_AUD.value = production.env.ACCESS_AUD.value),
		(c) => (c.env.ALLOW_LOCAL_WRITES = { type: 'text', value: 'true' }),
		(c) => (c.env.SESSION = { type: 'kv' }),
		(c) => (c.env.OTHER = { type: 'worker', worker: production.name }),
		(c) => (c.workersDev = true),
		(c) => (c.previewUrls = true),
		(c) => (c.exports.default.cache.enabled = true),
		(c) => (c.cache = { enabled: true }),
		(c) => (c.assets.runWorkerFirst = true),
		(c) => c.assets.runWorkerFirst.pop(),
		(c) => (c.env.MY_RATE_LIMITER.namespace = production.env.MY_RATE_LIMITER.namespace),
		(c) => (c.env.MY_RATE_LIMITER.simple.limit = 1),
		(c) => (c.compatibilityDate = '2026-01-01'),
		(c) => (c.observability.enabled = false),
		(c) => (c.triggers = [{ type: 'scheduled', schedule: '* * * * *' }]),
		(c) => (c.tailConsumers = [{ service: 'tail' }]),
	]) {
		const config = staging();
		mutate(config);
		assert.throws(() => validateStaging(config, production));
	}
});

test('opt-in staging target must be private, absolute and complete', async () => {
	const directory = await mkdtemp(join(tmpdir(), 'phase6-staging-config-'));
	const source = join(directory, 'staging.json');
	await writeFile(source, JSON.stringify(target()), { mode: 0o600 });
	assert.equal((await stagingTarget(source)).d1.name, 'fixture-staging');
	assert.ok((await readFile(source, 'utf8')).includes('fixture-staging'));
	await assert.rejects(stagingTarget(undefined));
	await assert.rejects(stagingTarget('staging.json'));
	const inRepo = join(ROOT, '.cloudflare', 'staging-fixture.json');
	await mkdir(dirname(inRepo), { recursive: true });
	await writeFile(inRepo, JSON.stringify(target()));
	try {
		await assert.rejects(stagingTarget(inRepo));
		const alias = join(directory, 'in-repo.json');
		await symlink(inRepo, alias);
		await assert.rejects(stagingTarget(alias));
	} finally {
		await rm(inRepo, { force: true });
	}
	await writeFile(source, JSON.stringify({ ...target(), build: { command: 'unreviewed-hook' } }));
	await assert.rejects(stagingTarget(source));
});

async function buildOutputFixture(mode, worker) {
	const output = await mkdtemp(join(tmpdir(), 'phase6-staging-output-'));
	const directory = join(output, 'workers/default');
	await mkdir(join(directory, 'bundle'), { recursive: true });
	await mkdir(join(directory, 'assets'));
	await writeFile(join(output, 'config.json'), JSON.stringify({ buildContext: { isPreview: false, mode } }));
	await writeFile(
		join(directory, 'worker.config.json'),
		JSON.stringify({ ...worker, manifest: { type: 'partial', mainModule: 'entry.mjs', modules: {} } }),
	);
	await writeFile(join(directory, 'bundle/entry.mjs'), 'export default {}');
	await writeFile(join(directory, 'assets/style.css'), 'body { color: black }');
	return output;
}

test('generated staging check requires staging-mode Build Output and refuses public server maps/config', async () => {
	const output = await buildOutputFixture('staging', staging());
	assert.equal((await checkGenerated(output)).remoteEffects, 'none');
	await writeFile(join(output, 'workers/default/assets/server.map'), '{}');
	await assert.rejects(checkGenerated(output));
	await assert.rejects(checkGenerated(await buildOutputFixture('production', staging())), /mode/);
	await assert.rejects(checkGenerated(await buildOutputFixture('staging', production)));
	await assert.rejects(checkGenerated(resolve(ROOT, 'wrangler.jsonc')));
});

const BASE = 'https://catalog.example.com';
const skillBody = '# Read practices\n';
function fixtureFetch(log, { badRevision = false, redirectPublic = false, cacheHit = true, dashboardPublic = false, cookies = [] } = {}) {
	return async (target, init) => {
		const url = new URL(target);
		log.push({ target, init });
		assert.equal(url.origin, BASE);
		assert.ok(['GET', 'HEAD', 'OPTIONS'].includes(init.method));
		assert.equal(init.redirect, 'manual');
		assert.equal(init.credentials, 'omit');
		assert.deepEqual(Object.keys(init.headers), ['Accept']);
		assert.equal(init.body, undefined);
		assert.ok(init.signal);
		const path = url.pathname;
		if (path.startsWith('/dashboard'))
			return new Response(dashboardPublic ? 'PUBLIC_SHELL' : null, {
				status: dashboardPublic ? 200 : 302,
				headers: dashboardPublic ? {} : { Location: 'https://fixture.cloudflareaccess.com/cdn-cgi/access/login' },
			});
		if (redirectPublic) return new Response(null, { status: 302, headers: { Location: 'https://private-redirect.example/' } });
		if (init.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'Access-Control-Allow-Origin': '*' } });
		let type = 'text/html',
			body = '';
		const canonicalPath = path.replace(/\.md$/, '');
		const headers = { 'Cache-Control': 'public, max-age=60', 'Cf-Cache-Status': cacheHit ? 'HIT' : 'MISS' };
		if (path === '/api/practices') {
			type = 'application/json';
			body = JSON.stringify({ data: [{ practice_id: 18 }] });
		} else if (path.startsWith('/api/v2/entries/')) {
			type = 'application/json';
			body = JSON.stringify({
				data: path.endsWith('/18')
					? { schemaVersion: 0 }
					: { practiceId: 121, revisionId: badRevision ? 1 : 2, schemaVersion: 1, title: 'Published fixture', legacyClassification: null },
			});
		} else if (path === '/api/v2/entries') {
			type = 'application/json';
			body = JSON.stringify({ data: [{ practiceId: 18 }] });
		} else if (path === '/sitemap.xml') {
			type = 'application/xml';
			body = `<urlset><url><loc>${BASE}/practices/18</loc></url><url><loc>${BASE}/practices/121</loc></url></urlset>`;
		} else if (path === '/llms.txt') {
			type = 'text/plain';
			body = `${BASE}/practices/18`;
		} else if (path.endsWith('/index.json')) {
			type = 'application/json';
			body = JSON.stringify({
				skills: [
					{
						name: 'read-practices',
						url: `${BASE}/.well-known/agent-skills/read-practices/SKILL.md`,
						digest: `sha256:${createHash('sha256').update(skillBody).digest('hex')}`,
					},
				],
			});
		} else if (path.endsWith('/SKILL.md')) {
			type = 'text/markdown';
			body = skillBody;
		} else {
			const md =
				path.endsWith('.md') || (init.headers.Accept.includes('text/markdown') && !init.headers.Accept.includes('text/markdown;q=0'));
			type = md ? 'text/markdown' : 'text/html';
			body = md
				? `# Published fixture\n\nCanonical URL: ${BASE}${canonicalPath}\nRevision: 2\n`
				: `<html><head><link rel="canonical" href="${BASE}${path}"></head><body><h1>Published fixture</h1>Revision 2</body></html>`;
			headers.Vary = 'Accept';
			headers.Link = `<${BASE}${canonicalPath}>; rel="canonical"`;
		}
		if (type === 'application/json') headers['X-Robots-Tag'] = 'noindex';
		headers['Content-Type'] = type;
		const response = new Response(init.method === 'HEAD' ? null : body, { headers });
		for (const cookie of cookies) response.headers.append('Set-Cookie', cookie);
		return response;
	};
}

test('read-only smoke verifies variants, expected revision, discovery, anonymous denial and optional HITs', async () => {
	const log = [];
	const result = await runSmoke({ base: BASE, nativeId: 121, expectedRevision: 2, expectCacheHits: true, fetcher: fixtureFetch(log) });
	assert.equal(result.ok, true, JSON.stringify(result));
	assert.equal(result.remoteWrites, 'none');
	assert.equal(result.responseCookiePolicy, 'none');
	assert.ok(log.length > 20);
	assert.ok(!JSON.stringify(result).includes('Published fixture'));
});

test('legacy-filter opt-in verifies six SSR controls, v1/summary/detail/facet parity, normalization, Markdown and clear links', async () => {
	const log = [];
	const result = await runSmoke({
		base: BASE,
		nativeId: 121,
		expectedRevision: 2,
		expectLegacyFilters: true,
		fetcher: filterFixture(fixtureFetch(log)),
	});
	assert.equal(result.ok, true, JSON.stringify(result));
	assert.equal(result.legacyFiltersRequired, true);
	assert.deepEqual(
		result.checks.find((c) => c.name === 'recorded-legacy-filter-contract'),
		{ name: 'recorded-legacy-filter-contract', ok: true },
	);
	assert.ok(log.some(({ target }) => target.includes('categoryId=0001')));
	assert.ok(log.some(({ target }) => target.includes('categoryId=invalid&categoryId=1')));
	assert.ok(log.every(({ init }) => ['GET', 'HEAD', 'OPTIONS'].includes(init.method) && !init.body));
	const old = await runSmoke({ base: BASE, expectLegacyFilters: true, fetcher: fixtureFetch([]) });
	assert.equal(
		old.checks.find((c) => c.name === 'recorded-legacy-filter-contract').ok,
		false,
		'Old deployments must fail the feature expectation',
	);
});

test('legacy-filter expectation rejects native classification without widening public write access', async () => {
	const fixture = filterFixture(fixtureFetch([]));
	const result = await runSmoke({
		base: BASE,
		nativeId: 121,
		expectedRevision: 2,
		expectLegacyFilters: true,
		fetcher: async (target, init) => {
			const response = await fixture(target, init);
			if (new URL(target).pathname !== '/api/v2/entries/121') return response;
			const body = await response.json();
			body.data.legacyClassification = { domain: 'Security' };
			return Response.json(body, { headers: response.headers });
		},
	});
	assert.equal(result.ok, false);
	assert.equal(result.checks.find((c) => c.name === 'expected-native-revision-html-markdown-json').ok, false);
});

test('legacy-filter opt-in fails missing controls/classification, wrong counts, ignored filters, normalization and representation regressions', async () => {
	const mutations = [
		(url, body) => (url.pathname === '/catalog' ? body.replace('<select name="domain">', '<select name="wrong">') : body),
		(url, body) => (url.pathname === '/api/v2/entries/18' ? body.replace('"legacyClassification":', '"wrong":') : body),
		(url, body) => (url.pathname === '/api/v2/facets' ? body.replace(/"count":\d+/g, '"count":999') : body),
		(url, body) =>
			url.pathname === '/api/v2/entries' && url.searchParams.has('difficulty') ? JSON.stringify({ ...JSON.parse(body), total: 999 }) : body,
		(url, body) =>
			url.search.includes('categoryId=000') && url.pathname === '/api/v2/entries'
				? body.replace('"categoryId":"1"', '"categoryId":"0001"')
				: body,
		(url, body) =>
			url.search.includes('categoryId=invalid') && url.pathname === '/api/v2/entries'
				? JSON.stringify({ ...JSON.parse(body), total: 999 })
				: body,
		(url, body) => (url.pathname === '/catalog' && !body.startsWith('<html>') ? body.replace(/Difficulty:/g, 'Wrong:') : body),
		(url, body) => (url.pathname === '/catalog.md' ? body + '\nMismatched alias' : body),
		(url, body) =>
			url.pathname === '/catalog' && url.searchParams.get('page') === '2' ? body.replaceAll('name="categoryId"', 'name="wrong"') : body,
		(url, body) =>
			url.pathname === '/catalog' && url.searchParams.get('page') === '2'
				? body.replaceAll('href="/catalog?', 'href="/catalog?page=2&amp;')
				: body,
	];
	for (const mutate of mutations) {
		const fixture = filterFixture(fixtureFetch([]));
		const result = await runSmoke({
			base: BASE,
			expectLegacyFilters: true,
			fetcher: async (target, init) => {
				const response = await fixture(target, init);
				if (init.method !== 'GET') return response;
				return new Response(mutate(new URL(target), await response.text()), { status: response.status, headers: response.headers });
			},
		});
		assert.equal(result.checks.find((c) => c.name === 'recorded-legacy-filter-contract').ok, false, `Missed mutation: ${mutate}`);
		assert.equal(result.ok, false);
		assert.ok(!JSON.stringify(result).includes('Fixture & policy'), 'Diagnostics must not print response bodies');
	}
});

test('smoke rejects bot cookies by default and accepts only an explicit named edge-cookie opt-in', async () => {
	const cookies = ['__cf_bm=PRIVATE_COOKIE_VALUE; HttpOnly; Secure; SameSite=None; Expires=Wed, 21 Oct 2026 07:28:00 GMT'];
	const strict = await runSmoke({ base: BASE, fetcher: fixtureFetch([], { cookies }) });
	assert.equal(strict.ok, false);
	assert.equal(strict.responseCookiePolicy, 'none');
	const log = [];
	const allowed = await runSmoke({
		base: BASE,
		expectCacheHits: true,
		allowCloudflareBmCookie: true,
		fetcher: fixtureFetch(log, { cookies }),
	});
	assert.equal(allowed.ok, true, JSON.stringify(allowed));
	assert.equal(allowed.responseCookiePolicy, '__cf_bm-only');
	assert.ok(!JSON.stringify([strict, allowed, log]).includes('PRIVATE_COOKIE_VALUE'));
});

test('edge-cookie opt-in still rejects application, lookalike, mixed and folded cookies', async () => {
	for (const cookies of [
		['session=PRIVATE_COOKIE_VALUE'],
		['__cf_bm_extra=PRIVATE_COOKIE_VALUE'],
		['__CF_BM=PRIVATE_COOKIE_VALUE'],
		['__cf_bm=bot', 'session=PRIVATE_COOKIE_VALUE'],
		['__cf_bm=bot, session=PRIVATE_COOKIE_VALUE; Secure'],
		['__cf_bm=bot; Expires=Wed, 21 Oct 2026 07:28:00 GMT, session=PRIVATE_COOKIE_VALUE'],
	]) {
		const result = await runSmoke({ base: BASE, allowCloudflareBmCookie: true, fetcher: fixtureFetch([], { cookies }) });
		assert.equal(result.ok, false);
		assert.ok(!JSON.stringify(result).includes('PRIVATE_COOKIE_VALUE'));
	}
});

test('smoke detects stale revisions, unprotected dashboard and missing cache effects without following redirects', async () => {
	for (const option of [{ badRevision: true }, { dashboardPublic: true }, { cacheHit: false }, { redirectPublic: true }]) {
		const log = [];
		const result = await runSmoke({
			base: BASE,
			nativeId: 121,
			expectedRevision: 2,
			expectCacheHits: true,
			fetcher: fixtureFetch(log, option),
		});
		assert.equal(result.ok, false, JSON.stringify(option));
		assert.ok(!JSON.stringify(result).includes('PUBLIC_SHELL'));
		assert.ok(log.every((r) => new URL(r.target).origin === BASE));
	}
});

test('smoke rejects implicit/unsafe targets and stops oversized responses without silent success', async () => {
	for (const base of ['http://example.com', 'https://user:pass@example.com', 'https://example.com/path', undefined]) {
		await assert.rejects(runSmoke({ base }));
	}
	await assert.rejects(runSmoke({ base: BASE, nativeId: 121 }));
	await assert.rejects(runSmoke({ base: BASE, expectedRevision: 2 }));
	await assert.rejects(runSmoke({ base: BASE, legacyId: '18/../../private' }));
	let cancelled = 0;
	const result = await runSmoke({
		base: BASE,
		maxBytes: 8,
		fetcher: async () =>
			new Response(
				new ReadableStream({
					start(controller) {
						controller.enqueue(new Uint8Array(9));
					},
					cancel() {
						cancelled++;
					},
				}),
			),
	});
	assert.equal(result.ok, false);
	assert.ok(cancelled > 0);
});
