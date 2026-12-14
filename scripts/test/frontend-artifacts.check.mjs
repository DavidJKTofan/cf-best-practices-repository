import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { checkPublicArtifacts, files } from '../release/artifacts.mjs';
import { readBuildOutput } from '../release/build-output.mjs';
import { elements, attr } from '../release/markup.mjs';

test('built configuration retains the cache split, scoped assets, and no incidental bindings', async () => {
	const { worker, mode, isPreview } = await readBuildOutput();
	assert.equal(mode, 'production', 'Deploy checks expect a production-mode build');
	assert.equal(isPreview, false);
	assert.equal(worker.exports.default.cache.enabled, false);
	assert.equal(worker.exports.PublicReads.cache.enabled, true);
	assert.equal(worker.cache?.enabled ?? false, false, 'No Worker-wide caching');
	for (const path of ['/', '/catalog', '/catalog.md', '/families/*', '/practices/*', '/dashboard/api/*'])
		assert.ok(worker.assets.runWorkerFirst.includes(path));
	assert.ok(!worker.assets.runWorkerFirst.includes('/*'));
	assert.equal(worker.assets.notFoundHandling, '404-page');
	assert.deepEqual(Object.keys(worker.env).sort(), ['ACCESS_AUD', 'ACCESS_TEAM_DOMAIN', 'ASSETS', 'DB', 'MY_RATE_LIMITER']);
	assert.notEqual(worker.env.DB.dev?.remote, true);
	assert.ok(!Object.values(worker.env).some((binding) => ['kv', 'images'].includes(binding.type)), 'No auto-provisioned SESSION/IMAGES');
	assert.equal(worker.workersDev, false);
	assert.equal(worker.previewUrls, false);
});

test('actual built public artifacts contain no maps, private modules, pilot fixtures or configuration', async () => {
	const { assets, bundle } = await readBuildOutput();
	await checkPublicArtifacts(assets);
	// `cf deploy` uploads the server-side maps in the bundle (the former `upload_source_maps: true`).
	const maps = (await files(bundle)).filter((p) => p.endsWith('.map'));
	assert.ok(maps.length);
	const mapped = (await Promise.all(maps.map(async (path) => JSON.parse(await readFile(path, 'utf8')).sources ?? []))).flat();
	assert.ok(mapped.some((source) => source.includes('astro-reads.ts')));
	assert.ok(mapped.some((source) => source.includes('practice-creation.ts')));
});

test('reference and static interfaces retain the owner-approved system font stacks without remote fonts', async () => {
	for (const path of ['src/styles/field-guide.css', 'public/style.css']) {
		const css = await readFile(path, 'utf8');
		assert.ok(css.includes("--font: system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;"));
		assert.ok(css.includes("--mono: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;"));
		assert.ok(!/@font-face|fonts\.googleapis|fonts\.gstatic/.test(css));
	}
});

test('built static HTML keeps Markdown and footer links in safe new tabs', async () => {
	const { assets } = await readBuildOutput();
	for (const path of ['index.html', 'api-docs.html', 'dashboard.html', 'dashboard/editorial.html']) {
		const nodes = elements(await readFile(resolve(assets, path), 'utf8'));
		const footer = nodes.find((node) => node.tagName === 'footer');
		assert.ok(footer, path);
		const links = [
			...elements(footer).filter((node) => node.tagName === 'a'),
			...nodes.filter((node) => node.tagName === 'a' && /\.md(?:[?#]|$)/.test(attr(node, 'href') ?? '')),
		];
		for (const link of links) {
			assert.equal(attr(link, 'target'), '_blank', `${path}: ${attr(link, 'href')}`);
			const rel = (attr(link, 'rel') ?? '').split(/\s+/);
			assert.ok(rel.includes('noopener') && rel.includes('noreferrer'), path);
		}
	}
});

test('Level styling is neutral in both interfaces while Domain colors remain distinct', async () => {
	const astro = await readFile('src/styles/field-guide.css', 'utf8');
	const level = astro.match(/\.level-label\s*\{([^}]+)\}/)?.[1];
	assert.ok(level);
	assert.match(level, /--label-bg:\s*var\(--badge-gray-bg\)/);
	assert.match(level, /--label-fg:\s*var\(--badge-gray-fg\)/);
	assert.doesNotMatch(astro, /\.level-label\[data-level|--level-required/);
	for (const domain of ['Security', 'Performance', 'Reliability']) assert.ok(astro.includes(`[data-domain='${domain}']`));
	const legacy = await readFile('public/style.css', 'utf8');
	assert.doesNotMatch(legacy, /td\.col-level::before|--dot:/);
	for (const domain of ['security', 'performance', 'reliability']) assert.ok(legacy.includes(`.domain-${domain}`));
});
