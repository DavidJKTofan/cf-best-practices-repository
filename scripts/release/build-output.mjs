// Reads `cf build` Build Output (.cloudflare/output/v1/) for offline checks and local built-Worker tests.
// Reference: https://developers.cloudflare.com/cf/projects/ (Build Output, prebuilt deploys and recorded modes).
import assert from 'node:assert/strict';
import { readFile, stat } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = fileURLToPath(new URL('../../', import.meta.url));
export const OUTPUT = resolve(ROOT, '.cloudflare/output/v1');

/**
 * Returns the recorded build context and the default (deployable) Worker of a Build Output directory.
 * `cf deploy` deploys `workers/default`; `workers/prerender` is Astro's build-time prerender Worker.
 */
export async function readBuildOutput(output = OUTPUT) {
	const root = JSON.parse(await readFile(resolve(output, 'config.json'), 'utf8'));
	const directory = resolve(output, 'workers/default');
	const worker = JSON.parse(await readFile(resolve(directory, 'worker.config.json'), 'utf8'));
	const bundle = resolve(directory, 'bundle');
	const assets = resolve(directory, 'assets');
	assert.ok(worker.manifest?.mainModule, 'Build Output Worker has no main module');
	const main = resolve(bundle, worker.manifest.mainModule);
	assert.ok((await stat(main)).isFile(), 'Missing built main module');
	assert.ok((await stat(assets)).isDirectory(), 'Missing built assets directory');
	return { output, root, mode: root.buildContext?.mode, isPreview: root.buildContext?.isPreview, directory, worker, bundle, assets, main };
}

/**
 * Converts the Build Output Worker into an inline Wrangler configuration for `createTestHarness()`, which does not
 * read Build Output directly. Unknown binding types fail closed so new bindings get a reviewed local mapping.
 */
export function toWranglerConfig(build, { vars = {} } = {}) {
	const { worker } = build;
	const config = {
		name: worker.name,
		main: build.main,
		compatibility_date: worker.compatibilityDate,
		compatibility_flags: worker.compatibilityFlags ?? [],
		no_bundle: true,
		rules: [{ type: 'ESModule', globs: ['**/*.js', '**/*.mjs'] }],
		vars: {},
		d1_databases: [],
		ratelimits: [],
		exports: worker.exports,
	};
	for (const [name, binding] of Object.entries(worker.env ?? {})) {
		if (binding.type === 'assets')
			config.assets = {
				binding: name,
				directory: build.assets,
				not_found_handling: worker.assets?.notFoundHandling,
				run_worker_first: worker.assets?.runWorkerFirst,
			};
		else if (binding.type === 'text' || binding.type === 'json') config.vars[name] = binding.value;
		else if (binding.type === 'd1') {
			assert.notEqual(binding.dev?.remote, true, 'Remote development bindings are forbidden');
			config.d1_databases.push({ binding: name, database_name: binding.name, database_id: binding.id });
		} else if (binding.type === 'rate-limit') config.ratelimits.push({ name, namespace_id: binding.namespace, simple: binding.simple });
		else throw new Error(`Unmapped Build Output binding type for local tests: ${binding.type} (${name})`);
	}
	Object.assign(config.vars, vars);
	return config;
}
