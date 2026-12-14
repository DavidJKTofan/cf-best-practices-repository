import { fileURLToPath } from 'node:url';
import { readFile } from 'node:fs/promises';
// Wrangler stays a devDependency for D1 export/large imports and its SQL splitter/test-harness APIs.
import wrangler from 'wrangler';
import { cloudflareTest, readD1Migrations } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

export default defineConfig({
	plugins: [
		cloudflareTest(async () => ({
			// Bindings, compatibility settings and exports come from cloudflare.config.ts (evaluated in mode `test`).
			// Framework-independent domain/gateway suite; built Astro is tested separately.
			config: true,
			main: './src/index.ts',
			miniflare: {
				// cloudflare.config.ts has no asset directory (Vite supplies it at build time); without one the plugin drops
				// the ASSETS binding. Serve the source public/ files, as the former wrangler.jsonc `assets.directory` did.
				assets: { directory: fileURLToPath(new URL('./public', import.meta.url)) },
				// Test-only binding so test/apply-migrations.js can build the schema from ./migrations
				bindings: {
					TEST_REVIEW_SQL: wrangler.unstable_splitSqlQuery(
						await readFile(new URL('./data/content-review-2026-12-14.sql', import.meta.url), 'utf8'),
					),
					TEST_STARTER_SQL: wrangler.unstable_splitSqlQuery(
						await readFile(new URL('./data/phase5/local-starters.sql', import.meta.url), 'utf8'),
					),
					TEST_MIGRATIONS: await readD1Migrations(fileURLToPath(new URL('./migrations', import.meta.url))),
					TEST_CATALOG_SQL: (
						await Promise.all(
							[
								'initial_data.sql',
								'data/copyable-expressions.sql',
								'data/content-review-2026-10-29.sql',
								'data/catalog-taxonomy.sql',
								'data/phase5-products.sql',
								'data/content-review-2026-11-30.sql',
								'data/content-review-2026-12-14.sql',
								'data/content-review-2026-12-14-corrections.sql',
							].map(async (path) => wrangler.unstable_splitSqlQuery(await readFile(new URL(path, import.meta.url), 'utf8'))),
						)
					).flat(),
				},
			},
		})),
	],
	test: {
		setupFiles: ['./test/apply-migrations.js'],
	},
});
