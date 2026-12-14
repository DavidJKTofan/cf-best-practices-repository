import { defineConfig } from 'astro/config';
import cloudflare from '@astrojs/cloudflare';

// The adapter (Cloudflare Vite plugin 2) reads Worker settings from cloudflare.config.ts; `cf build` writes Build
// Output to .cloudflare/output/v1/. Staging is a `cf` mode (`--mode staging`), not a separate config path.
export default defineConfig({
	output: 'server',
	adapter: cloudflare({ imageService: 'passthrough', remoteBindings: false }),
	session: false,
	trailingSlash: 'never',
	build: { inlineStylesheets: 'never' },
	vite: { build: { sourcemap: true } },
});
