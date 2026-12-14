globalThis.process ??= {};
globalThis.process.env ??= {};
import { t as __exportAll } from "./rolldown-runtime_DXqygftL.mjs";
import { b as createAstro, f as renderTemplate, r as renderComponent } from "./compiler_g6NV-SGw.mjs";
import { a as createComponent } from "./EntrySummary_DyVOW6Kn.mjs";
import { n as $$CatalogPage, t as loadListingPage } from "./listing-page_CLpaWp1j.mjs";
import { env } from "cloudflare:workers";
// src/pages/catalog.astro
var catalog_exports = /* @__PURE__ */ __exportAll({
	default: () => $$Catalog,
	file: () => $$file,
	url: () => $$url
});
createAstro("https://astro.build");
var $$Catalog = createComponent(async ($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$Catalog;
	const state = await loadListingPage(env.DB.withSession("first-primary"), Astro.url);
	Astro.response.status = state.status;
	return renderTemplate`${renderComponent($$result, "CatalogPage", $$CatalogPage, { "state": state })}`;
}, "/src/pages/catalog.astro", void 0);
var $$file = "/Users/davidtofan/Documents/GitHub/cf-best-practices-repository/src/pages/catalog.astro";
var $$url = "/catalog";
// \0virtual:astro:page:src/pages/catalog@_@astro
var page = () => catalog_exports;
export { page };

//# sourceMappingURL=catalog_-mquN96l.mjs.map