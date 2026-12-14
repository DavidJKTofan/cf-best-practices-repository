globalThis.process ??= {};
globalThis.process.env ??= {};
import { t as __exportAll } from "./rolldown-runtime_DXqygftL.mjs";
import { b as createAstro, f as renderTemplate, r as renderComponent } from "./compiler_g6NV-SGw.mjs";
import { a as createComponent } from "./EntrySummary_DyVOW6Kn.mjs";
import { n as $$CatalogPage, t as loadListingPage } from "./listing-page_CLpaWp1j.mjs";
import { env } from "cloudflare:workers";
// src/pages/families/[family].astro
var _family__exports = /* @__PURE__ */ __exportAll({
	default: () => $$Family,
	file: () => $$file,
	url: () => $$url
});
createAstro("https://astro.build");
var $$Family = createComponent(async ($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$Family;
	const state = await loadListingPage(env.DB.withSession("first-primary"), Astro.url);
	Astro.response.status = state.status;
	return renderTemplate`${renderComponent($$result, "CatalogPage", $$CatalogPage, { "state": state })}`;
}, "/src/pages/families/[family].astro", void 0);
var $$file = "/Users/davidtofan/Documents/GitHub/cf-best-practices-repository/src/pages/families/[family].astro";
var $$url = "/families/[family]";
// \0virtual:astro:page:src/pages/families/[family]@_@astro
var page = () => _family__exports;
export { page };

//# sourceMappingURL=_family__BSO-TtwU.mjs.map