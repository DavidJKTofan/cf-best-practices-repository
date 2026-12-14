globalThis.process ??= {};
globalThis.process.env ??= {};
import { t as __exportAll } from "./rolldown-runtime_DXqygftL.mjs";
import { _ as addAttribute, f as renderTemplate, p as maybeRenderHead, r as renderComponent } from "./compiler_g6NV-SGw.mjs";
import { env } from "cloudflare:workers";
import { a as createComponent, i as $$FieldGuide } from "./EntrySummary_DyVOW6Kn.mjs";
import { t as $$EntryList } from "./EntryList_D0Rb9YW_.mjs";
import { C as SITE_URL, S as SITE_NAME, r as listCatalog, t as catalogFacets, x as SITE_DESCRIPTION } from "./v2-queries_OgJzo_JN.mjs";
// src/pages/index.astro
var pages_exports = /* @__PURE__ */ __exportAll({
	default: () => $$Index,
	file: () => $$file,
	url: () => ""
});
var $$Index = createComponent(async ($$result, $$props, $$slots) => {
	const db = env.DB.withSession("first-primary");
	const [page, facets, anchors] = await Promise.all([
		listCatalog(db, new URL(`${SITE_URL}/api/v2/entries?pageSize=6&sort=newest`)),
		catalogFacets(db, new URL(`${SITE_URL}/api/v2/facets`)),
		db.prepare("SELECT practice_id, title FROM BestPractices ORDER BY practice_id").all()
	]);
	return renderTemplate`${renderComponent($$result, "FieldGuide", $$FieldGuide, {
		"title": "Cloudflare recommendations and patterns",
		"canonical": "/",
		"markdown": "/index.md",
		"description": SITE_DESCRIPTION,
		"schema": {
			"@context": "https://schema.org",
			"@type": "CollectionPage",
			name: SITE_NAME,
			url: `${SITE_URL}/`,
			mainEntity: {
				"@type": "ItemList",
				numberOfItems: page.total,
				itemListElement: page.data.map((e, i) => ({
					"@type": "ListItem",
					position: i + 1,
					name: e.title,
					url: `${SITE_URL}${e.canonicalPath}`
				}))
			}
		}
	}, { "default": ($$result) => renderTemplate`${maybeRenderHead($$result)}<section class="hero"><h1>Cloudflare recommendations & patterns</h1><p class="lede">Practical guidance with prerequisites, configuration examples, and official sources. Search the catalog or browse by topic.</p></section><form class="home-search" method="get" action="/catalog" role="search"><label for="find-pattern">Search guidance</label><div><input id="find-pattern" name="q" type="search" placeholder="Try Access, retries, or API security"><button type="submit">Search</button></div></form>${(facets.data.families.length > 0 || facets.data.outcomes.length > 0) && renderTemplate`<section class="journeys" aria-label="Choose a starting point">${facets.data.families.length > 0 && renderTemplate`<div><h2 class="section-label">Browse by family</h2><ul class="journey-links">${facets.data.families.map((family) => renderTemplate`<li${addAttribute(family.slug, "data-family")}><a${addAttribute(`/families/${family.slug}`, "href")}>${family.label}<span>${family.count} <span aria-hidden="true">↗</span></span></a></li>`)}</ul></div>`}${facets.data.outcomes.length > 0 && renderTemplate`<div><h2 class="section-label">Browse by outcome</h2><ul class="journey-links">${facets.data.outcomes.map((outcome) => renderTemplate`<li><a${addAttribute(`/catalog?outcome=${outcome.slug}`, "href")}>${outcome.label}<span aria-hidden="true">↗</span></a></li>`)}</ul></div>`}</section>`}${page.data.length > 0 && renderTemplate`<section class="starting-points" aria-labelledby="recent-heading"><div class="section-heading"><h2 class="section-label" id="recent-heading">Recently updated</h2><a href="/catalog">Browse all ${page.total} entries →</a></div>${renderComponent($$result, "EntryList", $$EntryList, {
		"entries": page.data,
		"headingLevel": "h3"
	})}</section>`}<details class="legacy-index"><summary>Practice quick links</summary><p>Old #practice-ID links remain valid. Follow a title to its complete canonical page.</p><ul>${anchors.results.map((entry) => renderTemplate`<li${addAttribute(`practice-${entry.practice_id}`, "id")}><a${addAttribute(`/practices/${entry.practice_id}`, "href")}>${entry.title}</a></li>`)}</ul></details>` })}`;
}, "/src/pages/index.astro", void 0);
var $$file = "/Users/davidtofan/Documents/GitHub/cf-best-practices-repository/src/pages/index.astro";
// \0virtual:astro:page:src/pages/index@_@astro
var page = () => pages_exports;
export { page };

//# sourceMappingURL=index_9kWIk5-k.mjs.map