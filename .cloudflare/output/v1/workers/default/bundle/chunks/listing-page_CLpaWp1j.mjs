globalThis.process ??= {};
globalThis.process.env ??= {};
import { C as SITE_URL, _ as TYPE_LABELS, a as CATALOG_FILTER_KEYS, c as hasCatalogFilters, f as LEGACY_FILTER_KEYS, p as emptyLegacyFacets, r as listCatalog, s as catalogSearch, t as catalogFacets } from "./v2-queries_OgJzo_JN.mjs";
import { a as listingState, n as documentPath, o as markdownPath, t as starterCollection } from "./starter-collections_BdjFSi0-.mjs";
import { _ as addAttribute, b as createAstro, f as renderTemplate, i as Fragment, p as maybeRenderHead, r as renderComponent } from "./compiler_g6NV-SGw.mjs";
import { a as createComponent, i as $$FieldGuide } from "./EntrySummary_DyVOW6Kn.mjs";
import { t as $$EntryList } from "./EntryList_D0Rb9YW_.mjs";
// src/modules/catalog/filter-presentation.ts
var PRACTICE_FILTER_GROUPS = [
	{
		key: "categoryId",
		group: "categories",
		label: "Category",
		empty: "All categories"
	},
	{
		key: "featureId",
		group: "features",
		label: "Feature",
		empty: "All features"
	},
	{
		key: "domain",
		group: "domains",
		label: "Domain",
		empty: "All domains"
	},
	{
		key: "level",
		group: "levels",
		label: "Level",
		empty: "All levels"
	},
	{
		key: "impact",
		group: "impacts",
		label: "Impact",
		empty: "Any impact"
	},
	{
		key: "difficulty",
		group: "difficulties",
		label: "Difficulty",
		empty: "Any difficulty"
	}
];
function activeFilters(query, registry, familyLocked = false) {
	return CATALOG_FILTER_KEYS.filter((key) => query[key] && !(key === "family" && familyLocked)).map((key) => {
		const practice = PRACTICE_FILTER_GROUPS.find((group) => group.key === key);
		if (practice) {
			const value = registry.legacy[practice.group].find((option) => option.value === query[key])?.label ?? query[key];
			return {
				key,
				label: `${practice.label}: ${value}`
			};
		}
		const labels = {
			q: "Search",
			family: "Family",
			product: "Product",
			outcome: "Outcome",
			type: "Type"
		};
		let value = query[key];
		if (key === "type") value = TYPE_LABELS[value] ?? value;
		for (const [filter, group] of [
			["family", "families"],
			["product", "products"],
			["outcome", "outcomes"]
		]) if (key === filter) value = registry[group].find((option) => option.slug === value)?.label ?? value;
		return {
			key,
			label: `${labels[key] ?? key}: ${value}`
		};
	});
}
// src/components/catalog/FilterForm.astro
createAstro("https://astro.build");
var $$FilterForm = createComponent(($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$FilterForm;
	const { query, facets, registry, action = "/catalog", familyLocked = false } = Astro.props;
	const visibleGroups = [
		{
			key: "family",
			label: "Product family",
			options: facets.families
		},
		{
			key: "product",
			label: "Product",
			options: facets.products
		},
		{
			key: "type",
			label: "Content type",
			options: facets.types.map((t) => ({
				...t,
				label: TYPE_LABELS[t.slug] ?? t.slug
			}))
		},
		{
			key: "outcome",
			label: "Desired outcome",
			options: facets.outcomes
		}
	].filter((group) => (!familyLocked || group.key !== "family") && (group.options.length > 0 || query[group.key]));
	const practiceGroups = PRACTICE_FILTER_GROUPS.filter((group) => facets.legacy[group.group].length > 0 || query[group.key]);
	return renderTemplate`${maybeRenderHead($$result)}<form method="get"${addAttribute(action, "action")} class="filters" role="search" aria-label="Search and filter guidance"><label class="search-field">Search guidance<input name="q" type="search"${addAttribute(query.q, "value")} placeholder="A product, problem, or pattern…" maxlength="400" autocomplete="off"></label>${practiceGroups.length > 0 && renderTemplate`<fieldset class="practice-filters"><legend>Practice filters</legend><div class="filter-grid">${practiceGroups.map(({ key, group, label, empty }) => renderTemplate`<label>${label}<select${addAttribute(key, "name")}><option value="">${empty}</option>${query[key] && !facets.legacy[group].some((option) => option.value === query[key]) && renderTemplate`<option${addAttribute(query[key], "value")} selected>${registry.legacy[group].find((option) => option.value === query[key])?.label ?? query[key]} (0)</option>`}${facets.legacy[group].map((option) => renderTemplate`<option${addAttribute(option.value, "value")}${addAttribute(query[key] === option.value, "selected")}>${option.label} (${option.count})</option>`)}</select></label>`)}</div></fieldset>`}<details class="filter-disclosure"${addAttribute(visibleGroups.some((group) => query[group.key]) || query.sort !== "title" || query.pageSize !== 20, "open")}><summary>More filters & sort</summary><div class="filter-grid">${visibleGroups.map(({ key, label, options }) => renderTemplate`<label>${label}<select${addAttribute(key, "name")}><option value="">All</option>${query[key] && !options.some((o) => o.slug === query[key]) && renderTemplate`<option${addAttribute(query[key], "value")} selected>${query[key]} (0)</option>`}${options.map((option) => renderTemplate`<option${addAttribute(option.slug, "value")}${addAttribute(query[key] === option.slug, "selected")}>${option.label} (${option.count})</option>`)}</select></label>`)}<label>Sort by<select name="sort"><option value="title"${addAttribute(query.sort === "title", "selected")}>Title A–Z</option><option value="newest"${addAttribute(query.sort === "newest", "selected")}>Editorial update</option></select></label><label>Per page<select name="pageSize">${[
		10,
		20,
		50
	].includes(query.pageSize) ? null : renderTemplate`<option${addAttribute(query.pageSize, "value")} selected>${query.pageSize}</option>`}${[
		10,
		20,
		50
	].map((n) => renderTemplate`<option${addAttribute(n, "value")}${addAttribute(query.pageSize === n, "selected")}>${n}</option>`)}</select></label></div></details><div class="form-actions"><button type="submit">Search</button><a${addAttribute(action, "href")}>Clear filters</a></div></form>`;
}, "/src/components/catalog/FilterForm.astro", void 0);
// src/components/catalog/DomainLegend.astro
createAstro("https://astro.build");
var $$DomainLegend = createComponent(($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$DomainLegend;
	const { domains } = Astro.props;
	return renderTemplate`${domains.length > 0 && renderTemplate`${maybeRenderHead($$result)}<div class="domain-legend" aria-label="Domain color legend"><span>Domain colors</span><ul role="list">${domains.map((domain) => renderTemplate`<li><span class="classification-label"${addAttribute(domain.value, "data-domain")}>${domain.label}</span></li>`)}</ul></div>`}`;
}, "/src/components/catalog/DomainLegend.astro", void 0);
// src/components/catalog/ActiveFilters.astro
createAstro("https://astro.build");
var $$ActiveFilters = createComponent(($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$ActiveFilters;
	const { query, registry, base, family } = Astro.props.state;
	const selected = activeFilters(query, registry, Boolean(family));
	const without = (key) => {
		const params = new URLSearchParams(catalogSearch({
			...query,
			[key]: "",
			page: 1
		}));
		if (family) params.delete("family");
		return `${base}${params.size ? `?${params}` : ""}`;
	};
	return renderTemplate`${selected.length > 0 && renderTemplate`${maybeRenderHead($$result)}<nav class="active-filters" aria-label="Active filters"><span>Filtered by</span>${selected.map((filter) => renderTemplate`<a${addAttribute(without(filter.key), "href")}${addAttribute(`Remove ${filter.label}`, "aria-label")}><span>${filter.label}</span><span aria-hidden="true">×</span></a>`)}</nav>`}`;
}, "/src/components/catalog/ActiveFilters.astro", void 0);
// src/components/catalog/CatalogPage.astro
createAstro("https://astro.build");
var $$CatalogPage = createComponent(($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$CatalogPage;
	const { query, family, base, familyLabel, result, facets, registry, status, starter } = Astro.props.state;
	const failed = status === 503;
	const missing = status === 404;
	const pageLink = (page) => {
		const params = new URLSearchParams(catalogSearch({
			...query,
			page
		}));
		if (family) params.delete("family");
		return `${base}${params.size ? `?${params}` : ""}`;
	};
	const intros = {
		"application-services": "Narrow the match. Understand the action. Observe before enforcing.",
		"cloudflare-one": "Identity, connectivity, and policy. Start with a protected application path, then rehearse failure recovery without weakening its trust boundaries.",
		"developer-platform": "Build for bounded reads, retries, and partial failures. Start with an implementation guide, then rehearse its operational recovery."
	};
	const title = missing ? "Family not found" : familyLabel || "Catalog";
	return renderTemplate`${renderComponent($$result, "FieldGuide", $$FieldGuide, {
		"title": title,
		"canonical": documentPath(Astro.url),
		"markdown": markdownPath(Astro.url),
		"noindex": failed || missing,
		"schema": !failed && !missing ? {
			"@context": "https://schema.org",
			"@type": "CollectionPage",
			name: title,
			url: `${SITE_URL}${documentPath(Astro.url)}`,
			mainEntity: {
				"@type": "ItemList",
				numberOfItems: result?.count ?? 0,
				itemListElement: result?.data.map((e, i) => ({
					"@type": "ListItem",
					position: i + 1,
					name: e.title,
					url: `${SITE_URL}${e.canonicalPath}`
				}))
			}
		} : void 0
	}, {
		"default": ($$result) => renderTemplate`${maybeRenderHead($$result)}<nav class="breadcrumbs" aria-label="Breadcrumb"><a href="/">Field guide</a><span aria-hidden="true"> / </span>${family ? renderTemplate`<a href="/catalog">Browse all</a>` : "Browse all"}${family && renderTemplate`<span> / ${familyLabel || family}</span>`}</nav><header class="page-heading"><h1>${title}</h1><p class="lede">${intros[family] ?? "Search recommendations, architectures, and implementation guides. Open an entry for full details and sources."}</p></header>${!failed && starter && renderTemplate`<section class="starter-collection" aria-labelledby="starter-heading"><div><p class="eyebrow">Start here</p><h2 id="starter-heading">${starter.title}</h2></div><ol>${starter.entries.map((entry) => renderTemplate`<li><p class="eyebrow">${entry.purpose}</p><a${addAttribute(entry.canonicalPath, "href")}>${entry.title} →</a></li>`)}</ol></section>`}${missing ? renderTemplate`<section class="empty-state"><h2>No published family here</h2><p>Empty or unknown families do not have a hub.</p><a href="/catalog">Browse published guidance</a></section>` : renderTemplate`${renderComponent($$result, "Fragment", Fragment, {}, { "default": ($$result) => renderTemplate`<p class="visually-hidden" role="status" aria-live="polite" data-catalog-status></p><div class="catalog-grid" data-catalog-view><aside>${renderComponent($$result, "FilterForm", $$FilterForm, {
			"query": query,
			"facets": facets,
			"registry": registry,
			"action": base,
			"familyLocked": !!family
		})}</aside><section aria-label="Search results" data-catalog-results>${renderComponent($$result, "DomainLegend", $$DomainLegend, { "domains": facets.legacy.domains.length > 0 ? registry.legacy.domains : [] })}<p class="results-count" role="status">${failed ? "Results temporarily unavailable" : `${result?.total ?? 0} matching entries`}${" "}<span>${!failed && `Page ${query.page} of ${result?.pages || 1}`}</span></p>${renderComponent($$result, "ActiveFilters", $$ActiveFilters, { "state": Astro.props.state })}${failed ? renderTemplate`<div class="empty-state"><h2>The catalog is temporarily unavailable</h2><p>Your search is preserved in the form. Please try again.</p><a${addAttribute(documentPath(Astro.url), "href")}>Retry this search</a></div>` : result?.data.length ? renderTemplate`${renderComponent($$result, "EntryList", $$EntryList, { "entries": result.data })}` : renderTemplate`<div class="empty-state"><h2>No matching guidance</h2><p>Try a broader phrase or remove a filter. Some practices do not have a product family assigned.</p><a${addAttribute(base, "href")}>Reset this search</a></div>`}${result && result.pages > 1 && renderTemplate`<nav class="pagination" aria-label="Result pages">${result.links.previous ? renderTemplate`<a rel="prev"${addAttribute(pageLink(query.page - 1), "href")}>← Previous</a>` : renderTemplate`<span>Previous</span>`}<span>${query.page} / ${result.pages || 1}</span>${result.links.next ? renderTemplate`<a rel="next"${addAttribute(pageLink(query.page + 1), "href")}>Next →</a>` : renderTemplate`<span>Next</span>`}</nav>`}</section></div>` })}`}`,
		"head": ($$result) => renderTemplate`<script type="module" src="/catalog-search.js"><\/script>`
	})}`;
}, "/src/components/catalog/CatalogPage.astro", void 0);
// src/modules/catalog/listing-page.ts
async function loadListingPage(db, url) {
	const query = listingState(url);
	const family = url.pathname.startsWith("/families/") ? query.family : "";
	const base = family ? `/families/${family}` : "/catalog";
	let result;
	let facets = {
		types: [],
		families: [],
		products: [],
		outcomes: [],
		legacy: emptyLegacyFacets()
	};
	let registry = facets;
	let familyLabel = "";
	let status = 200;
	let starter = null;
	try {
		const all = (await catalogFacets(db, new URL(`${SITE_URL}/api/v2/facets`))).data;
		registry = all;
		familyLabel = all.families.find((f) => f.slug === family)?.label ?? "";
		if (family && !familyLabel) status = 404;
		else {
			const effective = new URL(`${SITE_URL}/api/v2/entries?${catalogSearch(query)}`);
			[result, {data: facets}] = await Promise.all([listCatalog(db, effective), hasCatalogFilters(query) ? catalogFacets(db, effective) : Promise.resolve({ data: all })]);
			if (family && query.page === 1 && !query.q && !query.product && !query.outcome && !query.type && !LEGACY_FILTER_KEYS.some((key) => query[key])) starter = await starterCollection(db, family);
		}
	} catch (err) {
		console.error(err);
		status = 503;
	}
	return {
		query,
		family,
		base,
		familyLabel,
		result,
		facets,
		registry,
		status,
		starter
	};
}
export { $$CatalogPage as n, loadListingPage as t };

//# sourceMappingURL=listing-page_CLpaWp1j.mjs.map