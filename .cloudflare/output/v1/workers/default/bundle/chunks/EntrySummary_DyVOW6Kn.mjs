globalThis.process ??= {};
globalThis.process.env ??= {};
import { C as SITE_URL, S as SITE_NAME, _ as TYPE_LABELS, b as DISCLAIMER } from "./v2-queries_OgJzo_JN.mjs";
import { H as InvalidComponentArgs, _ as addAttribute, b as createAstro, f as renderTemplate, k as AstroError, l as renderSlot, m as renderHead, p as maybeRenderHead, r as renderComponent, y as unescapeHTML } from "./compiler_g6NV-SGw.mjs";
// node_modules/@astrojs/runtime/dist/internal/server/astro-component.js
function baseCreateComponent(cb, moduleId, propagation) {
	const name = moduleId?.split("/").pop()?.replace(".astro", "") ?? "";
	const fn = function(result, props, slots) {
		if (arguments.length !== 3 || !result || typeof result !== "object") throw new AstroError({
			...InvalidComponentArgs,
			message: InvalidComponentArgs.message(name)
		});
		return cb(result, props, slots);
	};
	Object.defineProperty(fn, "name", {
		value: name,
		writable: false
	});
	fn.isAstroComponentFactory = true;
	fn.moduleId = moduleId;
	fn.propagation = propagation;
	return fn;
}
function createComponentWithOptions(opts) {
	return baseCreateComponent(opts.factory, opts.moduleId, opts.propagation);
}
function createComponent(arg1, moduleId, propagation) {
	if (typeof arg1 === "function") return baseCreateComponent(arg1, moduleId, propagation);
	else return createComponentWithOptions(arg1);
}
// src/layouts/FieldGuide.astro
createAstro("https://astro.build");
var $$FieldGuide = createComponent(($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$FieldGuide;
	const { title, description = "Unofficial, sourced Cloudflare recommendations and implementation patterns.", canonical, markdown, schema, noindex = false, mainClass } = Astro.props;
	const absolute = `${SITE_URL}${canonical}`;
	const structured = schema ? JSON.stringify(schema).replace(/</g, "\\u003c") : null;
	return renderTemplate`<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title} | ${SITE_NAME}</title><meta name="description"${addAttribute(description, "content")}><meta name="color-scheme" content="light dark">${noindex && renderTemplate`<meta name="robots" content="noindex">`}<link rel="canonical"${addAttribute(absolute, "href")}>${markdown && renderTemplate`<link rel="alternate" type="text/markdown"${addAttribute(markdown, "href")}>`}<link rel="icon" href="/favicon.png"><meta property="og:type"${addAttribute(canonical.startsWith("/practices/") ? "article" : "website", "content")}><meta property="og:title"${addAttribute(title, "content")}><meta property="og:description"${addAttribute(description, "content")}><meta property="og:url"${addAttribute(absolute, "content")}><meta property="og:site_name"${addAttribute(SITE_NAME, "content")}><meta name="twitter:card" content="summary"><script src="/theme-init.js"><\/script><script type="module" src="/theme.js"><\/script><script type="module" src="/code-blocks.js"><\/script><script type="module" src="/webmcp.js"><\/script>${renderSlot($$result, $$slots["head"])}${structured && renderTemplate`<script type="application/ld+json">${unescapeHTML(structured)}<\/script>`}${renderHead($$result)}</head><body><a class="skip-link" href="#main">Skip to content</a><header class="masthead page-width"><a class="wordmark" href="/"><img src="/favicon.png" width="28" height="28" alt=""><strong>Cloudflare Field Guide</strong></a><nav aria-label="Main navigation"><a href="/catalog"${addAttribute(canonical.split("?")[0] === "/catalog" ? "page" : void 0, "aria-current")}>Catalog</a><a href="/api-docs">API docs</a><button class="theme-switch" type="button" aria-label="Toggle color theme"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true"><circle cx="12" cy="12" r="8"></circle><path d="M12 4a8 8 0 0 1 0 16Z" fill="currentColor" stroke="none"></path></svg><span>Theme</span></button></nav></header><main${addAttribute(["page-width", mainClass], "class:list")} id="main">${renderSlot($$result, $$slots["default"])}</main><footer class="page-width footer"><p>${DISCLAIMER}</p><div class="footer-links"><a href="/llms.txt" target="_blank" rel="noopener noreferrer">Agent index</a><a href="/openapi.json" target="_blank" rel="noopener noreferrer">OpenAPI</a>${markdown && renderTemplate`<a${addAttribute(markdown, "href")} target="_blank" rel="noopener noreferrer" data-markdown-link>Read as Markdown</a>`}<a href="https://github.com/DavidJKTofan/cf-best-practices-repository#disclaimer" target="_blank" rel="noopener noreferrer">Disclaimer & liability</a></div><small>Not affiliated with or endorsed by Cloudflare. Cloudflare and related marks belong to Cloudflare, Inc.</small></footer></body></html>`;
}, "/src/layouts/FieldGuide.astro", void 0);
// src/components/catalog/EntryLabels.astro
createAstro("https://astro.build");
var $$EntryLabels = createComponent(($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$EntryLabels;
	const { entry } = Astro.props;
	const classification = entry.legacyClassification;
	return renderTemplate`${classification && (classification.domain || classification.category || classification.feature) && renderTemplate`${maybeRenderHead($$result)}<div class="entry-labels" aria-label="Recorded classification">${classification.domain && renderTemplate`<span class="classification-label"${addAttribute(classification.domain, "data-domain")}>${classification.domain}</span>`}${classification.category && renderTemplate`<span class="classification-label classification-label--topic">${classification.category}</span>`}${classification.feature && classification.feature !== classification.category && renderTemplate`<span class="classification-label classification-label--topic">${classification.feature}</span>`}</div>`}`;
}, "/src/components/catalog/EntryLabels.astro", void 0);
// src/components/catalog/EntryRatings.astro
createAstro("https://astro.build");
var $$EntryRatings = createComponent(($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$EntryRatings;
	const { entry } = Astro.props;
	const classification = entry.legacyClassification;
	const ratings = classification ? [
		{
			label: "Level",
			value: classification.level
		},
		{
			label: "Impact",
			value: classification.impact
		},
		{
			label: "Difficulty",
			value: classification.difficulty
		}
	].filter((rating) => rating.value) : [];
	return renderTemplate`${ratings.length > 0 && renderTemplate`${maybeRenderHead($$result)}<dl class="entry-ratings" aria-label="Practice ratings">${ratings.map(({ label, value }) => renderTemplate`<div${addAttribute(label, "data-rating")}><dt>${label}</dt><dd>${label === "Level" ? renderTemplate`<span class="classification-label level-label"${addAttribute(value, "data-level")}>${value}</span>` : value}</dd></div>`)}</dl>`}`;
}, "/src/components/catalog/EntryRatings.astro", void 0);
// src/components/catalog/EntrySummary.astro
createAstro("https://astro.build");
var $$EntrySummary = createComponent(($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$EntrySummary;
	const { entry, headingLevel: Heading = "h2" } = Astro.props;
	return renderTemplate`${maybeRenderHead($$result)}<article class="entry-row"${addAttribute(entry.primaryFamily ?? "legacy", "data-family")}><div class="entry-main">${(entry.schemaVersion !== 0 || entry.lifecycle.state !== "active") && renderTemplate`<p class="eyebrow">${entry.lifecycle.state !== "active" && renderTemplate`<strong>${entry.lifecycle.state} / </strong>`}${entry.schemaVersion !== 0 && (TYPE_LABELS[entry.type] ?? entry.type)}${entry.products.length > 0 && renderTemplate`<span> / ${entry.products.join(" + ")}</span>`}</p>`}${renderComponent($$result, "Heading", Heading, { "class": "entry-title" }, { "default": ($$result) => renderTemplate`<a${addAttribute(entry.canonicalPath, "href")}>${entry.title}</a>` })}<p class="entry-description">${entry.summary}</p></div>${renderComponent($$result, "EntryLabels", $$EntryLabels, { "entry": entry })}${renderComponent($$result, "EntryRatings", $$EntryRatings, { "entry": entry })}${entry.schemaVersion !== 0 && renderTemplate`<p class="entry-evidence entry-meta">${entry.evidence === "public-docs" ? "Public documentation reviewed" : entry.evidence}<br>${entry.factVerifiedAt ?? "Fact-verification date not recorded"}</p>`}</article>`;
}, "/src/components/catalog/EntrySummary.astro", void 0);
export { createComponent as a, $$FieldGuide as i, $$EntryRatings as n, $$EntryLabels as r, $$EntrySummary as t };

//# sourceMappingURL=EntrySummary_DyVOW6Kn.mjs.map