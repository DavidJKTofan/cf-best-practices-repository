globalThis.process ??= {};
globalThis.process.env ??= {};
import { _ as addAttribute, b as createAstro, f as renderTemplate, p as maybeRenderHead, r as renderComponent } from "./compiler_g6NV-SGw.mjs";
import { a as createComponent, t as $$EntrySummary } from "./EntrySummary_DyVOW6Kn.mjs";
// src/components/catalog/EntryList.astro
createAstro("https://astro.build");
var $$EntryList = createComponent(($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$EntryList;
	const { entries, headingLevel = "h2" } = Astro.props;
	const hasRatings = entries.some((entry) => {
		const c = entry.legacyClassification;
		return c && (c.level || c.impact || c.difficulty);
	});
	return renderTemplate`${entries.length > 0 && renderTemplate`${maybeRenderHead($$result)}<div${addAttribute(["entry-list", { "entry-list--rated": hasRatings }], "class:list")}><div class="entry-list-head" aria-hidden="true"><span>Guidance</span><span>${hasRatings ? "Topic" : "Evidence & freshness"}</span>${hasRatings && renderTemplate`<div class="entry-rating-head"><span>Level</span><span>Impact</span><span>Difficulty</span></div>`}</div>${entries.map((entry) => renderTemplate`${renderComponent($$result, "EntrySummary", $$EntrySummary, {
		"entry": entry,
		"headingLevel": headingLevel
	})}`)}</div>`}`;
}, "/src/components/catalog/EntryList.astro", void 0);
export { $$EntryList as t };

//# sourceMappingURL=EntryList_D0Rb9YW_.mjs.map