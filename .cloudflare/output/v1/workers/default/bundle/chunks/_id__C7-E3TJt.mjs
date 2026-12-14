globalThis.process ??= {};
globalThis.process.env ??= {};
import { t as __exportAll } from "./rolldown-runtime_DXqygftL.mjs";
import { _ as addAttribute, b as createAstro, f as renderTemplate, i as Fragment, p as maybeRenderHead, r as renderComponent } from "./compiler_g6NV-SGw.mjs";
import { env } from "cloudflare:workers";
import { a as createComponent, i as $$FieldGuide, n as $$EntryRatings, r as $$EntryLabels, t as $$EntrySummary } from "./EntrySummary_DyVOW6Kn.mjs";
import { C as SITE_URL, L as HttpError, M as configurationSections, O as modifiedDate, _ as TYPE_LABELS, j as safeUrl, n as getCatalogEntry, r as listCatalog, v as readingSections } from "./v2-queries_OgJzo_JN.mjs";
// src/components/content/ReadingSections.astro
createAstro("https://astro.build");
var $$ReadingSections = createComponent(($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$ReadingSections;
	const { sections } = Astro.props;
	return renderTemplate`${sections.map((section) => renderTemplate`${maybeRenderHead($$result)}<section class="reading-section"${addAttribute(section.id, "id")}><h2>${section.title}</h2>${section.paragraphs?.map((p) => renderTemplate`<p class="prose-text">${p}</p>`)}${section.items && (section.ordered ? renderTemplate`<ol>${section.items.map((text) => renderTemplate`<li>${text}</li>`)}</ol>` : renderTemplate`<ul>${section.items.map((text) => renderTemplate`<li>${text}</li>`)}</ul>`)}${section.diagram && renderTemplate`<figure class="topology"><p class="eyebrow">Topology / text equivalent</p><p class="diagram-text">${section.diagram}</p><figcaption>This text describes the traffic path and trust boundaries; no diagram or JavaScript is required.</figcaption></figure>`}${section.blocks?.map((block) => block.kind === "code" ? renderTemplate`<div class="artifact"><h3>${block.filename} <span class="code-language">${block.language}</span></h3><p>${block.purpose}</p><div class="code-block"${addAttribute(section.id === "expression" ? "expression" : "configuration", "data-copy-kind")}><pre tabindex="0"${addAttribute(block.filename, "aria-label")}><code>${block.code}</code></pre></div></div>` : renderTemplate`<p${addAttribute(["prose-text", { warning: block.kind === "warning" }], "class:list")}>${block.kind === "warning" && renderTemplate`<strong>Note: </strong>`}${block.text}</p>`)}</section>`)}`;
}, "/src/components/content/ReadingSections.astro", void 0);
// src/pages/practices/[id].astro
var _id__exports = /* @__PURE__ */ __exportAll({
	default: () => $$Id,
	file: () => $$file,
	url: () => $$url
});
createAstro("https://astro.build");
var $$Id = createComponent(async ($$result, $$props, $$slots) => {
	const Astro = $$result.createAstro($$props, $$slots);
	Astro.self = $$Id;
	const id = Number(Astro.params.id);
	const db = env.DB.withSession("first-primary");
	let entry;
	let status = 200;
	let related = [];
	if (!Number.isSafeInteger(id) || id < 1 || id > 0x7fffffff) status = 404;
	else try {
		entry = (await getCatalogEntry(db, new URL(`${SITE_URL}/api/v2/entries/${id}`))).data;
		if (entry.primaryFamily) related = (await listCatalog(db, new URL(`${SITE_URL}/api/v2/entries?family=${entry.primaryFamily}&pageSize=4`))).data.filter((r) => r.practiceId !== id).slice(0, 3);
	} catch (err) {
		if (!(err instanceof HttpError && err.status === 404)) console.error(err);
		status = err instanceof HttpError && err.status === 404 ? 404 : 503;
	}
	Astro.response.status = status;
	const path = `/practices/${id}`;
	const sections = entry?.schemaVersion === 1 ? readingSections(entry) : [];
	const updated = modifiedDate(entry?.modifiedAt ?? null);
	const sources = entry?.sources.filter((s) => safeUrl(s.url)) ?? [];
	const legacy = entry?.schemaVersion === 0 ? entry.body : null;
	const configurations = legacy ? configurationSections(legacy) : [];
	const hasNotes = Boolean(legacy?.notes?.trim());
	const hasPrerequisites = Boolean(legacy?.prerequisites?.trim());
	const title = status === 404 ? "Guidance not found" : status === 503 ? "Guidance temporarily unavailable" : entry.title;
	return renderTemplate`${renderComponent($$result, "FieldGuide", $$FieldGuide, {
		"title": title,
		"description": entry?.summary,
		"canonical": path,
		"markdown": `${path}.md`,
		"noindex": status !== 200,
		"mainClass": "reading-page",
		"schema": entry && status === 200 ? [{
			"@context": "https://schema.org",
			"@type": "TechArticle",
			"@id": `${SITE_URL}${path}`,
			url: `${SITE_URL}${path}`,
			headline: entry.title,
			description: entry.summary,
			inLanguage: "en",
			dateModified: updated,
			citation: sources.map((s) => s.url),
			version: entry.revisionId ?? void 0,
			isPartOf: {
				"@type": "WebSite",
				name: "Cloudflare Field Guide",
				url: `${SITE_URL}/`
			}
		}, {
			"@context": "https://schema.org",
			"@type": "BreadcrumbList",
			itemListElement: [{
				"@type": "ListItem",
				position: 1,
				name: "Field guide",
				item: `${SITE_URL}/`
			}, {
				"@type": "ListItem",
				position: 2,
				name: entry.title,
				item: `${SITE_URL}${path}`
			}]
		}] : void 0
	}, { "default": ($$result) => renderTemplate`${maybeRenderHead($$result)}<nav class="breadcrumbs" aria-label="Breadcrumb"><a href="/">Field guide</a> /${" "}${entry?.primaryFamily ? renderTemplate`<a${addAttribute(`/families/${entry.primaryFamily}`, "href")}>${entry.primaryFamily}</a>` : renderTemplate`<a href="/catalog">Browse all</a>`} /${" "}${id}</nav>${status !== 200 || !entry ? renderTemplate`<section class="empty-state"><h1>${title}</h1><p>${status === 404 ? "This ID has no current published guidance. Drafts and previews are never public." : "Please retry in a moment."}</p><a href="/catalog">Browse published guidance</a></section>` : renderTemplate`${renderComponent($$result, "Fragment", Fragment, {}, { "default": ($$result) => renderTemplate`<header class="page-heading reading-heading"><p class="eyebrow">${TYPE_LABELS[entry.type]} / No. ${entry.practiceId}${entry.revisionId && ` / Revision ${entry.revisionId}`}</p><h1>${entry.title}</h1>${renderComponent($$result, "EntryLabels", $$EntryLabels, { "entry": entry })}${entry.lifecycle.state !== "active" && renderTemplate`<aside class="empty-state" aria-label="Publication status"><strong>${entry.lifecycle.state === "superseded" ? "Superseded guidance" : "Deprecated guidance"}</strong><p>${entry.lifecycle.reason}</p>${entry.lifecycle.supersededBy && renderTemplate`<a${addAttribute(`/practices/${entry.lifecycle.supersededBy}`, "href")}>Read the replacement guidance →</a>`}</aside>`}<p class="lede">${entry.schemaVersion === 0 ? entry.body.description : entry.summary}</p><div class="reading-overview">${renderComponent($$result, "EntryRatings", $$EntryRatings, { "entry": entry })}<a${addAttribute(`${path}.md`, "href")} target="_blank" rel="noopener noreferrer">Read as Markdown ↗</a></div></header><div class="reading-grid"><aside class="contents"><details class="contents-disclosure" open><summary>On this page</summary><nav aria-label="On this page">${sections.map((s) => renderTemplate`<a${addAttribute(`#${s.id}`, "href")}>${s.title}</a>`)}${legacy && renderTemplate`${renderComponent($$result, "Fragment", Fragment, {}, { "default": ($$result) => renderTemplate`${hasPrerequisites && renderTemplate`<a href="#legacy-context">Before you begin</a>`}${configurations.map((section) => renderTemplate`<a${addAttribute(`#${section.kind}`, "href")}>${section.heading}</a>`)}${hasNotes && renderTemplate`<a href="#notes">Implementation notes</a>`}` })}`}<a href="#sources">Sources & freshness</a>${related.length > 0 && renderTemplate`<a href="#related">Related guidance</a>`}</nav></details><script type="module" src="/contents.js"><\/script></aside><article class="reading-body">${legacy ? renderTemplate`${renderComponent($$result, "Fragment", Fragment, {}, { "default": ($$result) => renderTemplate`${hasPrerequisites && renderTemplate`<section id="legacy-context"><h2>Before you begin</h2><p class="prose-text">${legacy.prerequisites}</p></section>`}${configurations.map((section) => renderTemplate`<section${addAttribute(section.kind, "id")}><h2>${section.heading}</h2><div class="code-block is-wrapped"${addAttribute(section.kind, "data-copy-kind")}><pre tabindex="0"${addAttribute(section.heading, "aria-label")}><code>${section.text}</code></pre></div></section>`)}${hasNotes && renderTemplate`<section id="notes"><h2>Implementation notes</h2><p class="prose-text">${legacy.notes}</p></section>`}` })}` : renderTemplate`${renderComponent($$result, "Fragment", Fragment, {}, { "default": ($$result) => renderTemplate`<dl class="facts"><div><dt>Products</dt><dd>${entry.products.join(" + ")}</dd></div><div><dt>Evidence</dt><dd>${entry.evidence}</dd></div><div><dt>Product maturity</dt><dd>${entry.maturity}</dd></div></dl>${renderComponent($$result, "ReadingSections", $$ReadingSections, { "sections": sections })}` })}`}<section id="sources" class="reading-section"><h2>Sources & freshness</h2>${(sources.length > 0 || legacy?.feature_url && safeUrl(legacy.feature_url)) && renderTemplate`<ul>${sources.map((source) => renderTemplate`<li><a${addAttribute(source.url, "href")} rel="noreferrer">${legacy && source.title === "Recorded legacy source" ? "Source documentation" : source.title}</a></li>`)}${legacy?.feature_url && safeUrl(legacy.feature_url) && renderTemplate`<li><a${addAttribute(safeUrl(legacy.feature_url), "href")}>${legacy.feature_name ?? "Feature"} documentation</a></li>`}</ul>`}<dl class="facts"><div><dt>Editorial update</dt><dd>${updated ? renderTemplate`<time${addAttribute(updated, "datetime")}>${updated.slice(0, 10)}</time>` : "Not recorded"}</dd></div><div><dt>Fact verified</dt><dd>${entry.factVerifiedAt ?? "Not recorded"}</dd></div><div><dt>Review due</dt><dd>${entry.reviewDueAt ?? "Not recorded"}</dd></div></dl>${legacy && renderTemplate`<p class="entry-meta">Product family and maturity are not classified. Confirm current applicability in the source documentation before use.</p>`}<p class="entry-meta">A documentation review is not evidence of deployment testing or of your account's entitlement.</p></section>${related.length > 0 && renderTemplate`<section id="related" class="reading-section"><h2>Related guidance</h2><p>More published notes in the same family, ordered by title; not a required implementation sequence.</p>${related.map((r) => renderTemplate`${renderComponent($$result, "EntrySummary", $$EntrySummary, {
		"entry": r,
		"headingLevel": "h3"
	})}`)}</section>`}<p class="back-link"><a${addAttribute(entry.primaryFamily ? `/families/${entry.primaryFamily}` : "/catalog", "href")}>Continue browsing ${entry.primaryFamily ? "this family" : "the field guide"} →</a></p></article></div>` })}`}` })}`;
}, "/src/pages/practices/[id].astro", void 0);
var $$file = "/Users/davidtofan/Documents/GitHub/cf-best-practices-repository/src/pages/practices/[id].astro";
var $$url = "/practices/[id]";
// \0virtual:astro:page:src/pages/practices/[id]@_@astro
var page = () => _id__exports;
export { page };

//# sourceMappingURL=_id__C7-E3TJt.mjs.map