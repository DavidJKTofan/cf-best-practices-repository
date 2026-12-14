globalThis.process ??= {};
globalThis.process.env ??= {};
import { d as CATALOG_FROM, i as catalogSummary, o as catalogQuery, s as catalogSearch, u as CATALOG_COLUMNS } from "./v2-queries_OgJzo_JN.mjs";
// src/modules/catalog/document-state.ts
function isCatalogListing(path) {
	if (/^\/catalog(?:\.md)?$/.test(path)) return true;
	const family = /^\/families\/([a-z0-9]+(?:-[a-z0-9]+)*)(?:\.md)?$/.exec(path)?.[1];
	return !!family && family.length <= 80;
}
function listingState(url) {
	const copy = new URL(url);
	const family = /^\/families\/([^/.]+)/.exec(copy.pathname)?.[1];
	if (family) copy.searchParams.set("family", family);
	return catalogQuery(copy);
}
function listingSearch(url) {
	const state = listingState(url);
	const params = new URLSearchParams(catalogSearch(state));
	if (url.pathname.startsWith("/families/")) params.delete("family");
	return params.toString();
}
function documentPath(url) {
	const search = isCatalogListing(url.pathname) ? listingSearch(url) : "";
	return `${url.pathname.replace(/\.md$/, "")}${search ? `?${search}` : ""}`;
}
function markdownPath(url) {
	if (url.pathname === "/") return "/index.md";
	const path = documentPath(url);
	const index = path.indexOf("?");
	return index < 0 ? `${path}.md` : `${path.slice(0, index)}.md${path.slice(index)}`;
}
// src/modules/catalog/starter-collections.ts
var COLLECTIONS = {
	"cloudflare-one": {
		title: "Protect the path. Rehearse its recovery.",
		entries: [{
			title: "Stage an Access-protected Tunnel hostname without opening the origin",
			purpose: "01 / Implement the trust boundary"
		}, {
			title: "Diagnose a Tunnel 502 without weakening Access or origin TLS",
			purpose: "02 / Recover without bypassing it"
		}]
	},
	"developer-platform": {
		title: "Bound the read. Make recovery deliberate.",
		entries: [{
			title: "Read D1 summaries with bounded keyset pagination",
			purpose: "01 / Implement a bounded read"
		}, {
			title: "Recover an uncertain D1 write without creating a duplicate",
			purpose: "02 / Rehearse uncertain outcomes"
		}]
	}
};
async function starterCollection(db, family) {
	if (!Object.hasOwn(COLLECTIONS, family)) return null;
	const collection = COLLECTIONS[family];
	const rows = await db.prepare(`SELECT ${CATALOG_COLUMNS} FROM ${CATALOG_FROM} WHERE v.schema_version = 1 AND v.content_type = 'implementation-guide' AND v.primary_family = ?
		AND json_extract(v.lifecycle_json, '$.state') = 'active' AND v.title IN (?, ?) LIMIT 3`).bind(family, ...collection.entries.map((entry) => entry.title)).all();
	if (rows.results.length !== collection.entries.length) return null;
	const entries = collection.entries.map((entry) => {
		const matches = rows.results.filter((row) => row.title === entry.title);
		return matches.length === 1 ? {
			...catalogSummary(matches[0]),
			purpose: entry.purpose
		} : null;
	});
	if (entries.some((entry) => entry === null)) return null;
	return {
		title: collection.title,
		entries: entries.filter((entry) => entry !== null)
	};
}
export { listingState as a, listingSearch as i, documentPath as n, markdownPath as o, isCatalogListing as r, starterCollection as t };

//# sourceMappingURL=starter-collections_BdjFSi0-.mjs.map