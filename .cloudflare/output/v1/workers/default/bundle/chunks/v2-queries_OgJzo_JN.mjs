globalThis.process ??= {};
globalThis.process.env ??= {};
// src/http.ts
var HttpError = class extends Error {
	status;
	headers;
	constructor(status, message, headers = {}) {
		super(message);
		this.status = status;
		this.headers = headers;
	}
};
var API_HEADERS = {
	"X-Content-Type-Options": "nosniff",
	"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
	"Referrer-Policy": "strict-origin-when-cross-origin",
	"X-Robots-Tag": "noindex",
	"Content-Signal": "search=yes, ai-input=yes, ai-train=no"
};
function json(data, { status = 200, headers = {} } = {}) {
	return Response.json(data, {
		status,
		headers: {
			...API_HEADERS,
			...headers
		}
	});
}
function log(level, message, fields = {}) {
	console[level](JSON.stringify({
		message,
		...fields
	}));
}
function parseId(value) {
	if (typeof value !== "string" && typeof value !== "number") return null;
	const id = Number(value);
	return Number.isInteger(id) && id > 0 && id <= 0x7fffffff ? id : null;
}
// src/practice-validation.ts
var ENUMS = {
	domain: [
		"Security",
		"Performance",
		"Reliability",
		"General"
	],
	recommendation_level: [
		"Mandatory",
		"Recommended",
		"Optional",
		"Situational"
	],
	impact_level: [
		"High",
		"Medium",
		"Low"
	],
	difficulty_level: [
		"Easy",
		"Medium",
		"Complex"
	]
};
var TEXT_LIMITS = {
	title: 500,
	description: 5e3,
	prerequisites: 5e3,
	expression: 5e3,
	expressions_configuration_details: 5e3,
	source_reference: 1e3,
	notes: 5e3
};
function validatePractice(input) {
	if (!input || typeof input !== "object" || Array.isArray(input)) throw new HttpError(400, "Request body must be a JSON object");
	const body = input;
	const errors = [];
	const text = (field, required) => {
		const raw = body[field];
		if (raw !== void 0 && raw !== null && typeof raw !== "string") {
			errors.push(`${field} must be a string`);
			return null;
		}
		const value = (raw ?? "").replace(/\0/g, "").trim();
		if (!value) {
			if (required) errors.push(`${field} is required`);
			return null;
		}
		if (value.length > TEXT_LIMITS[field]) errors.push(`${field} must be at most ${TEXT_LIMITS[field]} characters`);
		return value;
	};
	const oneOf = (field, required) => {
		const value = body[field];
		if (value === void 0 || value === null || value === "") {
			if (required) errors.push(`${field} is required`);
			return null;
		}
		if (typeof value !== "string" || !ENUMS[field].includes(value)) {
			errors.push(`${field} must be one of: ${ENUMS[field].join(", ")}`);
			return null;
		}
		return value;
	};
	const id = (field) => {
		const value = parseId(body[field]);
		if (!value) errors.push(`${field} must be a positive integer`);
		return value;
	};
	const practice = {
		title: text("title", true),
		description: text("description", true),
		domain: oneOf("domain", true),
		category_id: id("category_id"),
		feature_id: id("feature_id"),
		recommendation_level: oneOf("recommendation_level", true),
		impact_level: oneOf("impact_level", true),
		difficulty_level: oneOf("difficulty_level", false),
		prerequisites: text("prerequisites", false),
		expression: text("expression", false),
		expressions_configuration_details: text("expressions_configuration_details", false),
		source_reference: text("source_reference", true),
		notes: text("notes", false)
	};
	if (practice.source_reference) {
		let protocol;
		try {
			protocol = new URL(practice.source_reference).protocol;
		} catch {}
		if (protocol !== "https:" && protocol !== "http:") errors.push("source_reference must be an http(s) URL");
	}
	if (errors.length) throw new HttpError(400, errors.join("; "));
	return practice;
}
// src/content/types.ts
var CONTENT_TYPES = [
	"recommendation",
	"rule-policy",
	"reference-architecture",
	"implementation-guide"
];
var EVIDENCE = [
	"unreviewed",
	"public-docs",
	"lab-tested"
];
var MATURITY = [
	"unknown",
	"ga",
	"beta",
	"early-access",
	"announcement-only"
];
// src/content/validation.ts
function fail(field) {
	throw new HttpError(400, `Invalid catalog content: ${field}`);
}
function object(value, keys, field) {
	if (!value || typeof value !== "object" || Array.isArray(value)) return fail(field);
	const record = value;
	if (Object.keys(record).some((key) => !keys.includes(key)) || keys.some((key) => !Object.hasOwn(record, key))) return fail(field);
	return record;
}
function text(value, field, max = 5e3) {
	if (typeof value !== "string" || !value.trim() || value.length > max || /\0|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value)) return fail(field);
	return value;
}
function list(value, field, min = 1) {
	if (!Array.isArray(value) || value.length < min || value.length > 20) return fail(field);
	return value.map((item) => text(item, field, 2e3));
}
function slugs(value, field, min = 0) {
	const values = list(value, field, min);
	if (values.some((item) => !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(item) || item.length > 80) || new Set(values).size !== values.length) return fail(field);
	return values;
}
function choice(value, allowed, field) {
	if (typeof value !== "string" || !allowed.includes(value)) return fail(field);
	return value;
}
function date(value, field) {
	if (value === null) return null;
	if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return fail(field);
	const parsed = /* @__PURE__ */ new Date(`${value}T00:00:00Z`);
	if (!Number.isFinite(parsed.valueOf()) || parsed.toISOString().slice(0, 10) !== value) return fail(field);
	return value;
}
function blocks(value, field) {
	if (!Array.isArray(value) || value.length < 1 || value.length > 30) return fail(field);
	return value.map((item) => {
		if (item && typeof item === "object" && "kind" in item && (item.kind === "prose" || item.kind === "warning")) {
			const block = object(item, ["kind", "text"], field);
			return {
				kind: item.kind,
				text: text(block.text, field)
			};
		}
		const block = object(item, [
			"kind",
			"language",
			"filename",
			"code",
			"purpose"
		], field);
		if (block.kind !== "code") return fail(field);
		return {
			kind: "code",
			language: text(block.language, field, 40),
			filename: text(block.filename, field, 200),
			code: text(block.code, field, 1e4),
			purpose: text(block.purpose, field, 2e3)
		};
	});
}
function validateContent(value) {
	const root = object(value, [
		"schemaVersion",
		"type",
		"title",
		"summary",
		"primaryFamily",
		"families",
		"products",
		"outcomes",
		"applicability",
		"sources",
		"evidence",
		"maturity",
		"modifiedAt",
		"factVerifiedAt",
		"reviewDueAt",
		"body"
	], "envelope");
	if (root.schemaVersion !== 1) return fail("schemaVersion");
	const type = choice(root.type, CONTENT_TYPES, "type");
	const applicability = object(root.applicability, [
		"requires",
		"excludes",
		"dependencies"
	], "applicability");
	const families = slugs(root.families, "families", 1);
	const primaryFamily = slugs([root.primaryFamily], "primaryFamily", 1)[0];
	if (!families.includes(primaryFamily)) return fail("primaryFamily");
	if (!Array.isArray(root.sources) || root.sources.length < 1 || root.sources.length > 16) return fail("sources");
	const sources = root.sources.map((item) => {
		const source = object(item, ["url", "title"], "sources");
		const url = text(source.url, "sources.url", 1e3);
		try {
			const parsed = new URL(url);
			if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) return fail("sources.url");
		} catch {
			return fail("sources.url");
		}
		return {
			url,
			title: text(source.title, "sources.title", 500)
		};
	});
	const shared = {
		schemaVersion: 1,
		title: text(root.title, "title", 500),
		summary: text(root.summary, "summary", 500),
		primaryFamily,
		families,
		products: slugs(root.products, "products", 1),
		outcomes: slugs(root.outcomes, "outcomes"),
		applicability: {
			requires: list(applicability.requires, "requires"),
			excludes: list(applicability.excludes, "excludes", 0),
			dependencies: list(applicability.dependencies, "dependencies", 0)
		},
		sources,
		evidence: choice(root.evidence, EVIDENCE, "evidence"),
		maturity: choice(root.maturity, MATURITY, "maturity"),
		modifiedAt: date(root.modifiedAt, "modifiedAt"),
		factVerifiedAt: date(root.factVerifiedAt, "factVerifiedAt"),
		reviewDueAt: date(root.reviewDueAt, "reviewDueAt")
	};
	if (shared.evidence === "unreviewed" ? shared.factVerifiedAt !== null : shared.factVerifiedAt === null) return fail("factVerifiedAt");
	let result;
	if (type === "recommendation") {
		const b = object(root.body, [
			"rationale",
			"guidance",
			"validation"
		], "body");
		result = {
			...shared,
			type,
			body: {
				rationale: text(b.rationale, "rationale"),
				guidance: blocks(b.guidance, "guidance"),
				validation: list(b.validation, "validation")
			}
		};
	} else if (type === "rule-policy") {
		const b = object(root.body, [
			"product",
			"phase",
			"scope",
			"conditions",
			"availability",
			"expression",
			"action",
			"rollout",
			"rollback",
			"validation"
		], "body");
		const product = slugs([b.product], "product", 1)[0];
		if (!shared.products.includes(product)) return fail("product");
		result = {
			...shared,
			type,
			body: {
				product,
				phase: text(b.phase, "phase", 200),
				scope: text(b.scope, "scope", 2e3),
				conditions: list(b.conditions, "conditions"),
				availability: list(b.availability, "availability"),
				expression: text(b.expression, "expression"),
				action: text(b.action, "action", 2e3),
				rollout: list(b.rollout, "rollout"),
				rollback: list(b.rollback, "rollback"),
				validation: list(b.validation, "validation")
			}
		};
	} else if (type === "reference-architecture") {
		const b = object(root.body, [
			"assumptions",
			"components",
			"flows",
			"trustBoundaries",
			"routingAndDns",
			"identityPolicy",
			"failureModes",
			"tradeoffs",
			"diagramText",
			"validation",
			"rollback"
		], "body");
		result = {
			...shared,
			type,
			body: {
				assumptions: list(b.assumptions, "assumptions"),
				components: list(b.components, "components"),
				flows: list(b.flows, "flows"),
				trustBoundaries: list(b.trustBoundaries, "trustBoundaries"),
				routingAndDns: list(b.routingAndDns, "routingAndDns"),
				identityPolicy: list(b.identityPolicy, "identityPolicy"),
				failureModes: list(b.failureModes, "failureModes"),
				tradeoffs: list(b.tradeoffs, "tradeoffs"),
				diagramText: text(b.diagramText, "diagramText"),
				validation: list(b.validation, "validation"),
				rollback: list(b.rollback, "rollback")
			}
		};
	} else if (root.body && typeof root.body === "object" && "variant" in root.body) {
		const b = object(root.body, [
			"variant",
			"task",
			"symptoms",
			"diagnostics",
			"safeChanges",
			"recovery",
			"successCriteria",
			"rollback"
		], "body");
		if (b.variant !== "operational-runbook") return fail("variant");
		result = {
			...shared,
			type,
			body: {
				variant: "operational-runbook",
				task: text(b.task, "task"),
				symptoms: list(b.symptoms, "symptoms"),
				diagnostics: list(b.diagnostics, "diagnostics"),
				safeChanges: list(b.safeChanges, "safeChanges"),
				recovery: list(b.recovery, "recovery"),
				successCriteria: list(b.successCriteria, "successCriteria"),
				rollback: list(b.rollback, "rollback")
			}
		};
	} else {
		const b = object(root.body, [
			"prerequisites",
			"steps",
			"artifacts",
			"validation",
			"rollback"
		], "body");
		result = {
			...shared,
			type,
			body: {
				prerequisites: list(b.prerequisites, "prerequisites"),
				steps: list(b.steps, "steps"),
				artifacts: blocks(b.artifacts, "artifacts"),
				validation: list(b.validation, "validation"),
				rollback: list(b.rollback, "rollback")
			}
		};
	}
	if (new TextEncoder().encode(JSON.stringify(result)).byteLength > 65536) return fail("64 KiB limit");
	return result;
}
// src/content/lifecycle.ts
function validateLifecycle(value) {
	if (!value || typeof value !== "object" || Array.isArray(value)) throw new HttpError(400, "Invalid lifecycle");
	const v = value;
	if (Object.keys(v).sort().join(",") !== "reason,state,supersededBy") throw new HttpError(400, "Invalid lifecycle");
	if (v.state === "active" && v.reason === null && v.supersededBy === null) return {
		state: "active",
		reason: null,
		supersededBy: null
	};
	if (typeof v.reason !== "string" || !v.reason.trim() || v.reason.length > 2e3 || /\0|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(v.reason)) throw new HttpError(400, "A public lifecycle reason is required");
	if (v.state === "deprecated" && v.supersededBy === null) return {
		state: "deprecated",
		reason: v.reason,
		supersededBy: null
	};
	if (v.state === "superseded" && typeof v.supersededBy === "number" && parseId(v.supersededBy)) return {
		state: "superseded",
		reason: v.reason,
		supersededBy: v.supersededBy
	};
	throw new HttpError(400, "Invalid lifecycle");
}
// src/html-escaping.ts
function escapeHtml(value) {
	return String(value ?? "").replace(/[&<>"']/g, (c) => ({
		"&": "&amp;",
		"<": "&lt;",
		">": "&gt;",
		"\"": "&quot;",
		"'": "&#39;"
	})[c]);
}
// src/configuration-rendering.ts
function configurationSections(p) {
	const sections = [];
	if (p.expression?.trim()) sections.push({
		heading: "Example expression",
		kind: "expression",
		text: p.expression
	});
	if (p.expressions_configuration_details?.trim() && p.expressions_configuration_details !== p.expression) sections.push({
		heading: "Configuration guidance",
		kind: "configuration",
		text: p.expressions_configuration_details
	});
	return sections;
}
function configurationHtml(p) {
	return configurationSections(p).map(({ heading, kind, text }) => `<section><h2>${heading}</h2><div class="code-block is-wrapped" data-copy-kind="${kind}"><pre tabindex="0" aria-label="${heading}"><code>${escapeHtml(text)}</code></pre></div></section>`).join("");
}
function configurationMarkdown(p) {
	return configurationSections(p).map(({ heading, text }) => {
		const fence = "`".repeat(Math.max(3, ...Array.from(text.matchAll(/`+/g), (m) => m[0].length + 1)));
		return `\n## ${heading}\n\n${fence}text\n${text}\n${fence}\n`;
	}).join("");
}
// src/content-rendering.ts
var SITE_URL = "https://db.automatic-demo.com";
var SITE_NAME = "Cloudflare Field Guide";
var SITE_DESCRIPTION = "Unofficial, sourced recommendations and implementation patterns for the Cloudflare platform. Understand the prerequisites, failure modes, and trade-offs before deploying.";
var CONTENT_SIGNAL = "search=yes, ai-input=yes, ai-train=no";
var DISCLAIMER = "A personal educational project, not official Cloudflare guidance. Validate recommendations against the linked documentation and your plan entitlements. Examples and thresholds must be adapted and observed before enforcement. Content is provided as is, without warranty.";
function markdownText(value) {
	return (value ?? "").replace(/([\\`*_{}\[\]<>()#+.!|~-])/g, "\\$1");
}
function safeUrl(value) {
	try {
		const url = new URL(value ?? "");
		return ["https:", "http:"].includes(url.protocol) ? url.href : null;
	} catch {
		return null;
	}
}
function modifiedDate(value) {
	if (!value) return void 0;
	const iso = value.includes("T") ? value : `${value.replace(" ", "T")}Z`;
	const date = new Date(iso);
	return Number.isNaN(date.getTime()) ? void 0 : date.toISOString();
}
function jsonLd(data) {
	return `<script type="application/ld+json">${JSON.stringify(data).replace(/</g, "\\u003c")}<\/script>`;
}
function discoveryLinks(canonical, markdown) {
	return `<${SITE_URL}${canonical}>; rel="canonical", <${SITE_URL}${markdown}>; rel="alternate"; type="text/markdown", </.well-known/api-catalog>; rel="api-catalog", </openapi.json>; rel="service-desc"; type="application/vnd.oai.openapi+json", </api-docs>; rel="service-doc"; type="text/html", </llms.txt>; rel="describedby"; type="text/plain", </sitemap.xml>; rel="sitemap"; type="application/xml"`;
}
function practiceMarkdown(p) {
	const url = `${SITE_URL}/practices/${p.practice_id}`;
	const fields = [
		["Domain", p.domain],
		["Category", p.category_name],
		["Feature", p.feature_name],
		["Recommendation level", p.recommendation_level],
		["Impact", p.impact_level ?? "Not rated"],
		["Difficulty", p.difficulty_level ?? "Not rated"],
		["Updated", modifiedDate(p.updated_at) ?? "Not recorded"]
	];
	const section = (heading, text) => text ? `\n## ${heading}\n\n${markdownText(text)}\n` : "";
	const sources = [safeUrl(p.source_reference), safeUrl(p.feature_url)].filter((url) => !!url);
	return `# ${markdownText(p.title)}\n\nCanonical URL: ${url}\nPractice ID: ${p.practice_id}\n\n${markdownText(p.description)}\n\n${fields.map(([key, value]) => `- **${key}:** ${markdownText(value)}`).join("\n")}\n${section("Prerequisites", p.prerequisites)}${configurationMarkdown(p)}${section("Notes", p.notes)}\n## Sources\n\n${sources.length ? [...new Set(sources)].map((url) => `- <${url.replace(/>/g, "%3E")}>`).join("\n") : "No source URL recorded."}\n`;
}
function homeRows(practices) {
	const slug = (value) => (value ?? "none").toLowerCase().replace(/[^a-z0-9]+/g, "-");
	return practices.map((p) => `<tr class="row" id="practice-${p.practice_id}"><td class="col-title"><a class="practice-title" href="/practices/${p.practice_id}">${escapeHtml(p.title)}</a><p class="desc">${escapeHtml(p.description)}</p></td>${[
		["category", p.category_name],
		["domain", p.domain],
		["level", p.recommendation_level],
		["impact", p.impact_level],
		["difficulty", p.difficulty_level],
		["feature", p.feature_name]
	].map(([field, value]) => {
		const classes = `col-${field}${field === "impact" || field === "difficulty" ? ` meter ${field}-${slug(value)}` : field === "level" ? ` level-${slug(value)}` : ""}`;
		const text = escapeHtml(value ?? "Not rated");
		const content = field === "domain" ? `<span class="badge domain-${slug(value)}">${text}</span>` : text;
		return `<td class="${classes}" data-label="${field === "impact" ? "Impact" : field === "difficulty" ? "Difficulty" : field}">${content}</td>`;
	}).join("")}</tr>`).join("");
}
function collectionSchema(practices) {
	return {
		"@context": "https://schema.org",
		"@type": "CollectionPage",
		"@id": `${SITE_URL}/#collection`,
		url: `${SITE_URL}/`,
		name: SITE_NAME,
		description: SITE_DESCRIPTION,
		inLanguage: "en",
		mainEntity: {
			"@type": "ItemList",
			numberOfItems: practices.length,
			itemListElement: practices.map((p, i) => ({
				"@type": "ListItem",
				position: i + 1,
				url: `${SITE_URL}/practices/${p.practice_id}`,
				name: p.title
			}))
		}
	};
}
function practiceHtml(p) {
	const path = `/practices/${p.practice_id}`;
	const url = `${SITE_URL}${path}`;
	const source = safeUrl(p.source_reference);
	const feature = safeUrl(p.feature_url);
	const updated = modifiedDate(p.updated_at);
	const section = (heading, text) => text ? `<section><h2>${heading}</h2><p class="prose-text">${escapeHtml(text)}</p></section>` : "";
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
	<title>${escapeHtml(p.title)} | ${SITE_NAME}</title><meta name="description" content="${escapeHtml(p.description.slice(0, 180))}">
	<link rel="canonical" href="${url}"><link rel="alternate" type="text/markdown" href="${path}.md">
	<meta name="color-scheme" content="light dark"><script src="/theme-init.js"><\/script><link rel="stylesheet" href="/style.css"><link rel="icon" href="/favicon.png">
	<meta property="og:type" content="article"><meta property="og:title" content="${escapeHtml(p.title)}"><meta property="og:description" content="${escapeHtml(p.description.slice(0, 180))}"><meta property="og:url" content="${url}"><meta property="og:site_name" content="${SITE_NAME}">
	<meta name="twitter:card" content="summary"><script type="module" src="/theme.js"><\/script><script type="module" src="/code-blocks.js"><\/script>
	${jsonLd({
		"@context": "https://schema.org",
		"@type": "TechArticle",
		"@id": url,
		url,
		headline: p.title,
		description: p.description,
		inLanguage: "en",
		dateModified: updated,
		citation: source ?? void 0,
		about: p.feature_name ?? p.domain,
		isPartOf: {
			"@type": "WebSite",
			name: SITE_NAME,
			url: `${SITE_URL}/`
		}
	})}
	${jsonLd({
		"@context": "https://schema.org",
		"@type": "BreadcrumbList",
		itemListElement: [{
			"@type": "ListItem",
			position: 1,
			name: SITE_NAME,
			item: `${SITE_URL}/`
		}, {
			"@type": "ListItem",
			position: 2,
			name: p.title,
			item: url
		}]
	})}
	</head><body><a class="skip-link" href="#practice">Skip to practice</a>
	<header class="site-header"><div class="container header-inner"><a class="brand" href="/"><img src="/favicon.png" width="28" height="28" alt=""><span class="brand-name">${SITE_NAME}</span></a><div class="header-actions"><a class="btn btn-link format-link" href="${path}.md" target="_blank" rel="noopener noreferrer">Markdown</a><button class="icon-btn theme-switch" type="button" aria-label="Toggle color theme" title="Toggle color theme"><span class="icon-moon" aria-hidden="true">☾</span><span class="icon-sun" aria-hidden="true">☀</span></button></div></div></header>
	<main id="practice" class="container practice-page"><nav aria-label="Breadcrumb"><a href="/">All practices</a> / Practice ${p.practice_id}</nav>
	<article><header><p class="eyebrow">${escapeHtml(p.domain)} / ${escapeHtml(p.category_name)}</p><h1>${escapeHtml(p.title)}</h1><p class="practice-lede">${escapeHtml(p.description)}</p></header>
	<dl class="practice-facts">${[
		["Feature", p.feature_name],
		["Level", p.recommendation_level],
		["Impact", p.impact_level],
		["Difficulty", p.difficulty_level]
	].map(([key, value]) => `<div><dt>${key}</dt><dd>${escapeHtml(value ?? "Not rated")}</dd></div>`).join("")}</dl>
	${section("Prerequisites", p.prerequisites)}${configurationHtml(p)}${section("Notes", p.notes)}
	<section><h2>Sources and freshness</h2><ul>${source ? `<li><a href="${escapeHtml(source)}">Source documentation</a></li>` : "<li>No source URL recorded.</li>"}${feature ? `<li><a href="${escapeHtml(feature)}">${escapeHtml(p.feature_name)} documentation</a></li>` : ""}</ul><p>${updated ? `Updated <time datetime="${updated}">${updated.slice(0, 10)}</time>` : "Update date not recorded."}</p></section>
	</article></main><footer class="site-footer"><div class="container"><p>${DISCLAIMER}</p><p><a href="/api-docs" target="_blank" rel="noopener noreferrer">API documentation</a> · <a href="/llms.txt" target="_blank" rel="noopener noreferrer">Agent index</a> · <a href="/#practice-${p.practice_id}" target="_blank" rel="noopener noreferrer">Open in interactive table</a></p></div></footer></body></html>`;
}
// src/content/presentation.ts
function readingSections(content) {
	const list = (id, title, items, ordered = false) => ({
		id,
		title,
		items,
		ordered
	});
	const sections = [
		list("requires", "Before you begin", content.applicability.requires),
		list("exclusions", "Not for", content.applicability.excludes),
		list("dependencies", "Dependencies and availability", content.applicability.dependencies)
	];
	if (content.type === "rule-policy") {
		const b = content.body;
		sections.push({
			id: "context",
			title: "Rule context",
			paragraphs: [
				`Product: ${b.product}`,
				`Phase: ${b.phase}`,
				`Scope: ${b.scope}`
			]
		}, list("availability", "Plan and action availability", b.availability), list("conditions", "Match conditions", b.conditions), {
			id: "expression",
			title: "Expression",
			blocks: [{
				kind: "code",
				filename: "Match expression",
				language: "text",
				purpose: "Conditions only; configure the action separately.",
				code: b.expression
			}]
		}, {
			id: "action",
			title: "Action",
			paragraphs: [b.action]
		}, list("rollout", "Safe rollout", b.rollout, true), list("validation", "Verify the result", b.validation, true), list("rollback", "Rollback", b.rollback, true));
	} else if (content.type === "reference-architecture") {
		const b = content.body;
		sections.push(list("assumptions", "Assumptions", b.assumptions), {
			id: "topology",
			title: "Traffic path",
			diagram: b.diagramText
		}, list("components", "Components", b.components), list("flows", "Request flow", b.flows, true), list("trust", "Trust boundaries", b.trustBoundaries), list("routing", "Routing and DNS", b.routingAndDns), list("identity", "Identity and policy", b.identityPolicy), list("failures", "Failure modes", b.failureModes), list("tradeoffs", "Trade-offs", b.tradeoffs), list("validation", "Verify the result", b.validation, true), list("rollback", "Rollback", b.rollback, true));
	} else if (content.type === "implementation-guide") {
		const b = content.body;
		if ("variant" in b) sections.push({
			id: "task",
			title: "Operational task",
			paragraphs: [b.task]
		}, list("symptoms", "Recognize the symptoms", b.symptoms), list("diagnostics", "Read-only diagnosis", b.diagnostics, true), list("safe-changes", "Approved, scoped changes", b.safeChanges, true), list("recovery", "Recovery and escalation", b.recovery, true), list("validation", "Success criteria", b.successCriteria, true), list("rollback", "Rollback", b.rollback, true));
		else sections.push(list("prerequisites", "Implementation prerequisites", b.prerequisites), list("steps", "Implementation steps", b.steps, true), {
			id: "files",
			title: "Files and configuration",
			blocks: b.artifacts
		}, list("validation", "Verify the result", b.validation, true), list("rollback", "Rollback", b.rollback, true));
	} else sections.push({
		id: "rationale",
		title: "Why this pattern",
		paragraphs: [content.body.rationale]
	}, {
		id: "guidance",
		title: "Guidance",
		blocks: content.body.guidance
	}, list("validation", "Verify the result", content.body.validation, true));
	return sections.filter((s) => s.paragraphs?.length || s.items?.length || s.blocks?.length || s.diagram);
}
var TYPE_LABELS = {
	"legacy-practice": "Best practice",
	recommendation: "Recommendation",
	"rule-policy": "Rule / policy",
	"reference-architecture": "Reference architecture",
	"implementation-guide": "Implementation guide"
};
// src/practice-data.ts
var PRACTICES_SQL = `
	SELECT
		bp.practice_id, bp.title, bp.description, bp.domain,
		bp.category_id, cat.name AS category_name,
		bp.feature_id, cf.name AS feature_name, cf.feature_url,
		bp.recommendation_level, bp.impact_level, bp.difficulty_level,
		bp.prerequisites, bp.expression, bp.expressions_configuration_details,
		bp.source_reference, bp.notes, bp.updated_at
	FROM BestPractices bp
	LEFT JOIN Categories cat ON bp.category_id = cat.category_id
	LEFT JOIN CloudflareFeatures cf ON bp.feature_id = cf.feature_id`;
// src/modules/catalog/filters.ts
var ENUM_FILTERS = [
	[
		"area",
		"bp.domain",
		ENUMS.domain
	],
	[
		"level",
		"bp.recommendation_level",
		ENUMS.recommendation_level
	],
	[
		"impact",
		"bp.impact_level",
		ENUMS.impact_level
	]
];
function normalizeApiRequest(request) {
	const url = new URL(request.url);
	const params = url.searchParams;
	const normalized = new URLSearchParams();
	if (url.pathname === "/api/practices") {
		const search = (params.get("search") ?? "").replace(/\0/g, "").trim().slice(0, 200);
		if (search) normalized.set("search", search);
		for (const name of ["categoryId", "featureId"]) {
			const id = parseId(params.get(name));
			if (id) normalized.set(name, String(id));
		}
		for (const [name, , allowed] of ENUM_FILTERS) {
			const value = params.get(name);
			if (value && allowed.includes(value)) normalized.set(name, value);
		}
	}
	url.search = normalized.toString();
	return new Request(url, {
		method: "GET",
		headers: request.headers
	});
}
// src/modules/catalog/queries.ts
function getPractice(db, id) {
	return db.prepare(`${PRACTICES_SQL} WHERE bp.practice_id = ?`).bind(id).first();
}
async function listAllPractices(db) {
	return (await db.prepare(`${PRACTICES_SQL} ORDER BY bp.domain, category_name, bp.title`).all()).results;
}
async function listPractices(db, url) {
	const params = url.searchParams;
	const conditions = [];
	const bindings = [];
	const search = params.get("search");
	if (search) {
		const columns = [
			"bp.title",
			"bp.description",
			"bp.expression",
			"bp.expressions_configuration_details",
			"bp.prerequisites",
			"bp.notes"
		];
		conditions.push(`(${columns.map((column) => `instr(lower(${column}), lower(?)) > 0`).join(" OR ")})`);
		bindings.push(...columns.map(() => search));
	}
	for (const [param, column] of [["categoryId", "bp.category_id"], ["featureId", "bp.feature_id"]]) {
		const id = parseId(params.get(param));
		if (id) {
			conditions.push(`${column} = ?`);
			bindings.push(id);
		}
	}
	for (const [param, column, allowed] of ENUM_FILTERS) {
		const value = params.get(param);
		if (value && allowed.includes(value)) {
			conditions.push(`${column} = ?`);
			bindings.push(value);
		}
	}
	const where = conditions.length ? ` WHERE ${conditions.join(" AND ")}` : "";
	const { results, meta } = await db.prepare(`${PRACTICES_SQL}${where} ORDER BY bp.domain, category_name, bp.title`).bind(...bindings).all();
	log("log", "d1 query", {
		query: "practices",
		filtered: conditions.length > 0,
		rows_read: meta.rows_read,
		duration_ms: meta.duration,
		served_by_region: meta.served_by_region,
		served_by_primary: meta.served_by_primary
	});
	return results;
}
// src/modules/catalog/legacy-discovery.ts
var LEGACY_FILTERS = [
	{
		key: "domain",
		column: "bp.domain",
		values: ENUMS.domain
	},
	{
		key: "level",
		column: "bp.recommendation_level",
		values: ENUMS.recommendation_level
	},
	{
		key: "impact",
		column: "bp.impact_level",
		values: ENUMS.impact_level
	},
	{
		key: "difficulty",
		column: "bp.difficulty_level",
		values: ENUMS.difficulty_level
	}
];
var LEGACY_FILTER_KEYS = [
	"categoryId",
	"featureId",
	"domain",
	"level",
	"impact",
	"difficulty"
];
var CATALOG_FROM = `PublishedCatalog v
	LEFT JOIN BestPractices bp ON v.schema_version = 0 AND v.revision_id IS NULL AND bp.practice_id = v.practice_id
	LEFT JOIN Categories cat ON cat.category_id = bp.category_id
	LEFT JOIN CloudflareFeatures cf ON cf.feature_id = bp.feature_id`;
var CATALOG_COLUMNS = `v.*, bp.domain AS legacy_domain,
	bp.category_id AS legacy_category_id, cat.name AS legacy_category,
	bp.feature_id AS legacy_feature_id, cf.name AS legacy_feature,
	bp.recommendation_level AS legacy_level, bp.impact_level AS legacy_impact, bp.difficulty_level AS legacy_difficulty`;
var LEGACY_FACET_GROUPS = [
	"categories",
	"features",
	"domains",
	"levels",
	"impacts",
	"difficulties"
];
var emptyLegacyFacets = () => ({
	categories: [],
	features: [],
	domains: [],
	levels: [],
	impacts: [],
	difficulties: []
});
function legacyFacetsSql(where) {
	return `SELECT facet.key AS kind, json_extract(facet.value, '$[0]') AS value,
		json_extract(facet.value, '$[1]') AS label, COUNT(*) AS count
		FROM ${CATALOG_FROM}
		CROSS JOIN json_each(json_object(${[
		[
			"categories",
			"bp.category_id",
			"cat.name"
		],
		[
			"features",
			"bp.feature_id",
			"cf.name"
		],
		[
			"domains",
			"bp.domain",
			"bp.domain"
		],
		[
			"levels",
			"bp.recommendation_level",
			"bp.recommendation_level"
		],
		[
			"impacts",
			"bp.impact_level",
			"bp.impact_level"
		],
		[
			"difficulties",
			"bp.difficulty_level",
			"bp.difficulty_level"
		]
	].map(([kind, value, label]) => `'${kind}', json_array(CAST(${value} AS TEXT), ${label})`).join(", ")})) facet
		${where}${where ? " AND" : " WHERE"} json_extract(facet.value, '$[0]') IS NOT NULL AND json_extract(facet.value, '$[1]') IS NOT NULL
		GROUP BY kind, json_extract(facet.value, '$[0]'), json_extract(facet.value, '$[1]')
		ORDER BY kind, label COLLATE NOCASE, value`;
}
// src/modules/catalog/v2-filters.ts
var V2_TYPES = ["legacy-practice", ...CONTENT_TYPES];
function integer(value, fallback, max) {
	if (!value || !/^\d+$/.test(value)) return fallback;
	const number = Number(value);
	return number >= 1 ? Math.min(number, max) : fallback;
}
function slug(value) {
	return value && value.length <= 80 && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(value) ? value : "";
}
function filterId(value) {
	return value && /^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= 0x7fffffff ? String(Number(value)) : "";
}
var CATALOG_FILTER_KEYS = [
	"q",
	"family",
	"product",
	"outcome",
	"type",
	...LEGACY_FILTER_KEYS
];
var hasCatalogFilters = (query) => CATALOG_FILTER_KEYS.some((key) => Boolean(query[key]));
function catalogQuery(url) {
	const p = url.searchParams;
	const q = [...(p.get("q") ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim()].slice(0, 200).join("").trim();
	const type = p.get("type") ?? "";
	const query = {
		q,
		family: slug(p.get("family")),
		product: slug(p.get("product")),
		outcome: slug(p.get("outcome")),
		type: V2_TYPES.some((value) => value === type) ? type : "",
		categoryId: filterId(p.get("categoryId")),
		featureId: filterId(p.get("featureId")),
		domain: "",
		level: "",
		impact: "",
		difficulty: "",
		sort: p.get("sort") === "newest" ? "newest" : "title",
		page: integer(p.get("page"), 1, 1e4),
		pageSize: integer(p.get("pageSize"), 20, 50)
	};
	for (const { key, values } of LEGACY_FILTERS) {
		const value = p.get(key) ?? "";
		query[key] = values.includes(value) ? value : "";
	}
	return query;
}
function catalogSearch(query, facets = false) {
	const p = new URLSearchParams();
	for (const key of CATALOG_FILTER_KEYS) if (query[key]) p.set(key, query[key]);
	if (!facets) {
		if (query.sort !== "title") p.set("sort", query.sort);
		if (query.page !== 1) p.set("page", String(query.page));
		if (query.pageSize !== 20) p.set("pageSize", String(query.pageSize));
	}
	return p.toString();
}
function normalizeV2Request(request) {
	const url = new URL(request.url);
	url.search = ["/api/v2/entries", "/api/v2/facets"].includes(url.pathname) ? catalogSearch(catalogQuery(url), url.pathname === "/api/v2/facets") : "";
	const headers = new Headers(request.headers);
	headers.set("Accept", "application/json");
	return new Request(url, {
		method: "GET",
		headers
	});
}
// src/modules/catalog/v2-projection.ts
function catalogSummary(row) {
	let lifecycle;
	try {
		lifecycle = validateLifecycle(JSON.parse(row.lifecycle_json));
	} catch (err) {
		throw new Error("Invalid published lifecycle", { cause: err });
	}
	return {
		practiceId: row.practice_id,
		revisionId: row.revision_id,
		schemaVersion: row.schema_version,
		type: row.content_type,
		title: row.title,
		summary: row.summary,
		lifecycle,
		legacyClassification: row.schema_version === 0 ? {
			domain: row.legacy_domain,
			categoryId: row.legacy_category_id,
			category: row.legacy_category,
			featureId: row.legacy_feature_id,
			feature: row.legacy_feature,
			level: row.legacy_level,
			impact: row.legacy_impact,
			difficulty: row.legacy_difficulty
		} : null,
		primaryFamily: row.primary_family,
		families: JSON.parse(row.families_json),
		products: JSON.parse(row.products_json),
		outcomes: JSON.parse(row.outcomes_json),
		evidence: row.evidence,
		maturity: row.maturity,
		modifiedAt: row.modified_at,
		factVerifiedAt: row.fact_verified_at,
		reviewDueAt: row.review_due_at,
		v1Eligible: row.v1_eligible === 1,
		canonicalPath: `/practices/${row.practice_id}`,
		detailPath: `/api/v2/entries/${row.practice_id}`
	};
}
function legacyDetail(row, practice) {
	return {
		...catalogSummary(row),
		schemaVersion: 0,
		type: "legacy-practice",
		applicability: null,
		sources: practice.source_reference ? [{
			url: practice.source_reference,
			title: "Recorded legacy source"
		}] : [],
		body: practice
	};
}
function typedDetail(row, revision, sources) {
	const summary = catalogSummary(row);
	const content = validateContent({
		schemaVersion: row.schema_version,
		type: row.content_type,
		title: row.title,
		summary: row.summary,
		primaryFamily: row.primary_family,
		families: summary.families,
		products: summary.products,
		outcomes: summary.outcomes,
		evidence: row.evidence,
		maturity: row.maturity,
		modifiedAt: row.modified_at,
		factVerifiedAt: row.fact_verified_at,
		reviewDueAt: row.review_due_at,
		applicability: JSON.parse(revision.applicability_json),
		body: JSON.parse(revision.body_json),
		sources
	});
	return {
		...summary,
		...content
	};
}
// src/modules/catalog/v2-queries.ts
function filters(query) {
	const conditions = [];
	const bindings = [];
	if (query.q) {
		conditions.push("instr(lower(v.title || char(10) || v.summary), lower(?)) > 0");
		bindings.push(query.q);
	}
	if (query.type) {
		conditions.push("v.content_type = ?");
		bindings.push(query.type);
	}
	for (const [key, column] of [["categoryId", "bp.category_id"], ["featureId", "bp.feature_id"]]) if (query[key]) {
		conditions.push(`${column} = ?`);
		bindings.push(query[key]);
	}
	for (const { key, column } of LEGACY_FILTERS) if (query[key]) {
		conditions.push(`${column} = ?`);
		bindings.push(query[key]);
	}
	for (const kind of [
		"family",
		"product",
		"outcome"
	]) if (query[kind]) {
		conditions.push(`EXISTS (SELECT 1 FROM CatalogRevisionTaxa t WHERE t.revision_id = v.revision_id AND t.kind = ? AND t.slug = ?)`);
		bindings.push(kind, query[kind]);
	}
	return {
		where: conditions.length ? ` WHERE ${conditions.join(" AND ")}` : "",
		bindings
	};
}
function pagePath(query) {
	const search = catalogSearch(query);
	return `/api/v2/entries${search ? `?${search}` : ""}`;
}
async function listCatalog(db, url) {
	const query = catalogQuery(url);
	const { where, bindings } = filters(query);
	const order = query.sort === "newest" ? "v.modified_at DESC, v.practice_id ASC" : "v.title COLLATE NOCASE ASC, v.practice_id ASC";
	const [count, page] = await db.batch([db.prepare(`SELECT COUNT(*) AS total FROM ${CATALOG_FROM}${where}`).bind(...bindings), db.prepare(`SELECT ${CATALOG_COLUMNS} FROM ${CATALOG_FROM}${where} ORDER BY ${order} LIMIT ? OFFSET ?`).bind(...bindings, query.pageSize, (query.page - 1) * query.pageSize)]);
	const total = count.results[0].total;
	const pages = Math.ceil(total / query.pageSize);
	return {
		success: true,
		data: page.results.map(catalogSummary),
		count: page.results.length,
		total,
		page: query.page,
		pageSize: query.pageSize,
		pages,
		query,
		links: {
			self: pagePath(query),
			next: query.page < pages && query.page < 1e4 ? pagePath({
				...query,
				page: query.page + 1
			}) : null,
			previous: query.page > 1 ? pagePath({
				...query,
				page: query.page - 1
			}) : null
		}
	};
}
async function getCatalogEntry(db, url) {
	const id = Number(url.pathname.split("/").at(-1));
	const row = await db.prepare(`SELECT ${CATALOG_COLUMNS} FROM ${CATALOG_FROM} WHERE v.practice_id = ?`).bind(id).first();
	if (!row) throw new HttpError(404, "Catalog entry not found");
	if (row.revision_id === null) {
		const practice = await getPractice(db, id);
		if (!practice) throw new Error("Missing published legacy practice");
		return {
			success: true,
			data: legacyDetail(row, practice)
		};
	}
	const revision = await db.prepare("SELECT applicability_json, body_json FROM CatalogRevisions WHERE practice_id = ? AND revision_id = ?").bind(id, row.revision_id).first();
	if (!revision) throw new Error("Missing published revision");
	const sources = await db.prepare("SELECT url, title FROM CatalogRevisionSources WHERE revision_id = ? ORDER BY position").bind(row.revision_id).all();
	try {
		return {
			success: true,
			data: typedDetail(row, revision, sources.results)
		};
	} catch (error) {
		throw new Error("Invalid published catalog revision", { cause: error });
	}
}
async function catalogFacets(db, url) {
	const { where, bindings } = filters(catalogQuery(url));
	const [types, taxa, legacy] = await db.batch([
		db.prepare(`SELECT v.content_type AS slug, COUNT(*) AS count FROM ${CATALOG_FROM}${where} GROUP BY v.content_type ORDER BY v.content_type`).bind(...bindings),
		db.prepare(`SELECT t.kind, t.slug, x.label, COUNT(*) AS count FROM ${CATALOG_FROM}
			JOIN CatalogRevisionTaxa t ON t.revision_id = v.revision_id
			JOIN CatalogTaxa x ON x.kind = t.kind AND x.slug = t.slug${where}
			GROUP BY t.kind, t.slug, x.label ORDER BY t.kind, t.slug`).bind(...bindings),
		db.prepare(legacyFacetsSql(where)).bind(...bindings)
	]);
	const legacyFacets = emptyLegacyFacets();
	for (const group of LEGACY_FACET_GROUPS) legacyFacets[group] = legacy.results.filter((row) => row.kind === group).map(({ value, label, count }) => ({
		value,
		label,
		count
	}));
	return {
		success: true,
		data: {
			legacy: legacyFacets,
			types: types.results.map(({ slug, count }) => ({
				slug,
				count
			})),
			families: taxa.results.filter((row) => row.kind === "family").map(({ slug, label, count }) => ({
				slug,
				label,
				count
			})),
			products: taxa.results.filter((row) => row.kind === "product").map(({ slug, label, count }) => ({
				slug,
				label,
				count
			})),
			outcomes: taxa.results.filter((row) => row.kind === "outcome").map(({ slug, label, count }) => ({
				slug,
				label,
				count
			}))
		}
	};
}
export { practiceMarkdown as A, parseId as B, SITE_URL as C, jsonLd as D, homeRows as E, validateContent as F, validatePractice as I, HttpError as L, configurationSections as M, escapeHtml as N, modifiedDate as O, validateLifecycle as P, json as R, SITE_NAME as S, discoveryLinks as T, TYPE_LABELS as _, CATALOG_FILTER_KEYS as a, DISCLAIMER as b, hasCatalogFilters as c, CATALOG_FROM as d, LEGACY_FILTER_KEYS as f, normalizeApiRequest as g, listPractices as h, catalogSummary as i, safeUrl as j, practiceHtml as k, normalizeV2Request as l, listAllPractices as m, getCatalogEntry as n, catalogQuery as o, emptyLegacyFacets as p, listCatalog as r, catalogSearch as s, catalogFacets as t, CATALOG_COLUMNS as u, readingSections as v, collectionSchema as w, SITE_DESCRIPTION as x, CONTENT_SIGNAL as y, log as z };

//# sourceMappingURL=v2-queries_OgJzo_JN.mjs.map