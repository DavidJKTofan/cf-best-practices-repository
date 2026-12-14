# Project documentation

[Project overview & local setup](../README.md) · [Contributor rules](../AGENTS.md) · [Live guide](https://db.automatic-demo.com)

## Production checkpoint — 2026-12-14

**Evening release (Builds repair, content corrections):** with owner approval, Workers Builds was fixed for `cf` (below), the [content corrections](../data/content-review-2026-12-14-corrections.md) were rehearsed on a fresh private production copy and applied once to D1 at 20:11 UTC (3 rows; post-write export diff limited to them; counts unchanged at **129 / 110 Security**), and the first Workers Builds deployment of `main` serves at 100% as `3225c7b5-43b9-4b0b-a8b7-62a77ca2e950` (resources identical to `00b5f113…`, now the rollback version). Live smoke **10/10**; "PQC" searches return #102 and #124 and "Temporal" returns #37 across v1, v2 and the catalog; early telemetry is all `ok`. The public seed was refreshed. See the [release record](rollout-2026-12-14-corrections.md).

**D1 content release:** the [December 14 review](../data/content-review-2026-12-14.md) was applied once to production D1 at 07:03 UTC after owner approval, a fresh private-copy rehearsal, a fresh private bookmark and a byte-identical pre-write re-export. Post-write export comparison verifies exactly seven additions (IDs **124–130**), all existing rows/identities/private tables unchanged and clean integrity. Production D1 and the refreshed public seed contain **129 recommendations (110 Security)**. Live reads confirm the new pages, 129-row v1 API, facets, sitemap and `llms.txt`. No purge or policy change; the subsequent deployment is described below. See [release evidence](rollout-2026-12-14.md).

**Earlier serving release (`cf` tooling, now the rollback version):** with owner approval, the Wrangler → Cloudflare CLI migration (Astro 7.5.1, `@astrojs/cloudflare` 15.0.0, Vite plugin 2.0.3, `cf` 1.1.0) was deployed at 19:39 UTC with `cf deploy --prebuilt --mode production --no-provision` and served at 100% as `00b5f113-da37-40a3-b262-9b72ef1dd5c3`. Version metadata matches the previous version except id/source/message/startup time (18 → 13 ms); static assets were unchanged. Live smoke passes **10/10** before and after (cache HITs, legacy filters, anonymous denial); v1 API 129 rows (110 Security); early telemetry shows only `ok`/info events. That source was merged to `main` as `7b68969` (PR #1). See [migration and deployment evidence](phase6/cf-cli-migration.md).

**Previous serving release (now the rollback version):** after an owner-approved non-breaking tooling fix (Wrangler 4.173.1, `ws` 8.23.1; Astro/Hono unchanged), the checked build was deployed with Wrangler `--strict` at 08:05 UTC as `32826a5d-3aa7-4571-9248-fd82d57205db`. Post-deploy live smoke passed **10/10**. Audits report 0 high; five moderate `css-what` findings via Astro's build-time SVG optimizer are owner-accepted. See [deployment](rollout-2026-12-14.md#deployment).

**Earlier release (2026-11-30):** [security content and dependency update](rollout-2026-11-30.md), from **then-uncommitted local changes on `9024693`**, deployed at 100% as `66ccc170-27d9-4d28-a066-2dcce724005f`. The owner later committed and pushed that change set as `e49a3c2` (`v1.4`). The owner approved deployment and the subsequent Astro/Hono patch updates after an audit blocker. Deployment used the checked Astro artifact, generated `dist/server/wrangler.json` and Wrangler `--strict`; existing Workers Builds is unchanged.

At that release, production D1 and the refreshed seed contained **122 legacy/published recommendations (104 Security)**: ten corrections and three additions, IDs **121–123**. All seven migrations were already present; no migration write was needed. Fresh private-copy offline/local-D1 rehearsal, exact data/private-state comparisons and 140 local built-Worker requests passed before application/deployment.

- Latest unchanged smoke passes **10/10**, including anonymous denial, recorded filters, discovery and independent HTML/Markdown HITs. Another **42 live requests** verify every v1 row against D1, all thirteen revised/new HTML/Markdown/JSON details, and practice 18's available stylesheet. Its prior stylesheet 404 does not reproduce on this path; the historical cause/global/browser-cache behavior is not established.
- Preflight passes **227 runtime + 43 built frontend** tests, strict types/import/discovery/content/release checks, generated types, Astro check/build and strict dry run. Astro/Hono are **7.4.13/4.13.23** in root/proof; full and production-only audits were clean in both packages at that release. The December 14 re-audit found new tooling advisories, remediated before that deployment; see the [release record](rollout-2026-12-14.md#dependency-remediation).
- Original private/native data and catalog identities are preserved. No schema, binding, cache/security policy, native grant/publication, explicit purge, commit or push. The [initial scoped release](rollout-2026-10-31.md) applied migrations 0006–0007; [November 11 UI evidence](rollout-2026-11-11-v1.2.md) remains historical.
- Independent review, isolated staging, exact-artifact recovery, authenticated mutations/retries, purge propagation and operational sign-off remain open. Scoped deployment approval does not close these gates.
- Pilots and four curated starters are disposable local fixtures, not production publications. Live native publication and role provisioning need separate review, rehearsal and approval.
- No new manual browser matrix or accessibility certification. Prior UI viewport/theme/script-mode evidence remains dated and separate.
- Earlier v1.2 smoke failed anonymous denial with **429**; the first follow-up smoke failed the homepage group. Neither failure reproduced in the latest complete run, and their causes remain unestablished. No assertion or security control was relaxed.

This is a dated checkpoint, not a live status endpoint. Use the [release runbook](phase6/rehearsal-and-rollout.md), [operational acceptance checklist](phase6/operational-acceptance.md) and [roadmap](cloudflare-platform-roadmap.md) for remaining gates and next actions.

## Documentation map

**Content review — 2026-11-30:** the [source review](../data/content-review-2026-11-30.md) and [release evidence](rollout-2026-11-30.md) cover BOLA scanning, private-storage SigV4 signing, authenticated dedicated-egress Logpush and ten corrections. At that release, production and the public seed contained **122 practices (104 Security)**.

**Content review — 2026-12-14 (applied):** the [source review](../data/content-review-2026-12-14.md) adds seven recommendations: client-side post-quantum key agreement measurement, same-zone Worker/Snippet subrequest validation, longer-window and complexity-based rate limiting, Volumetric Abuse Detection, cloudflared path normalization and rule-level Rulesets API changes. Production, the public seed and ordinary patched local catalogs contain **129 practices (110 Security)**. See the [release evidence](rollout-2026-12-14.md).

**Content corrections — 2026-12-14 (applied):** the [corrections record](../data/content-review-2026-12-14-corrections.md) adds the Workers Temporal API as an optional alternative for recurring local-time windows to #37 _Implement Time-Based Rules_, and "post-quantum cryptography (PQC)" wording to #102 and #124 so v1, catalog and listing searches for "PQC" find them. Description/notes only; counts unchanged. Applied to production after a private-copy rehearsal; the seed is refreshed. See the [release record](rollout-2026-12-14-corrections.md).

| Topic                                           | Reference                                                                                                                                     |
| ----------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Roadmap, decisions and progress                 | [Catalog expansion](cloudflare-platform-roadmap.md)                                                                                           |
| Module ownership                                | [Phase 1 boundaries](phase1/module-boundaries.md)                                                                                             |
| Published model and v2 read API                 | [Phase 2 contracts](phase2/model-and-read-api.md)                                                                                             |
| Astro presentation and local pilots             | [Phase 3 frontend](phase3/frontend-and-pilots.md)                                                                                             |
| Private editorial roles, review and publication | [Phase 4 workflow](phase4/editorial-workflow.md)                                                                                              |
| Curated starters and publication gates          | [Phase 5 expansion](phase5/curated-expansion.md)                                                                                              |
| Legacy classification provenance                | [119-record audit](phase5/legacy-audit.md)                                                                                                    |
| Release preparation and recovery                | [Phase 6 runbook](phase6/rehearsal-and-rollout.md)                                                                                            |
| Accountable roles, monitoring and stop criteria | [Operational acceptance](phase6/operational-acceptance.md)                                                                                    |
| UI implementation and browser evidence          | [Simplification](phase6/frontend-simplification.md), [filters](phase6/filter-restoration.md), [compact catalog](phase6/compact-catalog-ui.md) |
| Search cost and production-copy evidence        | [Scalability review](phase6/scalability-and-production-readiness.md)                                                                          |
| Hardening and dependency checks                 | [Development hardening](phase6/development-hardening.md)                                                                                      |
| Public discovery and crawler policy             | [Agent readiness](agent-readiness.md)                                                                                                         |

## Architecture and public interfaces

- **Frontend:** Astro SSR pages/components/styles in `src/`, with small vanilla enhancements and dashboard files in `public/`. No hydrated UI framework or full-body catalog download. Public reading and filtering work without JavaScript.
- **Gateway:** `src/astro-worker.ts` exports the gateway and Astro-aware `PublicReads`; `src/index.ts` retains framework-independent regression exports. Thin Hono routes live in `src/api/`, queries in `src/modules/`, and policy in `src/platform/`.
- **Data:** D1 migrations live in `migrations/`; re-runnable content patches live in `data/`. `initial_data.sql` is a sanitized public snapshot, **never a recovery backup**. Legacy IDs remain stable; native published entries stay outside v1.
- **Caching:** the uncached gateway rate-limits before forwarding to cached `PublicReads`. Reads use `first-primary`; D1 representations share the `practices` purge tag. HTML/Markdown negotiation uses `Vary: Accept`. Static files stay asset-first; never enable cache on the default entrypoint or run the Worker first for every asset.
- **Freshness:** edge reads are fresh for one hour, with another 24 hours of stale-while-revalidate. Writes/replays await a purge attempt; failure does not undo the write, and browser caches are separate. Immediate global read-after-write visibility is not guaranteed.
- **Private writes:** only `/dashboard/api/*`, protected by Access plus Worker JWT validation. Editorial login additionally requires private role grants and exact-version independent review. Mutation responses/previews are private and `no-store`.

| Public resource                                                                                    | Purpose                                                                   |
| -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| `/catalog`, `/families/{slug}`                                                                     | Bounded SSR search/filter/sort/page state; only populated families appear |
| `/practices/{id}`                                                                                  | Canonical HTML; negotiate Markdown with `Accept: text/markdown`           |
| `/api/v2/entries`, `/api/v2/entries/{id}`, `/api/v2/facets`                                        | Published summaries, selective detail and conjunctive facets              |
| `/api/practices`, `/api/categories`, `/api/features`                                               | Preserved legacy reads                                                    |
| `/index.md`, `/catalog.md`, `/families/{slug}.md`, `/practices/{id}.md`                            | Explicit Markdown, independent of Accept                                  |
| `/llms.txt`, `/llms-full.txt`, `/sitemap.xml`                                                      | Agent index, complete streamed Markdown and canonical HTML discovery      |
| `/api-docs`, `/api-docs.md`, `/openapi.json`                                                       | Human/machine API contracts                                               |
| `/.well-known/api-catalog`, `/.well-known/ai-catalog.json`, `/.well-known/agent-skills/index.json` | API, capability and verified agent-skill discovery                        |

Public reads need no credentials. See the [live API docs](https://db.automatic-demo.com/api-docs), [v2 schema](../public/openapi-v2.json), [editorial schema](../public/openapi-editorial.json) and [write/authentication contract](../public/auth.md) for exact parameters, limits, idempotency and authorization rules.

## Development and deployment

Start with the [root setup and checks](../README.md#local-development). Projects use the [Cloudflare CLI (`cf`)](https://developers.cloudflare.com/cf/projects/): `cloudflare.config.ts` (typed entrypoint, modes) and `cloudflare.worker.ts` (Worker settings and production identifiers). For a fork, replace the Worker name, D1 name/ID, custom domain, limiter namespace and Access issuer/audience in `cloudflare.worker.ts`, the D1 binding in the operations-only `wrangler.jsonc`, and canonical/discovery URLs. Provision a separate database and Access application for staging; never set `dev: { remote: true }` on `DB` for local development. Regenerate binding types with `npm run cf-typegen` (`cf workers types`) after binding changes. Local development, Local Explorer and D1 import/export guidance is in [AGENTS.md](../AGENTS.md#local-development-with-cf--vite-troubleshooting).

### Build and deploy configuration

| Workers Builds setting | Production trigger (updated 2026-12-14)                                                        |
| ---------------------- | ---------------------------------------------------------------------------------------------- |
| Build command          | `npm run build` (`cf build`)                                                                   |
| Deploy command         | `npx cf deploy --prebuilt --mode production --no-provision`                                    |
| Root directory         | Repository root                                                                                |
| Build variables        | `NODE_VERSION=22.23.4` (the CI version; `cf` 1.1.0 needs `^22.23.0`, `^24.22.0` or `^26.12.0`) |
| Build token            | A valid Workers Builds token for the account                                                   |
| Branch / watch paths   | `main` / `*`; automatic builds on, preview builds off                                          |

These Git integration settings are configured in Cloudflare, not inferred from npm scripts; read or change them through the dashboard (Worker > Settings > Build) or the Builds API. Until 2026-12-14 the trigger still used `npx wrangler deploy --config dist/server/wrangler.json`, which fails on Cloudflare Vite plugin v2 Build Output, and referenced a deleted build token; no build ran between 2026-10-31 and the repair, so the PR #1 merge deployed nothing. The [release record](rollout-2026-12-14-corrections.md) documents the change and the first successful build. **Every push to `main` now deploys to production at 100%**, so treat merging as a release and keep the release gates. The first build was started manually; the automatic GitHub push trigger is unverified until the next push. `--prebuilt --mode production` deploys exactly the checked Build Output and refuses staging/preview builds; `--no-provision` fails instead of creating resources for a binding without an identifier. `cf build` empties `.cloudflare/output` first; never commit `.cloudflare/`. Plain source deploys and Astro virtual-module aliases remain forbidden. `npm run deploy` builds first and deploys the Build Output, but still requires explicit approval and the release gates. Never add automatic remote migrations, seeds or publication to Builds/CI.

[CI](../.github/workflows/verify.yml) is credential-free: runtime/types/boundaries/content/discovery/release checks, generated types, Astro check/build, built-Worker tests and deploy dry run only. `cf dev` does not emulate Workers Cache; confirm HITs on an approved live target. Local HTML canonicals and canonical `Link` URLs use the production `SITE_URL`; verify canonical agreement live.

### Disposable content previews

```bash
npm run build
npm run preview:pilots -- --no-scripts
# Or: npm run preview:starters -- --no-scripts
```

Startup prints normal and script-blocked URLs. Stop with Ctrl-C; the ephemeral public-seed/fixture data is not retained. Never apply `data/phase5/local-starters.sql` remotely. Runbooks use the `implementation-guide` operational-runbook body variant; keep variant-aware readers deployed before publication and during rollback.

### Release and data safety

- Rehearse remote D1 changes on an approved current production copy, with a private full backup/allocator capture and Time Travel bookmark. Keep private exports, receipts, roles and recovery records outside the repository.
- Validate content patches locally and twice for data/timestamp/sequence idempotency. Only after an approved remote application and verification, invalidate reads and refresh the public seed with `npm run db:seed:refresh -- /private/path/export.sql`.
- `release:rehearse` is offline and requires a new private output directory; it does not contact Cloudflare or refresh the seed. Staging is a `cf` mode: `CF_STAGING_CONFIG=/private/abs/staging.json npm run build -- --mode staging` accepts only validated private replacement identifiers, and the Build Output records mode `staging`, which production prebuilt deploys refuse. No staging resources are currently provisioned.
- Live `release:smoke` requires an explicit approved HTTPS target. `--expect-legacy-filters` adds six-filter parity/normalization/clear-link checks. The optional `--allow-cloudflare-bm-cookie` accepts only `__cf_bm`; no application cookie allowance or credential forwarding. Passing probes do not explain earlier intermittent failures or establish UI/cache freshness; retain diagnostics and involve the owner before remediation.
- Existing durable creation and expression upgrades are recorded in the [October 29 rollout](rollout-2026-10-29.md) and [October 22 rollout](frontend-rollout-2026-10-22.md). Preserve private retry receipts and apply prerequisites before compatible handlers; see [AGENTS.md](../AGENTS.md) and the runbook rather than treating historical commands as a new deployment plan.

## UI and content maintenance

Keep the minimal reference UI, exact system font stacks in [AGENTS.md](../AGENTS.md#frontend-design-and-maintenance), full summaries and bounded widths (1440px listings, 1120px reading). Desktop result columns start at a 68rem container; narrow lists stack. Domains alone use semantic colors with a legend; Levels use neutral gray and explicit labels. Empty sections/facets/journeys are omitted server-side, while selected empty filters remain clearable.

Markdown reading links and every footer anchor use `target="_blank" rel="noopener noreferrer"` in HTML, without JavaScript. Preserve effective Markdown queries and same-tab ordinary navigation. Catalog enhancements debounce text by 350ms, apply selects immediately and preserve focus/history; native GET forms remain usable. Pagination bounds response size, not substring/count/deep-offset query cost.

Content must cite current official sources and record prerequisites, product/phase/action availability, plan entitlements, maturity, limitations and rollback. Record fact-verification dates separately from editorial timestamps; do not invent taxonomy or freshness. Request-phase custom/rate-limiting Log requires Enterprise, while response custom-rule Log is all-plan; browser challenges are unsuitable for APIs. See the [December 14 review](../data/content-review-2026-12-14.md), [November 30 review](../data/content-review-2026-11-30.md), [October 29 review](../data/content-review-2026-10-29.md) and [earlier review](../data/content-review-2026-10-15.md).

Public indexing and AI answer retrieval are intentional: `search=yes, ai-input=yes, ai-train=no`. Preserve the published crawler restrictions, dashboard/infrastructure exclusions and owner-approved security controls. Inspect and obtain approval before policy changes; a dry run does not prove real traffic matches. Public JSON, dashboard and 404 responses remain `noindex`, not the whole site.

Keep this index/checkpoint, the [root README](../README.md) and [AGENTS.md](../AGENTS.md) synchronized. Historical release evidence stays dated; targeted checks are not full accessibility/cross-browser certification or operational acceptance. The [project disclaimer](../README.md#disclaimer) applies throughout.
