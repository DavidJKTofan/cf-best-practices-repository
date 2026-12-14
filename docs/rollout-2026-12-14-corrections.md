# Release record — 2026-12-14 evening: Workers Builds repair, content corrections, first `cf` Builds deployment

**Status: applied and deployed with owner approval.** The owner asked for the Workers Builds configuration to be fixed for the `cf` CLI, for a build of `main` to run, and for production deployment including the [content corrections](../data/content-review-2026-12-14-corrections.md). No migration, binding, purge, Access or zone security-policy change. This record does not authorize later deployments.

## 1. Workers Builds configuration (account change)

A read-only check through the Cloudflare API found the Git-connected trigger still deploying with `npx wrangler deploy --config dist/server/wrangler.json`, referencing a build token that no longer existed in the account, and with no build since 2026-10-31. The PR #1 merge (`7b68969`) therefore triggered no build. The repository connection itself was readable (Cloudflare could read the repository through the GitHub app).

Changed through the Builds API (20:09 UTC), and reflected in the dashboard's production build settings:

| Setting              | Before                                                   | After                                                       |
| -------------------- | -------------------------------------------------------- | ----------------------------------------------------------- |
| Build command        | `npm run build`                                          | unchanged (`cf build`)                                      |
| Deploy command       | `npx wrangler deploy --config dist/server/wrangler.json` | `npx cf deploy --prebuilt --mode production --no-provision` |
| Build token          | A deleted token                                          | An existing Workers Builds token for the account            |
| Build variables      | none                                                     | `NODE_VERSION=22.23.4` (matches CI)                         |
| Branch / watch paths | `main` / `*`                                             | unchanged; automatic builds on, preview builds off          |

The chosen token was already deploying another Worker in the account from Builds with `npx cf deploy`. Its permission list is not readable through the OAuth API connection; the successful deployment below is the evidence that it suffices.

## 2. D1 content corrections

Rehearsal, write and verification followed the [release runbook](phase6/rehearsal-and-rollout.md); evidence is in the [corrections record](../data/content-review-2026-12-14-corrections.md#release-gates). Private exports, allocator captures, the bookmark and working databases stay in a private directory outside the repository.

- **Capture (20:10 UTC):** allocator reads identical before and after; the export was byte-identical to the morning's post-write export (no production change in between). Baseline 7, 129 practices / 110 Security, allocators 130.
- **Rehearsal:** offline runner PASS (all seven active patches twice, data/allocator/old-write replay/recovery/public-export checks). The patch alone, in offline SQLite and in isolated local workerd D1, changed exactly rows 37, 102 and 124, and a second application was a no-op.
- **Write (20:11:47–20:11:50 UTC):** pre-write re-export byte-identical to the rehearsed input; fresh private bookmark; `wrangler d1 execute DB --remote --file=data/content-review-2026-12-14-corrections.sql` once: **3 rows written**, 1 attempt, primary.
- **Post-write:** export diff limited to the three rows, identical to the rehearsal apart from `updated_at`; schema, other tables and allocators unchanged; clean integrity/foreign keys; 129 / 110 Security / 129 published. A direct API read confirms the new text and that only #102 and #124 contain "PQC".

## 3. First Workers Builds deployment with `cf`

The `cf build` probe on the committed tree showed that the build empties `.cloudflare/output` before writing (stale probe files removed; file list equal to the committed output), so the accidentally committed output on `main` could not leak into the deployment.

- **Build (manual, branch `main`, 20:12:33–20:13:15 UTC): success.** Node.js 22.23.4, `npm clean-install`, `cf build` (Astro), `cf deploy --prebuilt --mode production --no-provision`: same five bindings, no asset upload (assets unchanged), custom domain trigger reapplied.
- **Version `3225c7b5-43b9-4b0b-a8b7-62a77ca2e950` (number 54) at 100%** (`source: cf_cli`). Compared with `00b5f113…`, all version resources are identical (bindings, exports and cache split, asset routing and headers, compatibility date/flags, usage model); only the bundle etag differs. **Rollback:** `00b5f113-da37-40a3-b262-9b72ef1dd5c3`.
- Manual builds post no GitHub check run. The automatic **push** trigger is configured but unverified until the next push to `main`.

## 4. Live verification

- **Release smoke** `--expect-cache-hits --expect-legacy-filters --allow-cloudflare-bm-cookie`: first run **10/10**. A second back-to-back run failed only `anonymous-private-route-denial`: the zone's anti-scraping rate-limiting rule answered `/dashboard` paths with a managed challenge (HTTP 429, `cf-mitigated: challenge`) after the repeated unauthenticated HTML probes; public pages stayed 200. That is the owner's security policy working, not an application fault, and nothing was relaxed. After the rule's mitigation window, a single rerun passed **10/10**.
- **Content:** v1 API, v2 `/api/v2/entries?q=` and `/catalog?q=` return exactly #102 and #124 for "PQC" (before the write: none) and #37 for "Temporal". `/practices/37`, `/102`, `/124` and their `.md` variants return 200 with the new text (fresh cache MISS on the new version); `llms-full.txt` contains the Markdown-escaped text.
- **Telemetry:** from the deployment to 20:15 UTC, 158 invocations, all `ok`, all on `3225c7b5…`, no error-level events. This is an early window only.

## Remote effects

One Builds trigger update and one build variable; one D1 write (three rows); one Worker version upload and 100% deployment through Workers Builds. Read-only: Builds/Worker/version/deployment/telemetry/ruleset reads, three D1 exports, allocator reads, one bookmark read and anonymous HTTP probes. No purge, migration, binding, Access, zone-rule, grant or native publication change.

## Open items

- **Commit and push** the repository changes (untracked `.cloudflare/`, the corrections patch/record/contract suite, refreshed seed, documentation) so `main` matches production. That push is also the first real test of the automatic GitHub trigger and will deploy `main` again through Builds.
- Watch Workers Issues/Observability over a longer window.
- Long-standing operational gates (independent review, staging, authenticated mutation/retry evidence, purge propagation, monitoring sign-off) remain open.
