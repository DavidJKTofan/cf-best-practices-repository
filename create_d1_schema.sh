#!/usr/bin/env bash
# Creates/updates the D1 schema from versioned migrations (./migrations) and optionally loads seed data.
#
#   ./create_d1_schema.sh --local  [--seed]   # local database (.cloudflare/state, shared with `cf dev`)
#   ./create_d1_schema.sh --remote [--seed]   # production database: owner approval + typed confirmation
#
# Uses the Cloudflare CLI (`cf`) for migrations and PRAGMA. `cf d1` takes the database ID and targets the REMOTE
# database unless --local is passed, so this script always passes the target explicitly. SQL files go through
# `wrangler d1 execute --file` because initial_data.sql exceeds D1's 100,000-byte statement limit for `cf d1 raw`/
# `cf d1 query` (https://developers.cloudflare.com/d1/best-practices/import-export-data/); locally it writes to the
# same .cloudflare/state that `cf dev` reads.
#
# Migrations are idempotent and tracked in the d1_migrations table, so re-running is safe.
# Only use --seed on an empty database: initial_data.sql is a snapshot of production data with fixed IDs
# (regenerate it from a private approved export with `npm run db:seed:refresh -- <export.sql>`).
set -euo pipefail

TARGET=""
SEED=false
export CF_SEND_TELEMETRY="${CF_SEND_TELEMETRY:-false}"

usage() {
	sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
	case "$1" in
		--local | --remote) TARGET="$1" ;;
		--seed) SEED=true ;;
		-h | --help)
			usage
			exit 0
			;;
		*)
			echo "Unknown option: $1" >&2
			usage >&2
			exit 1
			;;
	esac
	shift
done

if [[ -z "$TARGET" ]]; then
	echo "Choose a target database: --local or --remote" >&2
	usage >&2
	exit 1
fi

# Single source of truth for the database ID: cloudflare.worker.ts (shared with cloudflare.config.ts; Node strips types).
DB_ID="$(node --no-warnings --input-type=module -e "const { PRODUCTION } = await import('./cloudflare.worker.ts'); console.log(PRODUCTION.d1.id)")"

if [[ "$TARGET" == '--local' ]]; then
	CF_TARGET=(--local)
	WRANGLER_TARGET=(--local --persist-to .cloudflare/state)
else
	CF_TARGET=()
	WRANGLER_TARGET=(--remote)
	echo "About to change the PRODUCTION D1 database ${DB_ID}. Rehearse on a private copy and take a Time Travel bookmark first." >&2
	read -r -p "Type the database ID to continue: " CONFIRM
	[[ "$CONFIRM" == "$DB_ID" ]] || {
		echo "Aborted." >&2
		exit 1
	}
fi

echo "==> Applying migrations ($TARGET)"
npx cf d1 migrations apply "$DB_ID" ${CF_TARGET[@]+"${CF_TARGET[@]}"}

execute_file() {
	npx wrangler d1 execute DB "${WRANGLER_TARGET[@]}" --file="$1"
}

if [[ "$SEED" == true ]]; then
	echo "==> Loading initial_data.sql ($TARGET)"
	execute_file ./initial_data.sql
	execute_file ./data/copyable-expressions.sql
	if [[ "$TARGET" == '--local' ]]; then
		# Replay the ordinary editorial patches locally; remote content changes are explicit, approved operations.
		execute_file ./data/content-review-2026-10-29.sql
		execute_file ./data/catalog-taxonomy.sql
		execute_file ./data/phase5-products.sql
		execute_file ./data/content-review-2026-11-30.sql
		execute_file ./data/content-review-2026-12-14.sql
		execute_file ./data/content-review-2026-12-14-corrections.sql
		# Native Phase 5 snapshots are opt-in disposable previews, never ordinary/remote seeds.
	fi
fi

# Refresh query planner statistics after schema/data changes
# (https://developers.cloudflare.com/d1/best-practices/use-indexes/#run-pragma-optimize)
echo "==> Running PRAGMA optimize ($TARGET)"
npx cf d1 raw "$DB_ID" ${CF_TARGET[@]+"${CF_TARGET[@]}"} --sql="PRAGMA optimize" > /dev/null

echo "==> Done"
