#!/usr/bin/env python3
"""Offline editorial regression contracts for the 2026-12-14 corrections; NOT a Cloudflare expression validator."""

import importlib.util
import json
import re
import sqlite3
import sys
import unittest
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("review_verifier", ROOT / "scripts/verify-content.py")
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)
PATCH = "data/content-review-2026-12-14-corrections.sql"
PREVIOUS = "data/content-review-2026-12-14.sql"
TIME_BASED, PQC_ORIGIN, PQC_CLIENT = 37, 102, 124
TITLES = {
    TIME_BASED: "Implement Time-Based Rules",
    PQC_ORIGIN: "Enable Post-Quantum Encryption to the Origin",
    PQC_CLIENT: "Measure Post-Quantum Client Key Agreement Before Requiring It",
}
# Pre-correction text, so the suite reconstructs its own baseline after an approved seed refresh.
BEFORE = {
    TIME_BASED: {
        "description": "Use the `http.request.timestamp.sec` field in WAF rules to apply logic based on specific time periods (e.g., block POSTs during maintenance window).",
        "notes": "Example only: 2026-10-15 00:00-01:00 UTC. Replace the window before deploying and use explicit start/end boundaries. The field is integer UNIX epoch seconds, not a fixed-width 10-digit string; remove or disable expired maintenance rules.",
    },
    PQC_ORIGIN: {
        "description": "Make sure the origin server supports the hybrid post-quantum key agreement X25519MLKEM768 over TLS 1.3, so the Cloudflare-to-origin connection is protected against harvest-now, decrypt-later attacks.",
    },
    PQC_CLIENT: {
        "description": "Measure which TLS key exchange groups clients negotiate with Cloudflare, then require hybrid post-quantum key agreement only on narrowly scoped endpoints whose client population you control.",
    },
}
V1_SEARCH_COLUMNS = ("title", "description", "expression", "expressions_configuration_details", "prerequisites", "notes")


@contextmanager
def database(review=True):
    with sqlite3.connect(":memory:") as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        for path in sorted((ROOT / "migrations").glob("*.sql")):
            db.executescript(path.read_text())
        db.executescript((ROOT / "initial_data.sql").read_text())
        for name in verifier.PATCHES[:verifier.PATCHES.index(PATCH)]:
            db.executescript((ROOT / name).read_text())
        for practice_id, fields in BEFORE.items():
            # After an approved application and seed refresh the seed already holds the corrections.
            assignments = ", ".join(f"{field} = ?" for field in fields)
            db.execute(f"UPDATE BestPractices SET {assignments} WHERE practice_id = ? AND title = ?",
                       (*fields.values(), practice_id, TITLES[practice_id]))
        if review:
            db.executescript((ROOT / PATCH).read_text())
        yield db


def practice(db, practice_id):
    return dict(db.execute("SELECT * FROM BestPractices WHERE practice_id = ?", (practice_id,)).fetchone())


def v1_search(db, term):
    clause = " OR ".join(f"instr(lower({column}), lower(?)) > 0" for column in V1_SEARCH_COLUMNS)
    return {row[0] for row in db.execute(f"SELECT practice_id FROM BestPractices WHERE {clause}", (term,) * len(V1_SEARCH_COLUMNS))}


def v2_search(db, term):
    # Same predicate as src/modules/catalog/v2-queries.ts over the public selection boundary.
    return {row[0] for row in db.execute(
        "SELECT e.legacy_practice_id FROM PublishedCatalog v JOIN CatalogEntries e ON e.practice_id = v.practice_id "
        "WHERE instr(lower(v.title || char(10) || v.summary), lower(?)) > 0", (term,))}


class DecemberCorrectionTests(unittest.TestCase):
    def test_corrections_only_scope_and_distinct_clock_idempotency(self):
        with database(review=False) as db:
            columns = [row[1] for row in db.execute("PRAGMA table_info(BestPractices)")]
            before = {row["practice_id"]: dict(row) for row in db.execute("SELECT * FROM BestPractices")}
            catalog_before = [tuple(row) for row in db.execute("SELECT * FROM CatalogEntries ORDER BY practice_id")]
            verifier.apply_twice(db, (ROOT / PATCH).read_text(), PATCH)
            verifier.verify(db)
            after = {row["practice_id"]: dict(row) for row in db.execute("SELECT * FROM BestPractices")}
            self.assertEqual(set(before), set(after), "No additions or deletions")
            changed = {id_ for id_ in before if before[id_] != after[id_]}
            self.assertEqual(set(TITLES), changed)
            for id_ in changed:
                fields = {column for column in columns if before[id_][column] != after[id_][column]}
                self.assertLessEqual(fields, {"description", "notes", "updated_at"})
                self.assertIn("updated_at", fields)
                self.assertEqual(TITLES[id_], after[id_]["title"], "Titles stay stable for title-keyed patches and citations")
            self.assertEqual(catalog_before, [tuple(row) for row in db.execute("SELECT * FROM CatalogEntries ORDER BY practice_id")])
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM CatalogRevisions").fetchone()[0])
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM PracticeCreations").fetchone()[0])

    def test_rows_are_matched_by_id_and_title(self):
        with database(review=False) as db:
            db.execute("UPDATE BestPractices SET title = 'Unrelated local row' WHERE practice_id = ?", (PQC_CLIENT,))
            untouched = practice(db, PQC_CLIENT)
            db.executescript((ROOT / PATCH).read_text())
            self.assertEqual(untouched, practice(db, PQC_CLIENT))
            self.assertIn("(PQC)", practice(db, PQC_ORIGIN)["description"])

    def test_pqc_is_findable_by_v1_and_v2_search(self):
        with database(review=False) as db:
            self.assertEqual(set(), v1_search(db, "PQC"))
        with database() as db:
            expected = {PQC_ORIGIN, PQC_CLIENT}
            for term in ("PQC", "pqc", "post-quantum"):
                self.assertEqual(expected, v1_search(db, term), term)
                self.assertEqual(expected, v2_search(db, term), term)
            for id_ in expected:
                row = practice(db, id_)
                self.assertIn("post-quantum cryptography (PQC)", row["description"])
                self.assertLessEqual(row["description"].index("PQC"), 500, "v2 summaries are truncated at 500")
            self.assertIn("X25519MLKEM768", practice(db, PQC_ORIGIN)["description"])

    def test_temporal_option_is_optional_sourced_and_honest(self):
        with database(review=False) as db:
            original = practice(db, TIME_BASED)
        with database() as db:
            row = practice(db, TIME_BASED)
            for field in ("expression", "expressions_configuration_details", "source_reference", "prerequisites"):
                self.assertEqual(original[field], row[field], f"WAF example field {field} must not change")
            self.assertTrue(row["description"].startswith(BEFORE[TIME_BASED]["description"]))
            self.assertIn("Optionally", row["description"])
            self.assertIn("Temporal API", row["description"])
            self.assertTrue(row["notes"].startswith(BEFORE[TIME_BASED]["notes"]))
            for term in ("Optional alternative", "no time zone or day-of-week function", "format_date()",
                         "compatibility date 2026-12-01", "temporal compatibility flag",
                         'Temporal.Now.zonedDateTimeISO("Europe/Berlin")', "advances only after I/O",
                         "runs after WAF rules", "keep WAF rules for one-off windows",
                         "https://developers.cloudflare.com/changelog/post/2026-12-01-temporal-api/"):
                self.assertIn(term, row["notes"])

    def test_active_patch_order_is_synchronized_and_local_only(self):
        self.assertEqual(PATCH, verifier.PATCHES[-1])
        self.assertEqual(PREVIOUS, verifier.PATCHES[-2])
        scripts = json.loads((ROOT / "package.json").read_text())["scripts"]
        self.assertEqual("./create_d1_schema.sh --local --seed", scripts["db:seed:local"])
        self.assertIn("content-review-2026-12-14-corrections.check.py", scripts["content:check"])
        for filename in ("create_d1_schema.sh", "vitest.config.mjs", "scripts/test/helpers/frontend-harness.mjs"):
            text = (ROOT / filename).read_text()
            self.assertIn(PATCH, text)
            self.assertLess(text.rindex(PREVIOUS), text.rindex(PATCH))
        shell = (ROOT / "create_d1_schema.sh").read_text()
        self.assertGreater(shell.index(PATCH), shell.index('if [[ "$TARGET" == \'--local\' ]]'))
        sql = (ROOT / PATCH).read_text()
        self.assertNotIn("--remote", sql)
        # Corrections only: one guarded UPDATE, no additions, deletions or replacements.
        self.assertIsNone(re.search(r"^\s*(INSERT|DELETE|REPLACE)\b", sql, re.MULTILINE | re.IGNORECASE))
        self.assertEqual(1, len(re.findall(r"^UPDATE BestPractices\b", sql, re.MULTILINE)))
        self.assertIn("AND bp.title = c.title", sql)


if __name__ == "__main__":
    unittest.main()
