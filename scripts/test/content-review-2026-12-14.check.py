#!/usr/bin/env python3
"""Offline editorial regression contracts; NOT a Cloudflare expression validator."""

import json
import importlib.util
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
PATCH = "data/content-review-2026-12-14.sql"
PQC = "Measure Post-Quantum Client Key Agreement Before Requiring It"
SUBREQUESTS = "Validate Same-Zone Worker and Snippet Subrequests at the Target"
LONG_WINDOW = "Add Longer-Window Rate Limits for Low-and-Slow Automation"
COMPLEXITY = "Rate Limit Expensive Operations by Origin-Assigned Cost"
VOLUMETRIC = "Set Per-Session API Limits from Volumetric Abuse Detection"
TUNNEL = "Normalize Paths Before cloudflared Matches Access-Protected Ingress Rules"
RULESETS = "Change Single Rules Without Replacing the Whole Ruleset"
ADDITIONS = {PQC, SUBREQUESTS, LONG_WINDOW, COMPLEXITY, VOLUMETRIC, TUNNEL, RULESETS}


@contextmanager
def database(review=True):
    with sqlite3.connect(":memory:") as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        for path in sorted((ROOT / "migrations").glob("*.sql")):
            db.executescript(path.read_text())
        db.executescript((ROOT / "initial_data.sql").read_text())
        for name in verifier.PATCHES[:verifier.PATCHES.index(PATCH) + 1]:
            if name != PATCH or review:
                db.executescript((ROOT / name).read_text())
        if not review:
            # After an approved application and seed refresh the public seed already
            # contains these rows; remove only them to reconstruct the pre-review state.
            placeholders = ", ".join("?" for _ in ADDITIONS)
            db.execute(f"""DELETE FROM CatalogEntries WHERE legacy_practice_id IN (
                SELECT practice_id FROM BestPractices WHERE title IN ({placeholders}))""", tuple(ADDITIONS))
            db.execute(f"DELETE FROM BestPractices WHERE title IN ({placeholders})", tuple(ADDITIONS))
        yield db


def practice(db, title):
    return dict(db.execute("SELECT * FROM BestPractices WHERE title = ?", (title,)).fetchone())


class DecemberReviewTests(unittest.TestCase):
    def test_additions_only_scope_and_distinct_clock_idempotency(self):
        with database(review=False) as db:
            before = {row["practice_id"]: tuple(row) for row in db.execute("SELECT * FROM BestPractices")}
            security_before = db.execute("SELECT COUNT(*) FROM BestPractices WHERE domain = 'Security'").fetchone()[0]
            db.execute("INSERT INTO PracticeCreations VALUES ('PRIVATE_KEY', 'PRIVATE_HASH', 18, '2026-01-01')")
            private = tuple(db.execute("SELECT * FROM PracticeCreations").fetchone())
            verifier.apply_twice(db, (ROOT / PATCH).read_text(), PATCH)
            # A synthetic private receipt is intentionally present: use recovery semantics.
            verifier.verify_catalog(db, public_seed=False)
            after = {row["practice_id"]: tuple(row) for row in db.execute("SELECT * FROM BestPractices")}
            self.assertEqual(before, {id_: after[id_] for id_ in before}, "Existing rows must not change")
            self.assertEqual(len(before) + len(ADDITIONS), len(after))
            self.assertEqual(ADDITIONS, {row["title"] for row in db.execute("SELECT * FROM BestPractices")
                                         if row["practice_id"] not in before})
            self.assertEqual(private, tuple(db.execute("SELECT * FROM PracticeCreations").fetchone()))
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM CatalogRevisions").fetchone()[0])
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM EditorialRoles").fetchone()[0])
            self.assertEqual(len(after), db.execute("SELECT COUNT(*) FROM PublishedCatalog").fetchone()[0])
            domains = dict(db.execute("SELECT domain, COUNT(*) FROM BestPractices GROUP BY domain"))
            self.assertEqual(security_before + 6, domains["Security"])
            self.assertEqual("General", practice(db, RULESETS)["domain"])

    def test_new_legacy_ids_respect_native_deleted_id_allocator_floor(self):
        with database(review=False) as db:
            db.execute("INSERT INTO CatalogEntries (practice_id) VALUES (500000)")
            db.execute("DELETE FROM CatalogEntries WHERE practice_id = 500000")
            verifier.apply_twice(db, (ROOT / PATCH).read_text(), PATCH)
            new = [practice(db, title)["practice_id"] for title in ADDITIONS]
            self.assertEqual(7, len(set(new)))
            self.assertTrue(all(id_ > 500000 for id_ in new))
            for id_ in new:
                self.assertEqual((id_, None), tuple(db.execute(
                    "SELECT legacy_practice_id, published_revision_id FROM CatalogEntries WHERE practice_id = ?", (id_,)
                ).fetchone()))

    def test_active_patch_order_is_synchronized_and_local_only(self):
        # Later dated patches may follow; this one must directly follow the November review.
        self.assertEqual("data/content-review-2026-11-30.sql", verifier.PATCHES[verifier.PATCHES.index(PATCH) - 1])
        # `npm run db:seed:local` delegates to create_d1_schema.sh, so the shell script is the npm seeding list.
        scripts = json.loads((ROOT / "package.json").read_text())["scripts"]
        self.assertEqual("./create_d1_schema.sh --local --seed", scripts["db:seed:local"])
        for filename in ("create_d1_schema.sh", "vitest.config.mjs", "scripts/test/helpers/frontend-harness.mjs"):
            text = (ROOT / filename).read_text()
            self.assertIn(PATCH, text)
            # Vitest also loads this file earlier as a standalone rerun-test binding.
            self.assertLess(text.rindex("data/content-review-2026-11-30.sql"), text.rindex(PATCH))
        shell = (ROOT / "create_d1_schema.sh").read_text()
        self.assertGreater(shell.index(PATCH), shell.index('if [[ "$TARGET" == \'--local\' ]]'))
        sql = (ROOT / PATCH).read_text()
        self.assertNotIn("--remote", sql)
        # Additions only: no statement may update or delete existing rows (prose may mention the verbs).
        self.assertIsNone(re.search(r"^\s*(UPDATE|DELETE|REPLACE)\b", sql, re.MULTILINE | re.IGNORECASE))
        self.assertEqual(1, len(re.findall(r"^INSERT INTO BestPractices\b", sql, re.MULTILINE)))

    def test_post_quantum_rule_is_measured_scoped_and_honest_about_special_values(self):
        with database() as db:
            row = practice(db, PQC)
            self.assertIn('http.host eq "api.example.com"', row["expression"])
            self.assertIn('not cf.tls_client_key_exchange_group in {"X25519MLKEM768"}', row["expression"])
            self.assertIn("do not state plan availability", row["prerequisites"])
            self.assertIn("ClientTLSKeyExchangeGroup", row["prerequisites"])
            for term in ("Measure first", "X-TLS-Key-Exchange-Group", "overwriting any caller-supplied header", "Block"):
                self.assertIn(term, row["expressions_configuration_details"])
            for term in ("client-to-Cloudflare", "not that the client lacks post-quantum support", "UNK", "NONE",
                         "empty string", "does not change hostname TLS settings", "general browser"):
                self.assertIn(term, row["notes"])

    def test_same_zone_subrequests_are_validated_outside_target_waf(self):
        with database() as db:
            row = practice(db, SUBREQUESTS)
            self.assertIsNone(row["expression"])
            self.assertIn("fetch(url) and fetch(request)", row["prerequisites"])
            self.assertIn("different zone", row["prerequisites"])
            self.assertIn('cf.worker.upstream_zone eq ""', row["expressions_configuration_details"])
            self.assertIn("never forward untrusted input", row["expressions_configuration_details"])
            self.assertIn("CF-Worker", row["notes"])

    def test_rate_limit_windows_and_complexity_budgets_state_plans_and_limits(self):
        with database() as db:
            window, cost = practice(db, LONG_WINDOW), practice(db, COMPLEXITY)
            for term in ("Free 10 seconds", "Pro 1 minute", "Business 10 minutes", "Enterprise 65,535 seconds"):
                self.assertIn(term, window["prerequisites"])
            self.assertIn("per data center", window["notes"])
            self.assertIn("not a precise quota", window["notes"])
            self.assertIn("Advanced Rate Limiting", cost["prerequisites"])
            self.assertIn("1 and 1,000,000", cost["prerequisites"])
            self.assertIn("score_response_header_name", cost["expressions_configuration_details"])
            self.assertIn("counter is not updated", cost["notes"])
            self.assertIn("still served", cost["notes"])

    def test_volumetric_recommendations_are_session_scoped_starting_points(self):
        with database() as db:
            row = practice(db, VOLUMETRIC)
            for term in ("paid API Shield add-on", "session identifier", "Advanced Rate Limiting", "seven-day", "24 hours"):
                self.assertIn(term, row["prerequisites"])
            for term in ("overall recommendation", "10-minute", "Log"):
                self.assertIn(term, row["expressions_configuration_details"])
            self.assertIn("not bot detection, authorization", row["notes"])

    def test_cloudflared_normalization_is_versioned_and_does_not_change_origin_path(self):
        with database() as db:
            row = practice(db, TUNNEL)
            self.assertIsNone(row["expression"])
            for term in ("2026.10.0", "2026.11.0", "2027-02-08", "unaffected"):
                self.assertIn(term, row["prerequisites"])
            self.assertIn("--disable-path-normalization=false", row["expressions_configuration_details"])
            self.assertIn("TUNNEL_DISABLE_PATH_NORMALIZATION=false", row["expressions_configuration_details"])
            self.assertIn("path sent to the origin is unchanged", row["notes"])

    def test_ruleset_updates_distinguish_put_patch_and_post(self):
        with database() as db:
            row = practice(db, RULESETS)
            self.assertIsNone(row["expression"])
            for term in ("POST /zones/", "PATCH /zones/", "DELETE /zones/", "dry_run=true", "concurrent"):
                self.assertIn(term, row["expressions_configuration_details"])
            self.assertIn("replaces the entire list of rules", row["notes"])
            self.assertIn("rather than merging fields", row["notes"])


if __name__ == "__main__":
    unittest.main()
