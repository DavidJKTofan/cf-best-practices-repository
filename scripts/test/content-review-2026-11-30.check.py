#!/usr/bin/env python3
"""Offline editorial regression contracts; NOT a Cloudflare expression validator."""

import importlib.util
import json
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
PATCH = "data/content-review-2026-11-30.sql"
CORRECTED = {3, 11, 56, 100, 103, 104, 105, 108, 109, 111}
ADDITIONS = {
    "Test Object Authorization with the API Vulnerability Scanner",
    "Authenticate Private Storage Reads with Scoped SigV4 Signing",
    "Secure Logpush Delivery Through Dedicated Egress",
}


@contextmanager
def database(review=True):
    with sqlite3.connect(":memory:") as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        for path in sorted((ROOT / "migrations").glob("*.sql")):
            db.executescript(path.read_text())
        db.executescript((ROOT / "initial_data.sql").read_text())
        # Stop at this review: later dated patches have their own contracts and counts.
        for name in verifier.PATCHES[:verifier.PATCHES.index(PATCH) + 1]:
            if name != PATCH or review:
                db.executescript((ROOT / name).read_text())
        if not review:
            # Reconstruct only public pre-review fields after refreshing the production
            # snapshot. Never ship this historical fixture through an ordinary loader.
            placeholders = ", ".join("?" for _ in ADDITIONS)
            db.execute(f"""DELETE FROM CatalogEntries WHERE legacy_practice_id IN (
                SELECT practice_id FROM BestPractices WHERE title IN ({placeholders}))""", tuple(ADDITIONS))
            db.execute(f"DELETE FROM BestPractices WHERE title IN ({placeholders})", tuple(ADDITIONS))
            previous = json.loads((ROOT / "test/fixtures/content-review-2026-11-30-before.json").read_text())
            assert {int(id_) for id_ in previous} == CORRECTED
            for id_, fields in previous.items():
                assert fields and set(fields) <= verifier.TEXT_LIMITS.keys()
                assignments = ", ".join(f"{name} = ?" for name in fields)
                db.execute(f"UPDATE BestPractices SET {assignments} WHERE practice_id = ?", (*fields.values(), int(id_)))
        yield db


def practice(db, id_or_title):
    field = "practice_id" if isinstance(id_or_title, int) else "title"
    return dict(db.execute(f"SELECT * FROM BestPractices WHERE {field} = ?", (id_or_title,)).fetchone())


class NovemberReviewTests(unittest.TestCase):
    def test_exact_change_scope_and_distinct_clock_idempotency(self):
        with database(review=False) as db:
            before = {row["practice_id"]: tuple(row) for row in db.execute("SELECT * FROM BestPractices")}
            db.execute("INSERT INTO PracticeCreations VALUES ('PRIVATE_KEY', 'PRIVATE_HASH', 18, '2026-01-01')")
            private = tuple(db.execute("SELECT * FROM PracticeCreations").fetchone())
            verifier.apply_twice(db, (ROOT / PATCH).read_text(), PATCH)
            # A synthetic private receipt is intentionally present: use recovery,
            # not public-seed exclusion semantics for this preservation check.
            verifier.verify_catalog(db, public_seed=False)
            after = {row["practice_id"]: tuple(row) for row in db.execute("SELECT * FROM BestPractices")}
            self.assertEqual(CORRECTED, {id_ for id_ in before if before[id_] != after[id_]})
            # Relative: later reviews already present in a refreshed seed remain unchanged.
            self.assertEqual(len(before) + len(ADDITIONS), len(after))
            self.assertEqual(ADDITIONS, {row["title"] for row in db.execute("SELECT * FROM BestPractices") if row["practice_id"] not in before})
            self.assertEqual(private, tuple(db.execute("SELECT * FROM PracticeCreations").fetchone()))
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM CatalogRevisions").fetchone()[0])
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM EditorialRoles").fetchone()[0])
            self.assertEqual(len(after), db.execute("SELECT COUNT(*) FROM PublishedCatalog").fetchone()[0])

    def test_new_legacy_ids_respect_native_deleted_id_allocator_floor(self):
        with database(review=False) as db:
            db.execute("INSERT INTO CatalogEntries (practice_id) VALUES (500000)")
            db.execute("DELETE FROM CatalogEntries WHERE practice_id = 500000")
            verifier.apply_twice(db, (ROOT / PATCH).read_text(), PATCH)
            new = [practice(db, title)["practice_id"] for title in ADDITIONS]
            self.assertEqual(3, len(set(new)))
            self.assertTrue(all(id_ > 500000 for id_ in new))
            for id_ in new:
                self.assertEqual((id_, None), tuple(db.execute(
                    "SELECT legacy_practice_id, published_revision_id FROM CatalogEntries WHERE practice_id = ?", (id_,)
                ).fetchone()))

    def test_active_patch_order_is_synchronized_and_local_only(self):
        self.assertIn(PATCH, verifier.PATCHES)
        self.assertGreater(verifier.PATCHES.index(PATCH), verifier.PATCHES.index("data/phase5-products.sql"))
        # `npm run db:seed:local` delegates to create_d1_schema.sh, so the shell script is the npm seeding list.
        scripts = json.loads((ROOT / "package.json").read_text())["scripts"]
        self.assertEqual("./create_d1_schema.sh --local --seed", scripts["db:seed:local"])
        for filename in ("create_d1_schema.sh", "vitest.config.mjs", "scripts/test/helpers/frontend-harness.mjs"):
            text = (ROOT / filename).read_text()
            self.assertIn(PATCH, text)
            # Vitest also loads this file earlier as a standalone rerun-test binding.
            self.assertLess(text.index("data/phase5-products.sql"), text.rindex(PATCH))
        shell = (ROOT / "create_d1_schema.sh").read_text()
        self.assertGreater(shell.index(PATCH), shell.index('if [[ "$TARGET" == \'--local\' ]]'))
        self.assertNotIn("--remote", (ROOT / PATCH).read_text())

    def test_response_phase_slots_actions_and_log_only_example(self):
        with database() as db:
            default, custom = practice(db, 108), practice(db, 109)
            self.assertIsNone(default["expression"])
            self.assertIn('starts_with(http.request.uri.path, "/api/")', custom["expression"])
            self.assertIn("http.response.code eq 500", custom["expression"])
            self.assertIn("initial action Log", custom["expressions_configuration_details"])
            self.assertIn("http_response_firewall_custom", custom["prerequisites"])
            self.assertIn("disabled", custom["prerequisites"])
            self.assertIn("single execute", custom["prerequisites"])
            self.assertNotIn("http.response.body", custom["expression"])
            self.assertIn("unsupported", custom["notes"])
            self.assertIn("does not undo", custom["notes"])

    def test_jwt_hmac_keys_claims_rotation_and_preflight_boundaries(self):
        with database() as db:
            row = practice(db, 105)
            self.assertIn("prefer asymmetric", row["prerequisites"])
            for term in ("32 decoded bytes", "48 for HS384", "64 for HS512", "unpadded Base64url", "explicit alg and kid",
                         "60-second", "does not require", "issuer", "audience", "object/action authorization", "distinct kid"):
                self.assertIn(term, row["notes"])
            self.assertIn('http.request.method ne "OPTIONS"', row["expression"])
            self.assertIn("not any(cf.api_gateway.tokens.valid[*]", row["expression"])
            self.assertIn("restrictive CORS", row["expressions_configuration_details"])

    def test_scanner_is_authorized_active_beta_testing_not_passive_protection(self):
        with database() as db:
            row = practice(db, "Test Object Authorization with the API Vulnerability Scanner")
            self.assertIsNone(row["expression"])
            for term in ("Open Beta", "Enterprise", "response schemas", "authorization"):
                self.assertIn(term, row["prerequisites"])
            for term in ("DELETE", "synthetic data", "cleanup", "bola"):
                self.assertIn(term, row["expressions_configuration_details"])
            self.assertIn("does not prove BOLA is absent", row["notes"])

    def test_storage_filter_is_not_signing_authorization_or_body_validation(self):
        with database() as db:
            row = practice(db, "Authenticate Private Storage Reads with Scoped SigV4 Signing")
            for term in ('{"GET" "HEAD"}', 'http.request.uri.query eq ""', "http.request.headers.truncated",
                         '"x-amz-*"', '"x-goog-*"', '"authorization"'):
                self.assertIn(term, row["expression"])
            self.assertNotIn("format_date(", row["expression"])
            self.assertNotIn("sign_sigv4_hmac_sha256(", row["expression"])
            for term in ("not a WAF Block", "rewrite", "not to double-encode"):
                self.assertIn(term, row["expressions_configuration_details"])
            for term in ("does NOT enforce an empty body", "NOT visitor authorization", "Bypass cache", "wrong-secret", "rotate"):
                self.assertIn(term, row["notes"])

    def test_sensitive_logging_and_ip_context_do_not_imply_authentication(self):
        with database() as db:
            payload, intel, logpush = practice(db, 11), practice(db, 100), practice(db, "Secure Logpush Delivery Through Dedicated Egress")
            self.assertIn("zone, then account", payload["expressions_configuration_details"])
            self.assertIn("Rate limiting rules are not supported", payload["notes"])
            self.assertIn("reactivate", payload["notes"])
            self.assertIn("retention", payload["notes"])
            self.assertIn("without notification", intel["notes"])
            self.assertIn('http.host eq "api.example.com"', intel["expression"])
            self.assertIn('any(cf.intel.ip.datasets[*] eq "waf")', intel["expression"])
            self.assertIn("Cloudforce One", intel["prerequisites"])
            self.assertIn("ne 1", logpush["expression"])
            self.assertIn("not any(", logpush["expression"])
            self.assertIn("not account-scoped", logpush["prerequisites"])
            self.assertIn("ASN filtering alone", logpush["notes"])
            self.assertIn("not require a particular branded error code", logpush["notes"])

    def test_profiles_signatures_and_detector_failures_remain_separate_from_mitigation(self):
        with database() as db:
            profile, signature, failure = practice(db, 103), practice(db, 111), practice(db, 104)
            self.assertIn("Learn profile", profile["expressions_configuration_details"])
            self.assertIn("cf.schema_validation.uploaded.violated", profile["expressions_configuration_details"])
            self.assertIn("uniqueness", profile["notes"])
            self.assertIn("cf.waf.signature.request.refs[*]", signature["expression"])
            self.assertIn("Early Access", signature["prerequisites"])
            self.assertIn("do not assume separate any()", signature["expressions_configuration_details"])
            self.assertIn("Managed Rules as the baseline", signature["notes"])
            self.assertIn("not that every detector ran", failure["notes"])
            self.assertIn("overwrite caller input", failure["notes"])


if __name__ == "__main__":
    unittest.main()
