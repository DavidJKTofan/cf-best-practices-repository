-- Public-documentation corrections dated 2026-12-14; LOCAL preparation, not a production application.
-- Apply LAST, after content-review-2026-12-14.sql. Rehearse twice on an approved private production copy.
-- Corrections only: three existing rows, description/notes only. No additions, deletions, title or ID changes.
-- Rows are matched by practice ID AND unchanged title, so a database with different ID allocation is never edited
-- by mistake. Evidence, limits and release gates: content-review-2026-12-14-corrections.md.
WITH corrections(practice_id, title, patch) AS (VALUES
	(37, 'Implement Time-Based Rules', json_object(
		'description', 'Use the `http.request.timestamp.sec` field in WAF rules to apply logic based on specific time periods (e.g., block POSTs during maintenance window). Optionally, evaluate recurring local-time windows in a Worker with the Temporal API.',
		'notes', 'Example only: 2026-10-15 00:00-01:00 UTC. Replace the window before deploying and use explicit start/end boundaries. The field is integer UNIX epoch seconds, not a fixed-width 10-digit string; remove or disable expired maintenance rules. Optional alternative for recurring local-time windows (business hours, weekdays, daylight saving time changes): rule expressions compare UTC epoch seconds and have no time zone or day-of-week function, and format_date() only formats UTC text in rewrites, so a WAF rule needs a new fixed window for every occurrence. A Worker on the protected route can instead evaluate the window with the Temporal API, available by default from compatibility date 2026-12-01 (add the temporal compatibility flag for earlier dates): for example, read Temporal.Now.zonedDateTimeISO("Europe/Berlin") and check dayOfWeek and hour before forwarding or rejecting the request. Temporal.Now returns the same time as Date.now(), which in deployed Workers advances only after I/O; that is adequate for a per-request decision. The Worker runs after WAF rules, adds an invocation to every routed request and moves the decision out of WAF Security Events into your code and logs, so keep WAF rules for one-off windows. See https://developers.cloudflare.com/changelog/post/2026-12-01-temporal-api/.'
	)),
	(102, 'Enable Post-Quantum Encryption to the Origin', json_object(
		'description', 'Make sure the origin server supports the hybrid post-quantum cryptography (PQC) key agreement X25519MLKEM768 over TLS 1.3, so the Cloudflare-to-origin connection is protected against harvest-now, decrypt-later attacks.'
	)),
	(124, 'Measure Post-Quantum Client Key Agreement Before Requiring It', json_object(
		'description', 'Measure which TLS key exchange groups clients negotiate with Cloudflare, then require hybrid post-quantum cryptography (PQC) key agreement only on narrowly scoped endpoints whose client population you control.'
	))
)
UPDATE BestPractices AS bp
SET description = CASE WHEN json_type(c.patch, '$.description') IS NULL THEN bp.description ELSE json_extract(c.patch, '$.description') END,
	notes = CASE WHEN json_type(c.patch, '$.notes') IS NULL THEN bp.notes ELSE json_extract(c.patch, '$.notes') END,
	updated_at = CURRENT_TIMESTAMP
FROM corrections AS c
WHERE bp.practice_id = c.practice_id
	AND bp.title = c.title
	AND EXISTS (
		SELECT 1 FROM json_each(c.patch) AS item
		WHERE item.value IS NOT CASE item.key
			WHEN 'description' THEN bp.description WHEN 'notes' THEN bp.notes
		END
	);
