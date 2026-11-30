-- Public-documentation review dated 2026-11-30; LOCAL preparation, not a production application.
-- Apply LAST after the ordinary active patches. Rehearse twice on an approved private production copy.
-- Existing IDs survive; new IDs are allocated by the database and existing catalog identity triggers.
-- Evidence, limits, plan requirements and release gates: content-review-2026-11-30.md.
WITH corrections(practice_id, patch) AS (VALUES
	(3, json_object(
		'prerequisites', 'Request-phase WAF custom-rule and rate-limiting Log actions require Enterprise. Response custom rules separately support Log on every plan in http_response_firewall_custom: three total rules per zone including disabled rules, with at most one execute rule. Field entitlements still apply.'
	)),
	(11, json_object(
		'description', 'When justified for diagnostics, encrypt the matched request snippets captured by supported WAF managed and custom rules. Minimize access and retention because snippets and surrounding context may contain secrets or personal data.',
		'prerequisites', 'Enterprise plan, permission to configure payload logging, and a securely retained customer encryption key pair. Account/zone API configuration uses a base64-encoded 32-byte X25519 public key.',
		'expressions_configuration_details', 'Configure the public key via the account or zone payload-logging API for managed and custom rules. Precedence is zone, then account, then legacy managed-ruleset key. An account key covers zones without their own key; approve that collection scope. Test a harmless new match and authorized decryption before relying on capture.',
		'source_reference', 'https://developers.cloudflare.com/waf/payload-logging/',
		'notes', 'Only supported matches after enablement are captured, not historical events or entire request archives. Rate limiting rules are not supported. Store private keys securely with audited access; keep keys and decrypted payloads out of repositories, tickets and unapproved tools. Define retention, rotation and privacy review. Cloudflare stores only the public encryption key. Removing a zone key can reactivate an account key, and removing account/zone keys can reactivate a retained legacy ruleset key; verify the effective fallback before claiming capture is disabled. Preserve relevant key configuration when updating rules.'
	)),
	(56, json_object(
		'description', 'Export the required security and request datasets to controlled storage or a SIEM, with explicit field selection, sensitive-data handling, retention and delivery-health monitoring.',
		'prerequisites', 'Logpush is available on all plans with usage-based pricing; verify dataset/field availability and contract-specific pricing. Transformers support selected datasets. Dedicated CDN egress is a separate Smart Shield Advanced capability, not included merely by enabling Logpush.',
		'expressions_configuration_details', 'Select the dataset, fields and approved filters; apply supported SQL Transformers to redact sensitive values before delivery. Use least-privilege destination credentials and HTTPS, verify ingestion and retention, and alert on job failures, retries and delivery lag. Recheck filters after schema or application changes.',
		'notes', 'Do not equate enabling a job with complete or lossless audit coverage. Security Events may be sampled, and exported coverage depends on the dataset and job configuration. Protect logs and destination configuration as sensitive data; restrict access and test credential rotation. For destinations requiring fixed source addresses, use the separately entitled dedicated-egress proxy pattern with independent sender authentication. See https://developers.cloudflare.com/logs/logpush/logpush-job/enable-destinations/egress-ip/.'
	)),
	(100, json_object(
		'prerequisites', 'Active Cloudforce One subscription and WAF enabled for cf.intel.ip fields. This example also needs entitled, enabled numeric WAF attack score. Request custom-rule Log requires Enterprise; rate limiting has separate plan/parameter requirements.',
		'expression', '(http.host eq "api.example.com" and starts_with(http.request.uri.path, "/v1/") and any(cf.intel.ip.datasets[*] eq "waf") and cf.waf.score ge 1 and cf.waf.score lt 20)',
		'expressions_configuration_details', 'Request WAF custom rule, http_request_firewall_custom. Observe the selected API surface before a reviewed Block action; score 20 is illustrative, not a universal threshold. All cf.intel.ip fields are arrays: use any(...[*] eq "..."). For a separately tuned rate limiting rule, a documented match is http.host eq "api.example.com" and starts_with(http.request.uri.path, "/v1/") and any(cf.intel.ip.datasets[*] eq "ddos"); configure characteristics, period, threshold and non-interactive action separately.',
		'source_reference', 'https://developers.cloudflare.com/waf/detections/threat-intelligence/example-rules/',
		'notes', 'A rolling seven-day IP history is context, not proof of the current caller or request intent. Shared NAT, proxies and cloud hosts create collateral risk. An IP ages out seven days after its last observed activity without notification; absence is not a safety verdict. Separate array matches need not describe the same historical event. Prefer endpoint context and independent signals over country/actor-only blocks. Observe via entitled Log or analytics, retain rollback and investigate detector failures separately. Do not challenge API clients.'
	)),
	(103, json_object(
		'description', 'Review learned or uploaded Schema Profiles for selected operations, investigate conformance, and explicitly enforce the appropriate detection with a scoped Custom Rule. A learned profile is not a complete request allowlist.',
		'prerequisites', 'Customers with API Security have Schema Profiles access; invited Enterprise customers without it can request closed-beta access. Schema Profile is the only current Application Profile type. Confirm field/action access; request Custom Rule Log requires Enterprise.',
		'expressions_configuration_details', 'Select Learn profile for the chosen operation; discovery and manual operation creation do not start learning automatically. Review Profile Analysis and representative valid/invalid clients before enforcing this POST/host/path example. Learned profiles use cf.schema_validation.learned.violated; uploaded OpenAPI profiles use cf.schema_validation.uploaded.violated. Export a reviewed learned schema and upload it if a fixed contract is required. Recheck after releases and relearning; preserve a rollback configuration.'
	)),
	(104, json_object(
		'prerequisites', 'cf.appsec.request.failed_detections is available on all plans in zone/account custom and rate limiting rules, and zone Request Header Transform Rules. Detectors and rule features retain separate entitlements. Request custom/rate-limiting Log requires Enterprise.',
		'expressions_configuration_details', 'Request WAF custom rule, http_request_firewall_custom: this example matches reported credential-check or attack-score failures on POST /login, not confirmed attacks. Observe len(cf.appsec.request.failed_detections) gt 0, then choose an endpoint-specific failure policy with an availability budget, alerts and rollback. Do not automatically block every detector failure sitewide.',
		'notes', '[] means no supported detection failures were reported, not that every detector ran or all bytes were inspected. IDs are deduplicated and unordered. Supported IDs are waf_content_scan, waf_score, waf_signature, waf_credential_check, llm_prompt_pii, llm_prompt_injection, llm_prompt_custom_topic and llm_prompt_unsafe_topic. The field neither enables detectors nor changes their behavior. To pass failures to the origin, SET a dedicated header to join(cf.appsec.request.failed_detections, ",") in a Request Header Transform Rule; overwrite caller input and restrict direct origin access before trusting it. A forwarded string is not authenticated by itself.'
	)),
	(105, json_object(
		'prerequisites', 'Enterprise plan with paid API Shield add-on, configured header/cookie token source and verification keys, and access to the JWT result fields. HS256, HS384 and HS512 are supported, but prefer asymmetric public-key algorithms for new deployments so validators cannot mint tokens.',
		'expression', '(http.host eq "api.example.com" and starts_with(http.request.uri.path, "/v1/") and http.request.method ne "OPTIONS" and not any(cf.api_gateway.tokens.valid[*] eq "<TOKEN_CONFIGURATION_ID>"))',
		'expressions_configuration_details', 'Request WAF custom rule, http_request_firewall_custom, action Block after plan-appropriate observation. Replace the token configuration ID and scope intentional public/token-issuance exceptions narrowly. This matches missing AND invalid tokens. Handle browser OPTIONS preflight separately with restrictive CORS; excluding preflight here does not authorize business operations. WAF Custom Rules act on true; legacy API JWT validation rules act on false. Do not copy policy polarity between them.',
		'notes', 'For HMAC, use kty oct, explicit alg and kid, and k containing unpadded Base64url of a strong random secret: at least 32 decoded bytes for HS256, 48 for HS384, 64 for HS512. Anyone holding it can mint tokens; restrict sharing, keep it out of code/logs, and rotate using distinct kid values and a bounded overlap. Cloudflare does not store it in plaintext or return it in API responses. Token configurations do not automatically refresh JWKS URLs; manage updates and test old/new/unknown keys. API Shield checks exp/nbf when present with 60-second clock tolerance; that does not require those claims. Explicitly require the application token profile, expected issuer, audience, expiry and object/action authorization at the origin or additional supported controls. Test missing, tampered, expired, wrong-audience/issuer and wrong-algorithm tokens. Signature validity alone is not authorization. See https://developers.cloudflare.com/api-shield/security/jwt-validation/api/#credentials and RFC 8725.'
	)),
	(108, json_object(
		'prerequisites', 'Response firewall default protections are enabled on every plan. Confirm the current managed protection and scope in the target zone; default coverage is not a promise to detect every exploit.',
		'expressions_configuration_details', 'Review the response firewall under Security rules and retain default protections when adding custom rules. In http_response_firewall_custom, execute runs the default protections and uses one of the three total rule slots, leaving two for block/log; at most one execute rule is allowed. Validate harmless success, error and disclosure scenarios in staging, correlate rule IDs in Security Events, and preserve request-side protections and a rollback version.',
		'source_reference', 'https://developers.cloudflare.com/waf/response-firewall/',
		'notes', 'Full-transaction detections combine request and response evidence; detection and mitigation remain separate. A match or absence is not proof that every exploit succeeded or failed. Response blocking cannot reverse database writes, outbound calls or other origin-side effects; fix the vulnerability and retain request-side prevention. Response signature metadata in the launch blog is not used here as an unverified field contract. See https://blog.cloudflare.com/full-transaction-waf/.'
	)),
	(109, json_object(
		'description', 'Use scoped response custom rules to observe risky responses and, after confirming the disclosure condition, contain them while fixing the origin. A server error alone is not proof of a leak.',
		'prerequisites', 'Every plan includes three response custom rules per zone in http_response_firewall_custom, counting disabled rules and the optional single execute rule for default protections. Supported actions are block, log and execute. Request-field entitlements still apply.',
		'expression', '(http.host eq "api.example.com" and starts_with(http.request.uri.path, "/api/") and http.response.code eq 500)',
		'expressions_configuration_details', 'RESPONSE custom rule, http_response_firewall_custom, initial action Log (available on all plans in this phase). This example inventories API 500 responses; it is not an instruction to block all server errors. Review expected failures and client behavior, then use a separately approved, precise condition for Block. Keep default protections/execute and account for the shared three-slot allowance. Test API response contracts, rollback and Security Events by rule ID.',
		'source_reference', 'https://developers.cloudflare.com/waf/response-firewall/',
		'notes', 'Use starts_with(field, prefix), not infix starts_with. Supported response fields include http.response.code, http.response.content_type.media_type, headers, header names/values and set_cookies with documented raw variants. Matching http.response.body.raw is unsupported. Response Log availability does not change request-phase Log entitlements. Never trust a caller-supplied internal-user header as identity. A Block can replace the application response and break API clients; blocking does not undo origin-side effects. Keep request authorization and remediation at the origin.'
	)),
	(111, json_object(
		'expression', '(http.host eq "api.example.com" and http.request.method eq "POST" and http.request.uri.path eq "/v1/orders" and any(cf.waf.signature.request.refs[*] eq "<REVIEWED_MANAGED_RULE_ID>"))',
		'expressions_configuration_details', 'Request WAF custom rule, http_request_firewall_custom. Replace the placeholder with the reviewed public Managed Rule ID (signature Ref), inspect historical Attack Analysis and legitimate clients, then observe with Enterprise Log where entitled before a scoped Block. Other documented array matches are any(cf.waf.signature.request.categories[*] eq "sqli") and any(cf.waf.signature.request.confidence[*] eq "high"); do not assume separate any() matches identify the same signature.',
		'notes', 'Early Access is not universal availability. Request fields are categories, confidence and refs (plural); up to 10 Refs are reported. Detection uses Managed Rules signatures but does not inherit their deployment, overrides or actions; retain Managed Rules as the baseline. Log is non-terminating and permits comparison with managed blocks; a terminating Custom Rule prevents later Managed Rules evaluation. Signature presence/absence is not proof of exploit outcome or complete inspection. Investigate waf_signature failures separately and preserve narrow exceptions/rollback. Do not transpose request field names into undocumented response fields or use browser challenges for APIs.'
	))
)
UPDATE BestPractices AS bp
SET description = CASE WHEN json_type(c.patch, '$.description') IS NULL THEN bp.description ELSE json_extract(c.patch, '$.description') END,
	prerequisites = CASE WHEN json_type(c.patch, '$.prerequisites') IS NULL THEN bp.prerequisites ELSE json_extract(c.patch, '$.prerequisites') END,
	expression = CASE WHEN json_type(c.patch, '$.expression') IS NULL THEN bp.expression ELSE json_extract(c.patch, '$.expression') END,
	expressions_configuration_details = CASE WHEN json_type(c.patch, '$.expressions_configuration_details') IS NULL THEN bp.expressions_configuration_details ELSE json_extract(c.patch, '$.expressions_configuration_details') END,
	source_reference = CASE WHEN json_type(c.patch, '$.source_reference') IS NULL THEN bp.source_reference ELSE json_extract(c.patch, '$.source_reference') END,
	notes = CASE WHEN json_type(c.patch, '$.notes') IS NULL THEN bp.notes ELSE json_extract(c.patch, '$.notes') END,
	updated_at = CURRENT_TIMESTAMP
FROM corrections AS c
WHERE bp.practice_id = c.practice_id
	AND EXISTS (
		SELECT 1 FROM json_each(c.patch) AS item
		WHERE item.value IS NOT CASE item.key
			WHEN 'description' THEN bp.description WHEN 'prerequisites' THEN bp.prerequisites
			WHEN 'expression' THEN bp.expression WHEN 'expressions_configuration_details' THEN bp.expressions_configuration_details
			WHEN 'source_reference' THEN bp.source_reference WHEN 'notes' THEN bp.notes
		END
	);

WITH additions(title, description, category, feature, level, impact, difficulty, prerequisites, expression, guidance, source, notes) AS (VALUES
	('Test Object Authorization with the API Vulnerability Scanner',
	 'Use authorized, stateful BOLA testing to verify that one authenticated user cannot read or mutate another user''s objects. Prioritize fixing object-level authorization in the application.',
	 'API Security', 'API Shield', 'Recommended', 'High', 'Complex',
	 'Open Beta; Enterprise plan with paid API Shield add-on, a target zone, OpenAPI schema with response schemas, distinct owner/attacker test credentials, and explicit authorization for active scanning. The documented workflow is API-based; do not assume dashboard or other scan-type support.',
	 NULL,
	 'Start in an isolated, representative test environment with synthetic data and limited test accounts. Approve methods, endpoints, external side effects, request/load budget and cleanup before scanning: real requests can create, modify and DELETE objects. Configure the target environment, credential sets and scan_type bola through the API. Scope the API token to Account API Gateway Edit for the target account. Review completed reports and assertion/transport errors, reproduce findings safely, fix authorization, and rerun regression tests before approved CI integration.',
	 'https://developers.cloudflare.com/api-shield/security/vulnerability-scanner/',
	 'A blocked request, authentication failure, timeout, incomplete scan or clean report does not prove BOLA is absent. Test across users and tenant boundaries with controlled positive/negative cases; the origin must authorize every object/action. Keep credentials and reports private, revoke test access and clean up data. This is active DAST, not passive discovery, a WAF rule, automatic remediation or a complete penetration test. Never run an unapproved production scan.'),
	('Authenticate Private Storage Reads with Scoped SigV4 Signing',
	 'Use Request Header Transform Rules and Cloud Connector to authenticate narrowly defined reads from private S3 or GCS storage, while separately authorizing visitors and controlling caching.',
	 'Origin Protection', 'Rules', 'Situational', 'High', 'Complex',
	 'Pro, Business or Enterprise for HMAC/SigV4 and sha256 functions; format_date is available on all plans in rewrite expressions, not filters. Private bucket, object-read-only credentials, proxied hostname, Full (strict) TLS and matching Cloud Connector routing. Begin with a harmless /test.txt object.',
	 '(http.host eq "storage.example.com" and http.request.method in {"GET" "HEAD"} and http.request.uri.path eq "/test.txt" and http.request.uri.query eq "" and not http.request.headers.truncated and not any(http.request.headers.names[*] wildcard "x-amz-*") and not any(http.request.headers.names[*] wildcard "x-goog-*") and not any(http.request.headers.names[*] wildcard "authorization"))',
	 'This is the companion FILTER for a Request Header Transform Rule (http_request_late_transform, action rewrite), not a WAF Block rule or full signing expression. Use the complete provider-specific Authorization expression in the source, setting date, empty-body hash and Authorization together. Generate UTC dates with format_date(http.request.timestamp.sec, "%Y%m%dT%H%M%SZ") in each header expression. sign_sigv4_hmac_sha256 takes the complete string to sign, secret, timestamp, region, service, prefix and terminator; it returns lowercase hexadecimal already. Use encode_hex(sha256(...)) for the canonical-request hash, not to double-encode the signer output.',
	 'https://developers.cloudflare.com/rules/transform/examples/sign-private-storage-requests/',
	 'The example supports only bodyless GET/HEAD for one fixed path, empty query and controlled headers; the filter does NOT enforce an empty body or block unmatched requests. Implement separate rejection/body controls before broadening it. Canonicalize every allowed method/path/query/header and sign the exact origin Host that Cloud Connector sets later; do not sign the visitor hostname. Same-phase headers are immutable: do not read a date just set by another expression. Secrets in rule configuration are readable by configuration readers; restrict access, use least privilege and rotate. Temporary AWS credentials need a signed session token and an expiry/refresh procedure; the signer does not refresh credentials. Keep buckets non-public. Origin authentication is NOT visitor authorization, and visitor Authorization is excluded by this example. Bypass cache for success and wrong-secret/direct-unsigned-origin failure tests; review visitor authorization and cache isolation before enabling hits. Use provider-required HMAC-SHA256, not an unkeyed hash or a new MD5/SHA-1 authentication design.'),
	('Secure Logpush Delivery Through Dedicated Egress',
	 'When a log collector requires fixed source IPs, route Logpush through a dedicated proxied zone with a provisioned CDN egress pool and independent machine authentication.',
	 'Logging & Monitoring', 'Logpush', 'Situational', 'High', 'Complex',
	 'Smart Shield Advanced with Dedicated CDN Egress IPs (formerly Aegis), provisioned with the account team, plus Logpush and a compatible destination. Pools are zone-scoped, not account-scoped. Prefer a separate proxy zone to avoid changing unrelated production origin egress.',
	 '(http.host eq "logs.example.com" and (len(http.request.headers["x-logpush-secret"]) ne 1 or not any(http.request.headers["x-logpush-secret"][*] eq "<RANDOM_256_BIT_SECRET>")))',
	 'Request WAF custom rule, http_request_firewall_custom, action Block: reject absent, incorrect or duplicate secret headers on the proxy host. Generate a strong random 256-bit secret outside source control; pass it through the Logpush destination header_ parameter (for example header_X-Logpush-Secret) using protected configuration. Set up the proxy DNS/routing and TLS, provision/enable the correct egress pool, and allowlist that pool at the collector. Independently authenticate delivery at the collector, restrict expected method/path, bypass caching, and reject direct origin bypass. Test successful end-to-end ingestion, missing/wrong credentials, rotation and the actual source IPs seen by the collector.',
	 'https://developers.cloudflare.com/logs/logpush/logpush-job/enable-destinations/egress-ip/',
	 'Dedicated IPs identify an egress path, not the authorized Logpush job. Cloudflare ASN filtering alone also admits other customers and must not replace authentication. Protect the public proxy endpoint and sensitive destination URLs/configuration; never expose header_ secrets in telemetry or repositories. Do not add broad WAF skips or interactive challenges to make machine delivery work. Monitor delivery lag, failures and retries, rehearse credential/pool changes and retain a rollback path. Verify the actual denial and absence of ingestion; do not require a particular branded error code. Fixed egress and TLS do not by themselves provide exactly-once delivery or tamper-proof retention.')
)
INSERT INTO BestPractices (
	title, description, domain, category_id, feature_id, recommendation_level, impact_level, difficulty_level,
	prerequisites, expression, expressions_configuration_details, source_reference, notes
)
SELECT a.title, a.description, 'Security', c.category_id, f.feature_id, a.level, a.impact, a.difficulty,
	a.prerequisites, a.expression, a.guidance, a.source, a.notes
FROM additions a
JOIN Categories c ON c.name = a.category
JOIN CloudflareFeatures f ON f.name = a.feature
WHERE NOT EXISTS (SELECT 1 FROM BestPractices bp WHERE bp.title = a.title);
