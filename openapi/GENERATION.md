# Generated OpenAPI client

Generated from `cloudflare/api-schemas@2d6eb9c44cd38fa8fdd30a453b7db8581b97708e` (2026-12-21T12:30:30Z), file `openapi.json`, SHA-256 `454ad1fcfa9a3deaabbd7c62c573adfd55b0e9502a00bf8f4119217108de86d8`.

| | Count |
|---|---|
| Paths | 2602 |
| Operations | 4159 |
| GET | 2029 |
| POST | 893 |
| PUT | 413 |
| PATCH | 288 |
| DELETE | 536 |
| Schemas | 7277 |
| Generated C# files | 28068 |

Every operation listed in the schema is reachable through `ICloudflareClient.OpenApi`. Coverage by the curated clients: [COVERAGE.md](COVERAGE.md).

## Normalization

Rules are described in [normalization.md](normalization.md).

| Rule | Applied |
|---|---|
| P1 indexer-renamed | 1 |
| R1 enum-with-empty-value | 11 |
| R10 overridden-property-default-dropped | 71 |
| R2 untyped-object | 50 |
| R3a single-ref-allOf-unwrapped | 1027 |
| R3b non-inheritable-base-dropped | 19 |
| R4 primitive-allOf-collapsed | 94 |
| R5 nested-union-flattened | 24 |
| R6 untyped-object-union | 393 |
| R7 untyped-union-member | 27 |
| R8 wildcard-path-segment | 4 |
| R9 reference-alias-removed | 127 |

## Operations per area

| Area | Operations |
|---|---|
| `/accounts/{id}/cloudforce-one` | 305 |
| `/radar` | 289 |
| `/accounts/{id}/access` | 144 |
| `/accounts/{id}/magic` | 144 |
| `/accounts/{id}/workers` | 140 |
| `/{account_or_zone}` | 137 |
| `/accounts/{id}/dlp` | 108 |
| `/accounts/{id}/ai-gateway` | 88 |
| `/accounts/{id}/devices` | 76 |
| `/accounts/{id}/email-security` | 75 |
| `/accounts/{id}/realtime` | 74 |
| `/accounts/{id}/gateway` | 63 |
| `/zones/{id}/settings` | 58 |
| `/accounts/{id}/cws` | 54 |
| `/accounts/{id}/ai-search` | 49 |
| `/accounts/{id}/stream` | 49 |
| `/accounts/{id}/media` | 45 |
| `/accounts/{id}/data-security` | 44 |
| `/zones/{id}/access` | 44 |
| `/zones/{id}/api_gateway` | 44 |
| `/accounts/{id}/addressing` | 41 |
| `/accounts/{id}/builds` | 40 |
| `/zones/{id}/firewall` | 40 |
| `/accounts/{id}/brand-protection` | 39 |
| `/accounts/{id}/r2` | 39 |
| `/accounts/{id}/images` | 37 |
| `/accounts/{id}/load_balancers` | 36 |
| `/accounts/{id}/intel` | 35 |
| `/accounts/{id}/browser-rendering` | 34 |
| `/accounts/{id}/browser-run` | 34 |
| `/accounts/{id}/dex` | 34 |
| `/zones/{id}/email` | 30 |
| `/accounts/{id}/workflows` | 27 |
| `/accounts/{id}/alerting` | 25 |
| `/accounts/{id}/ai` | 24 |
| `/accounts/{id}/vectorize` | 24 |
| `/accounts/{id}/pages` | 23 |
| `/accounts/{id}/queues` | 23 |
| `/zones/{id}/cache` | 23 |
| `/zones/{id}/waiting_rooms` | 23 |
| `/accounts/{id}/artifacts` | 22 |
| `/accounts/{id}/vuln_scanner` | 22 |
| `/accounts/{id}/pipelines` | 21 |
| `/accounts/{id}/zerotrust` | 21 |
| `/accounts/{id}/logpush` | 20 |
| `/accounts/{id}/shares` | 20 |
| `/accounts/{id}/containers` | 19 |
| `/accounts/{id}/billing` | 18 |
| `/accounts/{id}/d1` | 18 |
| `/accounts/{id}/email` | 18 |
| `/accounts/{id}/security-center` | 18 |
| `/accounts/{id}/flagship` | 17 |
| `/accounts/{id}/iam` | 17 |
| `/accounts/{id}/registrar` | 17 |
| `/accounts/{id}/scim` | 17 |
| `/accounts/{id}/basin-catalog` | 16 |
| `/accounts/{id}/cni` | 16 |
| `/accounts/{id}/logs` | 16 |
| `/accounts/{id}/mnm` | 16 |
| `/accounts/{id}/pay-per-use` | 16 |
| `/accounts/{id}/r2-catalog` | 16 |
| `/accounts/{id}/rulesets` | 16 |
| `/accounts/{id}/warp_connector` | 16 |
| `/accounts/{id}/zt_risk_scoring` | 16 |
| `/zones/{id}/rulesets` | 16 |
| `/accounts/{id}/one` | 15 |
| `/accounts/{id}/secondary_dns` | 15 |
| `/zones/{id}/schema_validation` | 15 |
| `/zones/{id}/security-center` | 15 |
| `/zones/{id}/token_validation` | 15 |
| `/accounts/{id}/agent-memory` | 14 |
| `/accounts/{id}/registrar-sandbox` | 14 |
| `/accounts/{id}/storage` | 14 |
| `/accounts/{id}/teamnet` | 14 |
| `/accounts/{id}/urlscanner` | 14 |
| `/zones/{id}/dns_records` | 14 |
| `/zones/{id}/logpush` | 14 |
| `/accounts/{id}/cfd_tunnel` | 13 |
| `/accounts/{id}/pay-per-crawl` | 13 |
| `/accounts/{id}/rum` | 13 |
| `/organizations/{id}/policies` | 13 |
| `/zones/{id}/logs` | 13 |
| `/zones/{id}/origin_tls_client_auth` | 13 |
| `/zones/{id}/page_shield` | 13 |
| `/zones/{id}/secondary_dns` | 13 |
| `/accounts/{id}/dns_settings` | 12 |
| `/accounts/{id}/secrets_store` | 12 |
| `/accounts/{id}/slurper` | 12 |
| `/user` | 12 |
| `/zones/{id}/ssl` | 12 |
| `/zones/{id}/web3` | 12 |
| `/accounts/{id}/calls` | 11 |
| `/accounts/{id}/observability` | 11 |
| `/accounts/{id}/rules` | 11 |
| `/zones/{id}/custom_hostnames` | 11 |
| `/accounts/{id}/abuse-reports` | 10 |
| `/user/{id}/pools` | 10 |
| `/zones/{id}/smart_shield` | 10 |
| `/zones/{id}/speed_api` | 10 |
| `/accounts/{id}/analytics` | 9 |
| `/accounts/{id}/custom_pages` | 9 |
| `/accounts/{id}/dns_firewall` | 9 |
| `/accounts/{id}/hyperdrive` | 9 |
| `/accounts/{id}/infrastructure` | 9 |
| `/accounts/{id}/managed-defense` | 9 |
| `/accounts/{id}/pcaps` | 9 |
| `/accounts/{id}/resource-library` | 9 |
| `/accounts/{id}/subscriptions` | 9 |
| `/zones/{id}/custom_pages` | 9 |
| `/zones/{id}/environments` | 9 |
| `/zones/{id}/healthchecks` | 9 |
| `/zones/{id}/spectrum` | 9 |
| `/accounts/{id}/browser-extension` | 8 |
| `/accounts/{id}/firewall` | 8 |
| `/accounts/{id}/moq` | 8 |
| `/accounts/{id}/tags` | 8 |
| `/accounts/{id}/tokens` | 8 |
| `/subscriptions` | 8 |
| `/user/{id}/monitors` | 8 |
| `/zones/{id}/content-upload-scan` | 8 |
| `/zones/{id}/monetization` | 8 |
| `/zones/{id}/snippets` | 8 |
| `/accounts/{id}/autorag` | 7 |
| `/accounts/{id}/dls` | 7 |
| `/accounts/{id}/oauth_clients` | 7 |
| `/cws` | 7 |
| `/zones/{id}/filters` | 7 |
| `/zones/{id}/leaked-credential-checks` | 7 |
| `/zones/{id}/origin` | 7 |
| `/zones/{id}/pagerules` | 7 |
| `/accounts/{id}/challenges` | 6 |
| `/accounts/{id}/diagnostics` | 6 |
| `/accounts/{id}/k2` | 6 |
| `/accounts/{id}/payment-methods` | 6 |
| `/accounts/{id}/reporting` | 6 |
| `/accounts/{id}/settings` | 6 |
| `/accounts/{id}/sso_connectors` | 6 |
| `/zones/{id}/acm` | 6 |
| `/zones/{id}/custom_certificates` | 6 |
| `/zones/{id}/load_balancers` | 6 |
| `/zones/{id}/observability` | 6 |
| `/accounts` | 5 |
| `/accounts/{id}/browser-isolation` | 5 |
| `/accounts/{id}/browser` | 5 |
| `/accounts/{id}/connectivity` | 5 |
| `/accounts/{id}/event_subscriptions` | 5 |
| `/accounts/{id}/members` | 5 |
| `/accounts/{id}/mtls_certificates` | 5 |
| `/accounts/{id}/warp` | 5 |
| `/ai` | 5 |
| `/organizations` | 5 |
| `/organizations/{id}/members` | 5 |
| `/user/{id}/access_rules` | 5 |
| `/zones` | 5 |
| `/zones/{id}/addressing` | 5 |
| `/zones/{id}/client_certificates` | 5 |
| `/zones/{id}/keyless_certificates` | 5 |
| `/zones/{id}/rate_limits` | 5 |
| `/zones/{id}/workers` | 5 |
| `/accounts/{id}/botnet_feed` | 4 |
| `/accounts/{id}/custom_csrs` | 4 |
| `/accounts/{id}/event_notifications` | 4 |
| `/accounts/{id}/triggers` | 4 |
| `/certificates` | 4 |
| `/memberships` | 4 |
| `/pages` | 4 |
| `/tenants` | 4 |
| `/user/{id}/{token_id}` | 4 |
| `/zones/{id}/ai-security` | 4 |
| `/zones/{id}/analytics` | 4 |
| `/zones/{id}/argo` | 4 |
| `/zones/{id}/bot_management` | 4 |
| `/zones/{id}/custom_csrs` | 4 |
| `/zones/{id}/dnssec` | 4 |
| `/zones/{id}/hold` | 4 |
| `/zones/{id}/hostnames` | 4 |
| `/zones/{id}/intel` | 4 |
| `/zones/{id}/pay-per-crawl` | 4 |
| `/zones/{id}/subscription` | 4 |
| `/accounts/{id}/billable` | 3 |
| `/accounts/{id}/custom_ns` | 3 |
| `/accounts/{id}/field_extractors` | 3 |
| `/accounts/{id}/networkquality` | 3 |
| `/analytics` | 3 |
| `/user/{id}/{identifier}` | 3 |
| `/zones/{id}/managed_headers` | 3 |
| `/zones/{id}/session_identifier` | 3 |
| `/zones/{id}/subscriptions` | 3 |
| `/zones/{id}/tags` | 3 |
| `/zones/{id}/url_normalization` | 3 |
| `/accounts/{id}/analytics_engine` | 2 |
| `/accounts/{id}/billable-usage` | 2 |
| `/accounts/{id}/monetization` | 2 |
| `/accounts/{id}/profile` | 2 |
| `/accounts/{id}/roles` | 2 |
| `/billing` | 2 |
| `/dns` | 2 |
| `/feedback` | 2 |
| `/organizations/{id}/logs` | 2 |
| `/organizations/{id}/profile` | 2 |
| `/user/{id}/{invite_id}` | 2 |
| `/user/{id}/{organization_id}` | 2 |
| `/zones/{id}/ai-audit` | 2 |
| `/zones/{id}/available_plans` | 2 |
| `/zones/{id}/certificate_authorities` | 2 |
| `/zones/{id}/cloud_connector` | 2 |
| `/zones/{id}/ct` | 2 |
| `/zones/{id}/custom_ns` | 2 |
| `/zones/{id}/devices` | 2 |
| `/zones/{id}/dns_analytics` | 2 |
| `/zones/{id}/dns_settings` | 2 |
| `/zones/{id}/fraud_detection` | 2 |
| `/zones/{id}/images` | 2 |
| `/zones/{id}/precursor` | 2 |
| `/zones/{id}/purge_cache` | 2 |
| `/accounts/{id}/argo` | 1 |
| `/accounts/{id}/audit_logs` | 1 |
| `/accounts/{id}/bulk` | 1 |
| `/accounts/{id}/client-secret` | 1 |
| `/accounts/{id}/dns_records` | 1 |
| `/accounts/{id}/entitlements` | 1 |
| `/accounts/{id}/invoices` | 1 |
| `/accounts/{id}/move` | 1 |
| `/accounts/{id}/organizations` | 1 |
| `/accounts/{id}/pay-invoice` | 1 |
| `/accounts/{id}/receipts` | 1 |
| `/accounts/{id}/request-tracer` | 1 |
| `/accounts/{id}/tunnels` | 1 |
| `/accounts/{id}/waiting_rooms` | 1 |
| `/accounts/{id}/wallets` | 1 |
| `/internal` | 1 |
| `/ips` | 1 |
| `/live` | 1 |
| `/oauth` | 1 |
| `/organizations/{id}/accounts` | 1 |
| `/organizations/{id}/billable` | 1 |
| `/organizations/{id}/invites` | 1 |
| `/organizations/{id}/members:batchCreate` | 1 |
| `/organizations/{id}/shares` | 1 |
| `/produce` | 1 |
| `/ready` | 1 |
| `/signed-url` | 1 |
| `/user/{id}/dashboard` | 1 |
| `/user/{id}/count_zones_enabled` | 1 |
| `/user/{id}/history` | 1 |
| `/user/{id}/profile` | 1 |
| `/user/{id}/preview` | 1 |
| `/user/{id}/regions` | 1 |
| `/user/{id}/events` | 1 |
| `/user/{id}/{membership_id}` | 1 |
| `/user/{id}/zones` | 1 |
| `/user/{id}/permission_groups` | 1 |
| `/user/{id}/verify` | 1 |
| `/versions` | 1 |
| `/workers` | 1 |
| `/zones/{id}/activation_check` | 1 |
| `/zones/{id}/available_rate_plans` | 1 |
| `/zones/{id}/dcv_delegation` | 1 |
| `/zones/{id}/entitlements` | 1 |
| `/zones/{id}/invalidate_cache` | 1 |
| `/zones/{id}/media` | 1 |
| `/zones/{id}/rate_limit_analytics` | 1 |
| `/zones/{id}/stream` | 1 |
