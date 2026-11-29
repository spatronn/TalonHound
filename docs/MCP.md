# TalonHound MCP Server

TalonHound exposes a [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server so AI clients (Cursor, Claude Desktop, custom agents, and similar tools) can look up and import indicators of compromise (IOCs) against your live TalonHound inventory.

This guide matches the **v0.1** MCP implementation shipped with TalonHound `0.1.1-beta.4` and later.

## What MCP integration is

MCP is a standard way for AI assistants to call structured **tools** on a remote server. TalonHound’s MCP server is not a separate product or second backend: it is an authenticated HTTP endpoint on the same application process that already serves the GUI and REST API.

Through MCP, a client can:

- Look up whether an observable already exists
- Search and page through IOC inventory
- Read analyst context (and stored enrichment when permitted)
- Bulk-check extracted IOCs from a threat report
- List selectable IOC Sources
- Import missing IOCs into an **existing** IOC Source (with optional dry-run)
- Check which threat reports are already in the Threat Library before recommending imports: list the report catalog by import/publication window, publisher and status (`threat_library_list_reports`) and batch-check report source URLs against the import identity (`threat_library_check_report_urls`)
- Import a threat report into the Threat Library by URL (`threat_library_import_url`, the Import Intelligence → URL operation) and poll its processing state
- After ingestion completes: read the review surface (`threat_library_get_review` / `threat_library_get_workflow_status`), apply explicit candidate review decisions (`threat_library_review_iocs`), run Create IOCs (`threat_library_create_iocs`), finalize the report (`threat_library_finalize_report`), and approve/dismiss linked IOC Sources (`threat_library_review_ioc_source`) — the same application services as the UI

There are **no** MCP tools to delete IOCs, manage feeds or administer users. External enrichment, report import and Threat Library review mutations run only through the explicit action tools described below. Extracted candidates are **never** auto-approved.

## Architecture

```text
┌─────────────────────┐
│  MCP client         │
│  (Cursor / agent)   │
└─────────┬───────────┘
          │ HTTPS + Bearer th_mcp_…
          │ Streamable HTTP POST /mcp
          ▼
┌─────────────────────────────────────────┐
│  TalonHound backend (same process)      │
│  ┌─────────────┐    ┌────────────────┐  │
│  │ /mcp routes │───▶│ MCP tools      │  │
│  │ auth + RL   │    │ (mcpTools)     │  │
│  └─────────────┘    └───────┬────────┘  │
│                             │           │
│         ┌───────────────────▼────────┐  │
│         │ Shared domain services     │  │
│         │ · IOC normalize / search   │  │
│         │ · manual IOC create        │  │
│         │ · IOC Source lifecycle     │  │
│         │ · audit logging            │  │
│         │ · PostgreSQL               │  │
│         └────────────────────────────┘  │
└─────────────────────────────────────────┘
```

Key points:

- MCP reuses the same PostgreSQL schema, IOC normalization, manual create path, and audit pipeline as the GUI/API.
- Effective rights are never higher than the **owner user** attached to the MCP API key.
- Disable the whole surface with `MCP_ENABLED=false` (default is enabled).

## Transport

| Item | Value |
|------|--------|
| Endpoint | `https://<host>/mcp` |
| Protocol | MCP **Streamable HTTP** (stateless; JSON responses enabled) |
| Auth | `Authorization: Bearer <mcp_api_key>` |
| Health probe | `GET /mcp/health` (same Bearer auth; returns limits) |

Session IDs are not used; each request authenticates independently.

## Authentication

MCP credentials are API keys stored in `published_feed_access_keys`, using dedicated access profiles:

| Profile id | Label | Key prefix | Typical use |
|------------|--------|------------|-------------|
| `mcp_read` | MCP Read | `th_mcp_` | Lookup / search / context / bulk / list sources |
| `mcp_analyst` | MCP Analyst | `th_mcp_` | Trusted AI analyst agent: same reads **plus** `import_iocs`, enrichment (`enrich_ioc` / `bulk_enrich_iocs`), tags (`add_ioc_tags` / `remove_ioc_tags`), Threat Library URL import (`threat_library_import_url`) and Threat Library review write (`threat_library_review_iocs` / `create_iocs` / `finalize_report` / `review_ioc_source`) |

All MCP profiles **require an owner user**. The owner’s TalonHound role is loaded on every request.

**Effective permission = token scopes ∩ owner RBAC ∩ tool policy.**

Examples:

- An `mcp_analyst` key owned by a **readonly** user can read (if the role allows MCP read) but **cannot** import — create is denied by RBAC even when `mcp:ioc:create` is on the token.
- An `mcp_read` key never gets import, regardless of owner role.
- An `mcp_analyst` key owned by an **analyst/admin** can trigger enrichment (it carries `mcp:enrichment:write`). The tools check that granular scope — never the profile name — so `mcp:ioc:create` or `mcp:enrichment:read` alone never imply it, and a readonly owner is denied by RBAC.
- An `mcp_analyst` key owned by an **analyst/admin** can add/remove analyst tags (it carries `mcp:tags:write`); a readonly owner is denied by RBAC, exactly as the IOC Details tag controls are.
- "MCP Analyst" means everything a TalonHound **analyst** may do through MCP — never admin: admin-only provider rules (e.g. forced IPinfo / AbuseIPDB / RDAP refresh) stay admin-only, and there are no user, API-key, provider-credential or settings tools.
- A non-MCP API key without MCP scopes is rejected at `/mcp`.

Create keys in the TalonHound UI under API key management (same place as published-feed / IOC API keys), choosing **MCP Read** or **MCP Analyst** and selecting the owner user. The plaintext key is shown **once** at creation.

## Scopes

| Scope | Grants |
|-------|--------|
| `mcp:ioc:read` | `lookup_ioc`, `search_iocs`, `get_ioc_context`, `bulk_lookup_iocs`, `get_threat_report`, `get_intelligence_summary`, `list_tags`, `list_malware_families`, `list_iocs_by_malware_family` |
| `mcp:ioc:create` | `import_iocs` (also needs owner analyst/admin) |
| `mcp:enrichment:read` | Include stored enrichment rows in `get_ioc_context`; `list_enrichment_providers`, `get_enrichment_job` |
| `mcp:enrichment:write` | `enrich_ioc`, `bulk_enrich_iocs` — triggers external, possibly paid providers (also needs `mcp:ioc:read` and an analyst/admin owner) |
| `mcp:sources:read` | `list_ioc_sources` |
| `mcp:tags:write` | `add_ioc_tags`, `remove_ioc_tags` — analyst (`manual`) tags only (also needs `mcp:ioc:read` and an analyst/admin owner) |
| `mcp:threat_library:import` | `threat_library_import_url` — Threat Library Import Intelligence → URL (also needs `mcp:ioc:read` and an analyst/admin owner, the same roles as the UI import) |
| `mcp:threat_library:write` | Post-import review mutations: `threat_library_review_iocs`, `threat_library_create_iocs`, `threat_library_finalize_report`, `threat_library_review_ioc_source` (also needs `mcp:ioc:read` and analyst/admin owner) |
| `mcp:published_feeds:read` | `list_published_feeds`, `get_published_feed`, `preview_published_feed`, `get_published_feed_membership` |
| `mcp:published_feeds:write` | `create_published_feed`, `update_published_feed`, `regenerate_published_feed` (also needs an **ADMIN** owner; never returns access keys) |

`get_threat_library_import_status` needs only `mcp:ioc:read`.

Profile presets:

- **mcp_read:** `mcp:ioc:read`, `mcp:sources:read`, `mcp:enrichment:read`, `mcp:published_feeds:read`
- **mcp_analyst:** `mcp:ioc:read`, `mcp:ioc:create`, `mcp:sources:read`, `mcp:enrichment:read`, `mcp:enrichment:write`, `mcp:tags:write`, `mcp:threat_library:import`, `mcp:threat_library:write`, `mcp:published_feeds:read`, `mcp:published_feeds:write`

**Existing keys:** scopes are stored on each key at creation. Migration `039_mcp_analyst_enrichment_scope.sql` added `mcp:enrichment:write` (and `mcp:enrichment:read` where missing) to every non-deleted `mcp_analyst` key, so existing MCP Analyst keys gain enrichment without being recreated. Migration `040_mcp_tags_write_scope.sql` likewise added `mcp:tags:write`, `046_mcp_threat_library_import_scope.sql` added `mcp:threat_library:import`, `048_mcp_threat_library_write_scope.sql` added `mcp:threat_library:write`, and `055_published_feed_curated_and_mcp_scopes.sql` added `mcp:published_feeds:read` (mcp_read + mcp_analyst) and `mcp:published_feeds:write` (mcp_analyst only). Published Feed write tools still require an **ADMIN** owner. The short-lived **MCP Enrichment** (`mcp_enrichment`) profile is gone; the database still admits that historical `key_type` only because revoked/deleted rows of it exist.

## Tools

| Tool | Required scope(s) | Read-only | Description |
|------|-------------------|-----------|-------------|
| `lookup_ioc` | `mcp:ioc:read` | Yes | Exact lookup of one observable. Type optional (auto-detect + normalize). |
| `search_iocs` | `mcp:ioc:read` | Yes | Search inventory by DSL or plain-text `query` and/or `type` / `classification` / `source` filters (AND-combined); cursor pagination; bounded page size. See [search semantics](#search_iocs-query-semantics). |
| `get_ioc_context` | `mcp:ioc:read` | Yes | Analyst context by value or id. Includes `threat_actors` and `malware_families` (analyst ∪ source-reported with provenance) plus `analyst_threat_actor_ids` / `analyst_malware_family_ids`. Enrichment included only with `mcp:enrichment:read`. Does **not** trigger new enrichment (use `enrich_ioc`). For URL IOCs with an IP-literal host, also returns additive `derived_infrastructure` (extracted host + stored IPinfo / AbuseIPDB / Spamhaus DROP) matching the UI Derived Infrastructure panel — without creating an IOC for that host. Always returns `threat_context` — Threat Library claims for this IOC (role / assessment / confidence, up to 5 IOC-specific `occurrences`, `report.summary`, bounded `report.entities`) and explicit `relationships`; see [Threat Context semantics](#threat-context-semantics). |
| `get_threat_report` | `mcp:ioc:read` | Yes | One persisted Threat Library report by `id` (from `threat_context.claims[].report.id`): metadata + `summary`, `counts` (`all` = full candidate roster, `indicators` = report Indicator membership matching the UI Indicators tab, `context_only`, plus entities/relationships), paged `indicators` roster of **all** candidates in document order (`indicator_limit` default 100, max 500; `indicator_offset`; use `indicators.total` for roster paging), `entities` (≤50), explicit `relationships` (≤100), and report `tags`. Never the report body, artifacts or parser internals; never re-fetches or re-analyzes. |
| `get_intelligence_summary` | `mcp:ioc:read` | Yes | Same Overview metrics as the UI for a bounded window (`preset` 24h/7d/30d/90d, or absolute `start`/`end`). Returns reports, new canonical IOCs, additional-source observations, tag and mention rankings, source contribution, attention, and highlights, plus the metric contract, history limits, and freshness. IOC metrics stay unavailable until facts are built. Never writes, enriches, reprocesses, or finalizes. |
| `bulk_lookup_iocs` | `mcp:ioc:read` | Yes | Batch existence check → `existing` / `missing` / `invalid` (max batch size configurable). |
| `list_ioc_sources` | `mcp:sources:read` | Yes | Active, selectable IOC Sources usable as `import_iocs` targets. |
| `import_iocs` | `mcp:ioc:create` | No | Import into an existing source via the same manual ingestion path as the GUI. Supports `dry_run`. |
| `list_enrichment_providers` | `mcp:enrichment:read` | Yes | Providers from TalonHound's provider registry: id, name, supported observable types, external, enabled / configured / triggerable / available, automation rate. Never exposes keys or config. |
| `enrich_ioc` | `mcp:ioc:read` + `mcp:enrichment:write` | **No — action** | Trigger enrichment for one IOC (`ioc_id` = public UUID or numeric id; `providers` = `"all"` or ids; `force_refresh`; optional `wait_seconds` ≤ 20). Background job; may consume provider quota. See [Explicit enrichment](#explicit-enrichment-action-tools). |
| `bulk_enrich_iocs` | `mcp:ioc:read` + `mcp:enrichment:write` | **No — action** | Same for up to 25 IOCs / 100 provider operations per call. |
| `get_enrichment_job` | `mcp:enrichment:read` | Yes | Job + per-IOC, per-provider status for jobs created by the same owner. |
| `list_tags` | `mcp:ioc:read` (analyst/admin owner) | Yes | Enabled tag catalog — what the IOC Details tag picker offers (`name`, `category`, `description`); optional `query` contains-filter; bounded, `truncated` when more match. |
| `list_malware_families` | `mcp:ioc:read` (analyst/admin owner) | Yes | Active Malware Families catalog (`id`, `name`, `slug`, `aliases`, `description`, `references`). Pre-populated with MITRE ATT&CK Enterprise malware (see [malware-families-seed.md](./malware-families-seed.md)); `references` carries official identities (`source`=`mitre-attack`, `external_id` e.g. `S0367`, `url`). Optional `query` = name/alias contains-filter or exact ATT&CK id, relevance ordered; bounded per call (`limit`), paged with `offset` / `next_offset`; `truncated` when more match, `total_matches` = all matches, `total` = items returned. A catalog entry is a reference entity, not an IOC attribution. Read-only — never creates catalog entries or changes IOC associations. |
| `list_iocs_by_malware_family` | `mcp:ioc:read` (analyst/admin owner) | Yes | Malware Family → IOC discovery. Exactly one of `malware_family_id` (preferred), `malware_family` (exact name / slug / alias / ATT&CK id such as `S0154`; ambiguous names are rejected with candidates, never fuzzy) or `source_label` (raw source-reported label that is not a catalog family; a name that is not in the catalog but exists as a source label returns `source_label_available`). Union of analyst associations and CURRENT source-reported assertions, deduplicated by IOC (type+value). Filters: `scope` all/direct/context/analyst (same as the UI; scopes overlap, a scope filter keeps all of a matching IOC's evidence), legacy `attribution_origin` all/analyst/source and `association` all/pulse_context/direct (ignored when `scope` is set), `lifecycle` current/historical, `observable_type` (ip, ipv6, domain, url, hash, md5, sha1, sha256), `status`. Returns `summary` (`scopes` {all, direct, context, analyst}; all_unique, analyst_unique, source_unique — overlapping — pulse_context_unique, direct_unique, otx_pulses, by_type) and `iocs` (value, type, status, confidence, relationship_scopes, attribution analyst/source_reported/mixed, association_kinds, reported_labels, ≤3 evidence assertions). `limit` ≤ 100, `offset` paging. Pulse context is not proof of a malware sample. Read-only. See [malware-family-ioc-discovery.md](./malware-family-ioc-discovery.md). |
| `add_ioc_tags` | `mcp:ioc:read` + `mcp:tags:write` | **No — action** | Add 1–10 existing, enabled catalog tags to one IOC as analyst (`manual`) tags. All-or-nothing; never creates or re-enables catalog tags. See [Tags](#tags-action-tools). |
| `remove_ioc_tags` | `mcp:ioc:read` + `mcp:tags:write` | **No — action** | Remove analyst tags from one IOC. Source/feed and Threat Library tags are never removed (`not_removable`). |
| `threat_library_import_url` | `mcp:ioc:read` + `mcp:threat_library:import` | **No — action** | Import a public report URL into the Threat Library: the same operation as Import Intelligence → URL → Start Import. Returns `outcome` (`import_started` / `already_exists`), `report_id`, `job_id` and the persisted processing state. See [Threat Library URL import](#threat-library-url-import-action-tool). |
| `threat_library_list_reports` | `mcp:ioc:read` | Yes | Report catalog: filters `imported_from`/`imported_to`, `published_from`/`published_to` (UTC day or ISO timestamp), `publisher`, `import_status`, `review_phase`; `sort` (default `imported_desc`); `limit` ≤ 200; keyset `cursor`. Metadata only. See [Threat Library report catalog](#threat-library-report-catalog-read-only). |
| `threat_library_check_report_urls` | `mcp:ioc:read` | Yes | Up to 100 report source URLs → per URL `exists`, `normalized_url`, `matched_report_id`, `ambiguous`, `import_would_deduplicate`, `finalized`, `requires_*`, `matches[]` (each with `match_basis`), in input order. |
| `get_threat_library_import_status` | `mcp:ioc:read` | Yes | Processing state of one report by `report_id`: `review_phase`, import/analysis status, `failure`, latest job, `ingestion_complete` / `ingestion_failed` / `readable_with_get_threat_report`. |
| `threat_library_get_review` | `mcp:ioc:read` | Yes | Review surface: counts, gates, linked IOC Sources, paged candidates. See [Threat Library review lifecycle](#threat-library-review-lifecycle-post-import). |
| `threat_library_get_workflow_status` | `mcp:ioc:read` | Yes | Lifecycle stages + remaining actions. |
| `threat_library_review_iocs` | `mcp:ioc:read` + `mcp:threat_library:write` | **No — action** | Explicit candidate approve / context_only / ignore (and related review actions). |
| `threat_library_create_iocs` | `mcp:ioc:read` + `mcp:threat_library:write` | **No — action** | Create IOCs from approved Indicators (`confirm: true` to commit). |
| `threat_library_finalize_report` | `mcp:ioc:read` + `mcp:threat_library:write` | **No — action** | Finalize report after review. |
| `threat_library_review_ioc_source` | `mcp:ioc:read` + `mcp:threat_library:write` | **No — action** | Inspect / approve / dismiss a linked IOC Source pack. Discovered packs must be inspected before approve. |
| `list_published_feeds` | `mcp:published_feeds:read` | Yes | List Published Feed definitions (no access keys). |
| `get_published_feed` | `mcp:published_feeds:read` | Yes | One feed definition (incl. curated membership ids when curated). |
| `preview_published_feed` | `mcp:published_feeds:read` | Yes | Read-only membership preview for a proposed definition or `feed_id`. |
| `get_published_feed_membership` | `mcp:published_feeds:read` | Yes | Paginated live membership + feed status fields. |
| `create_published_feed` | `mcp:published_feeds:write` + **ADMIN** owner | **No — action** | Create feed (`dry_run` supported). Modes: basic / query / curated. |
| `update_published_feed` | `mcp:published_feeds:write` + **ADMIN** owner | **No — action** | Update feed (`dry_run` supported). |
| `regenerate_published_feed` | `mcp:published_feeds:write` + **ADMIN** owner | **No — action** | Force regenerate snapshot. |

There are no IOC/source delete, Published Feed delete/access-key, or user-management tools.

### Threat Context semantics

`get_ioc_context.threat_context` and `get_threat_report` expose persisted Threat Library data only. Read evidence in this order, strongest first:

1. explicit `relationships` (subject → object, typed)
2. the IOC's own claim (`claims[].role` / `assessment` / `confidence`) or, in `get_threat_report`, the indicator's own `role` / `assessment`
3. IOC-specific `occurrences` (section heading + surrounding text where that value appears)
4. `report.summary`
5. report-level `entities`

Report-level entities are co-mentioned in the same report and do **not** imply a direct relationship with an IOC unless supported by an explicit relationship, that IOC's claim, or its occurrence evidence. A report title or entity name alone never attributes an IOC to an actor, malware family or C2 role. Bounds: 5 occurrences per claim (with `occurrence_count` carrying the persisted total), 20 entities per claim report, 50 entities / 100 relationships / 500 indicators per `get_threat_report` call.

### Common input shapes

IOC values may be plain strings or `{ "value": "...", "type": "ip"|"domain"|"url"|"hash" }`.

`import_iocs` arguments:

- `source_id` (required) — from `list_ioc_sources`
- `iocs` (required) — array, max = import batch limit
- `dry_run` (optional boolean)
- `note` (optional string, applied to newly created IOCs)

### `search_iocs` query semantics

`search_iocs` accepts a free-form `query` and/or the structured filters `type`, `classification`, and `source`. At least one of them is required; when several are given they are combined with `AND`.

**`query`** is interpreted one of two ways:

- **TalonHound Search DSL** — the same engine as the GUI Advanced Search. Syntax is `field operator "value"` with `AND` / `OR` / `NOT` and parentheses. Every value (even enum values) must be double-quoted.
  - Fields: `ioc` (alias `value`), `type`, `source`, `tag`, `threat_actor`, `classification`, `status`, `confidence`, `first_seen`, `created_at` (plus exact hash fields `md5` / `sha1` / `sha256`).
  - Operators: `contains`, `equals`, `not_equals`, `starts_with`, `ends_with`, `not_contains`, `in` / `not_in` (list), and `before` / `after` / `between` (dates).
- **Plain text** — anything that is not valid DSL is treated as a bounded IOC-value search, i.e. `ioc contains "<text>"`. (A string that clearly *attempts* DSL — a known field next to a known operator — but is malformed returns a DSL validation error instead of silently searching.)

**Structured filters** map to DSL as: `type` → `type equals "domain"` (and `hash` → `type in ("md5","sha1","sha256")`, `ip` → `type in ("ip","ipv6")`), `classification` → `classification equals "<value>"`, `source` → `source equals "<name>"`.

Results are bounded by the server-enforced maximum page size; use `cursor` for pagination. `search_iocs` is not an export mechanism.

**Examples**

| Goal | Arguments |
|------|-----------|
| Plain-text value search | `{ "query": "evil.com" }` |
| Explicit DSL | `{ "query": "ioc contains \"evil\" AND confidence equals \"high\"" }` |
| All domains | `{ "type": "domain" }` |
| One classification | `{ "classification": "malware" }` |
| From a source | `{ "source": "Threat Hunting" }` |
| Combined | `{ "query": "evil.com", "type": "domain", "source": "Threat Hunting" }` |

## IOC Sources behavior

MCP does **not** create a special “MCP” or “AI” source.

- Imports always target an **existing** IOC Source (`source_id`).
- `list_ioc_sources` returns only sources that are **selectable**: active (not disabled/archived) and not the internal system REST provenance source.
- Prefer a real operational source such as **Threat Hunting** (or whatever your team uses for manual triage).

## Read-only setup

1. Create an API key with profile **MCP Read** (`mcp_read`), bound to an active owner user.
2. Store the `th_mcp_…` secret in the MCP client (not in git or tickets).
3. Point the client at `https://<host>/mcp` with the Bearer header.
4. Confirm with `lookup_ioc` or `GET /mcp/health`.

The client can list sources and read IOCs but cannot call `import_iocs`.

For an owner who must never write even with a mis-issued analyst key, use a **readonly** TalonHound role: RBAC still blocks create.

## Threat-report import workflow

Recommended sequence when an agent extracts IOCs from a report:

1. **`list_ioc_sources`** — pick a real source id (for example Threat Hunting).
2. **`bulk_lookup_iocs`** — split the extract into already-known vs missing.
3. **`import_iocs` with `dry_run: true`** — validate normalization and membership plan without writing.
4. **`import_iocs` with `dry_run: false`** (or omit) — commit only the missing / membership-needed set you intend to add.

Keep batches within the configured import maximum. Prefer importing only the `missing` bucket from the bulk lookup unless you intentionally want source membership on already-known observables.

## Dry-run

When `import_iocs` is called with `dry_run: true`:

- Values are detected, typed, and normalized
- Existing membership in the target source is checked
- The response reports what **would** be created / membership-added / invalid
- **No** IOC rows are written

Use dry-run before committing large or untrusted extracts from LLM output.

## Explicit enrichment (action tools)

`enrich_ioc` / `bulk_enrich_iocs` are the **only** MCP path that can cause an outbound provider call. They expose the enrichment TalonHound already has — they do not add providers.

```
MCP enrich_ioc
  → authorization (mcp:ioc:read + mcp:enrichment:write ∩ analyst/admin owner)
  → backend/lib/enrichmentOrchestrator.js
      resolve the IOC from TalonHound (type is never taken from the caller)
      → provider registry (backend/lib/enrichmentProviderRegistry.js):
        applicability + lookup target (direct, or URL host = Derived Infrastructure),
        enabled/configured state, freshness
      → enrichment_jobs / enrichment_job_items (migration 037), dedupe
      → in-process runner: cooldown + automation budget → the provider's
        registered executor = the SAME refresh function its IOC Details button calls
  → provider stores (ioc_enrichments, ioc_ip_enrichment, …) + audit
  → get_ioc_context returns the new enrichment
```

- **Providers:** whatever `list_enrichment_providers` returns. `providers: "all"` runs every enabled provider applicable to the IOC (inapplicable ones are listed in `not_applicable`; applicable-but-disabled ones are `provider_unavailable`).
- **Freshness:** without `force_refresh`, a provider whose stored result is still fresh by that provider's own rule is `skipped_fresh` (no external call). `force_refresh: true` refreshes anyway but never bypasses provider cooldowns, the automation budget, batch limits or the provider's own role rules (IPinfo / AbuseIPDB / RDAP force refresh is admin-only, as in the GUI → `forbidden`).
- **Statuses:** item = `queued`, `running`, `completed`, `skipped_fresh`, `deduplicated` (joined an identical in-flight request), `unsupported`, `unknown_provider`, `provider_unavailable`, `rate_limited`, `forbidden`, `failed`, `interrupted`; job = `queued`, `running`, `completed`, `partially_completed`, `failed`. One provider failing never undoes another provider's stored result.
- **Rate protection:** a provider 429 (from the UI or MCP) sets a shared cooldown; automated triggers also draw from a per-provider budget (`automationRatePerMin` in the registry — VirusTotal 4/min — overridable with `ENRICHMENT_AUTOMATION_RATE_PER_MIN_<PROVIDER>`). Jobs wait for budget up to 2 minutes per item, then report `rate_limited`.
- **Dedupe:** identical active operations (provider + lookup target) coalesce across concurrent requests (advisory lock) and within one request. A forced request only joins a forced in-flight one.
- **Adding a provider:** add a registry entry with `resolveTarget` / `readFreshness` / `supportedObservableTypes` and register its refresh function with `registerEnrichmentExecutor` where its route lives — no MCP change.

## Tags (action tools)

`add_ioc_tags` / `remove_ioc_tags` are the IOC Details **Tags** panel over MCP — same rules, same audit events:

- **Catalog only:** tag names must exist and be enabled in the TalonHound tag catalog (find them with `list_tags`). Names are matched with the catalog rule (trim, lowercase, collapsed whitespace; `-` / `_` / space stay distinct). If any requested name is unknown or disabled, **nothing** is changed (`TAG_NOT_ALLOWED`). MCP never creates catalog tags and never re-enables disabled ones — tag administration stays in the UI (admin).
- **Analyst tags only:** writes are `ioc_tags` rows with `origin = 'manual'` (`created_by` = owner user), via the same `ensureIocTagAssignment` as `POST /api/ioc/:id/tags`. `remove_ioc_tags` deletes only those rows (same predicate as the GUI delete). Source/feed (`integration`) tags and Threat Library report tags are reported in `not_removable` with their origins; names the IOC does not carry are in `not_assigned`.
- **Idempotent:** an analyst tag that is already assigned is reported in `already_present`. The response includes the resulting effective `tags` / `tags_detail` (same shape as `get_ioc_context`).
- **Identity:** `ioc_id` is the IOC public UUID (or numeric id) — never a raw value.

## Threat Library URL import (action tool)

`threat_library_import_url` is **Threat Library → Import Intelligence → URL → Start Import** over MCP. The tool and `POST /api/threat-library/import/url` call the same function, `importThreatLibraryUrl` in `backend/lib/threatLibrary/urlImportService.js`. The MCP handler only maps its outcome to a response and reads the persisted state back.

```text
MCP threat_library_import_url { url }
  → authorization (mcp:ioc:read + mcp:threat_library:import ∩ analyst/admin owner)
  → importThreatLibraryUrl  (same function as the UI route)
      URL policy: http/https only, no embedded credentials, no localhost /
      private / link-local / metadata / single-label hosts (validateThreatLibraryUrl)
      → canonical URL identity → claimReportImport (advisory lock, duplicate check
        BEFORE any report, job or queue entry)
      → threat_reports row (source_url, source_url_canonical, created_by = owner)
      → threat_library_jobs `analyze` job → analysis-slot dispatch → threat-library queue
      → audit threat_library.report.imported.url (+ MCP key provenance)
  → threat-library-worker (unchanged): SSRF-safe fetch with DNS pinning and per-hop
    redirect validation → extraction → analysis → review_required
```

- **Input:** `{ "url": "https://…" }` only. There are no TLP, title, source, review or promotion parameters. The TLP defaults to the same value as a UI import.
- **New report:** the tool returns `outcome: "import_started"`, `report_id`, `job_id`, `report` (with `review_phase: "preparing"` and import/analysis status) and `job` (`status`, `stage`, `dispatched_to_worker`).
  - `dispatched_to_worker` is `false` while the job waits for an AI analysis slot. MCP and UI imports share the same `max_concurrent_report_analyses` budget.
  - A queued job is not a finished import. `ingestion_complete` stays `false` until the worker reaches `review_ready` or `finalized`.
- **Already in the library:** the tool returns `outcome: "already_exists"` with `already_imported: true`, `duplicate_reason: "url"`, the existing `report_id`, its current state and `latest_job`. Nothing is created, fetched or queued.
  - The identity is the UI's canonical URL. The host is lower-cased; the default port, the fragment and one trailing slash are dropped; the query is kept verbatim.
  - The identity is shared across channels: a report imported in the UI is a duplicate over MCP, and vice versa.
  - Concurrent requests serialize on the same advisory lock, so they create exactly one report.
- **Errors:**
  - `INVALID_URL` carries the UI's policy message, for example "Private, loopback, and localhost URLs are not allowed". Nothing is written.
  - `IMPORT_FAILED` carries a safe `reason` category, for example `queue_unavailable`. It is audited as `threat_library.report.import_failed`.
  - `MISSING_SCOPE` and `RBAC_DENIED` are returned before any database access.
- **Failures after acceptance** happen in the worker and are read with `get_threat_library_import_status`: `review_phase: "failed"`, `ingestion_failed: true`, `failure {stage, code, reason}`. Example failure codes:
  - `redirect_blocked` / `destination_blocked`: unsafe redirect or DNS answer.
  - `pdf_ocr_required`: the URL serves a PDF without a text layer. A URL that serves a text PDF is extracted with the PDF extractor and the PDF is retained with the report. Reports that failed earlier with `pdf_via_url_unsupported` recover with Retry.
  - fetch or HTTP errors.

  A re-import of a failed URL is still a duplicate, as in the UI. Retry is a UI action.
- **What it never does:** auto-approve IOC candidates, run Create IOCs, change review decisions, write IOCs, or mark a job complete. Those are separate tools under `mcp:threat_library:write` (below).

## Threat Library report catalog (read-only)

Discovery agents call these tools before recommending a report for import. Both read only `threat_reports` catalog metadata (`lib/threatLibrary/reportCatalog.js`); neither returns report bodies, summaries, candidates or IOCs, and neither imports, refreshes, reviews or finalizes anything. They match report **source** URLs, never URL IOCs. Required scope: `mcp:ioc:read` (any owner role, same as `get_threat_report`). Both are rate limited together (`MCP_RATE_LIMIT_THREAT_LIBRARY_CATALOG_PER_MIN`, default 60).

Both tools return the same report item:

```json
{
  "report_id": "4f6c…", "title": "…", "publisher": "CrowdStrike", "source_type": "url",
  "source_url": "https://www.crowdstrike.com/en-us/blog/…/", "source_url_identity": "https://www.crowdstrike.com/en-us/blog/…",
  "tlp": "clear", "imported_at": "2026-10-30T12:00:00.123Z",
  "published_at": "2026-10-07T00:00:00.000Z", "published_date": "2026-10-07", "published_at_precision": "date",
  "import_status": "ready", "analysis_status": "ready", "review_phase": "finalized",
  "finalized": true, "finalized_at": "2026-10-30T13:02:11.000Z",
  "processing_state": "complete", "fully_processed": true, "requires_review": false,
  "requires_further_processing": false, "next_action": "none", "failure": null
}
```

`processing_state` / `next_action`: `processing` / `wait_for_processing` (preparing), `needs_review` / `analyst_review` (review_ready), `complete` / `none` (finalized), `failed` / `investigate_failure` (analysis failed or `import_status = failed`; `failure {stage, code}`). A failed or review-pending report **exists** but is **not** fully processed.

### `threat_library_list_reports`

- `imported_*` filter the persisted import time (`created_at`); `published_*` filter the original publication date (reports without one are excluded when a `published_*` filter is set). A bare `YYYY-MM-DD` is a whole UTC day: `imported_from = imported_to = 2026-10-30` lists exactly that day. A timestamp is an inclusive bound; one without an offset is UTC. The applied bounds are echoed in `filters` (`gte` / `lt` / `lte`).
- `publisher`: case-insensitive contains match on the report source name. `import_status` / `review_phase`: one value or a list.
- `sort`: `imported_desc` (default), `imported_asc`, `published_desc`, `published_asc` (unknown publication dates last). Every order ends in import time then id, and the cursor carries the import time at microsecond precision, so reports imported at the same instant are never skipped or repeated. `next_cursor` is valid only with the same filters and sort (`INVALID_CURSOR` otherwise).
- Response: `{ items, count, limit, sort, has_more, next_cursor, filters }`. Latest report: `{ "limit": 1 }`.

### `threat_library_check_report_urls`

- Input `{ "urls": [ … ] }`, 1–100 entries; `null` / empty / non-http(s) entries are answered as `valid: false` (`invalid_reason` `empty` | `not_http_url`) instead of failing the batch.
- Identity = the import duplicate identity (`canonicalizeReportUrl`): scheme/host lowercased, default port, fragment, credentials, empty `?` and one trailing path slash dropped. `http` vs `https`, path case and the query string are **kept**, so those are different reports. Only active (not deleted) reports match, on two bases:
  - `match_basis: "import_identity"`: a URL-imported report with that identity (one indexed query per batch). `import_would_deduplicate: true` means `threat_library_import_url` would answer `already_exists`.
  - `match_basis: "source_url"`: a non-URL report (e.g. a PDF upload of the article) whose stored `source_url` has exactly the same canonical form (one host-prefiltered query per batch). Import dedup does **not** see these, so an import of the URL would create a second copy of the report.
- Per URL (input order, with `index`): `queried_url`, `normalized_url`, `valid`, `exists`, `match_count`, `ambiguous`, `import_would_deduplicate`, `matched_report_id`, `finalized`, `requires_further_processing`, `requires_review`, `report`, `matches[]`.
- Several reports with one identity (historical duplicates, or a URL import plus a PDF of the same article): `ambiguous: true`, `matched_report_id: null`, `report: null`, and every match in `matches` (oldest import first, ≤ 20; `match_count` is the full number). `threat_library_import_url` resolves such a URL to the oldest. Item-level `finalized` is true only when every match is finalized.
- `summary`: `queried`, `valid`, `invalid`, `existing`, `missing`, `ambiguous`, `finalized`, `requiring_action`.

```json
{
  "results": [
    { "index": 0, "queried_url": "https://Example.com/blog/post/#top", "normalized_url": "https://example.com/blog/post",
      "valid": true, "invalid_reason": null, "exists": true, "match_count": 1, "ambiguous": false,
      "import_would_deduplicate": true, "matched_report_id": "4f6c…", "finalized": false, "requires_further_processing": false, "requires_review": true,
      "report": { "report_id": "4f6c…", "match_basis": "import_identity", "review_phase": "review_ready", "processing_state": "needs_review", "…": "…" },
      "matches": [ { "report_id": "4f6c…", "match_basis": "import_identity", "…": "…" } ] },
    { "index": 1, "queried_url": "https://example.com/new", "normalized_url": "https://example.com/new",
      "valid": true, "invalid_reason": null, "exists": false, "match_count": 0, "ambiguous": false,
      "import_would_deduplicate": false, "matched_report_id": null, "finalized": false, "requires_further_processing": false, "requires_review": false,
      "report": null, "matches": [] }
  ],
  "summary": { "queried": 2, "valid": 2, "invalid": 0, "existing": 1, "missing": 1, "ambiguous": 0, "finalized": 0, "requiring_action": 1 }
}
```

## Threat Library review lifecycle (post-import)

After `ingestion_complete`, the same analyst workflow as the Threat Library report page is available over MCP. Every mutation calls the shared application services used by the UI (`applyCandidateReviewActions`, `finalizeReport`, linked IOC Source approve/dismiss) — there is no parallel MCP engine.

| Tool | Scope | Role |
|------|-------|------|
| `threat_library_get_review` | `mcp:ioc:read` | Read review surface, counts, gates, paged candidates, linked IOC Sources |
| `threat_library_get_workflow_status` | `mcp:ioc:read` | Poll conceptual stages + remaining actions |
| `threat_library_review_iocs` | `mcp:ioc:read` + `mcp:threat_library:write` | `approve` / `context_only` / `ignore` / `approve_high_confidence_malicious` / `promote_to_ioc` |
| `threat_library_create_iocs` | `mcp:ioc:read` + `mcp:threat_library:write` | Create IOCs button (`confirm: true` to commit) |
| `threat_library_finalize_report` | `mcp:ioc:read` + `mcp:threat_library:write` | Finalize (`dry_run` for readiness) |
| `threat_library_review_ioc_source` | `mcp:ioc:read` + `mcp:threat_library:write` | Linked pack `inspect` / `approve` / `dismiss` |

Safety rules (identical to the UI):

- Review requires an **explicit** `candidate_ids` list (UUID or numeric) or an `all_matching` selection with `scope_token` on commit — never “approve everything extracted”.
- Context Only / ignored / pending rows are never created as IOCs.
- Create IOCs reuses existing inventory rows (`already_existing`); retries do not duplicate.
- Finalize is blocked while any actionable Indicator is still `pending` (`pending_review_remaining`). Extraction quality warnings do not block finalize.
- Optional `expected_revision` (from `threat_library_get_review.report_revision`) rejects stale applies with `STALE_REPORT`.

Example post-import sequence:

```json
{"name":"threat_library_get_review","arguments":{"report_id":"6f1c…","membership":"pending_actionable"}}
{"name":"threat_library_review_iocs","arguments":{"report_id":"6f1c…","action":"approve","candidate_ids":["…"],"dry_run":true}}
{"name":"threat_library_review_iocs","arguments":{"report_id":"6f1c…","action":"approve","candidate_ids":["…"],"expected_revision":"…"}}
{"name":"threat_library_create_iocs","arguments":{"report_id":"6f1c…","candidate_ids":["…"],"confirm":true}}
{"name":"threat_library_finalize_report","arguments":{"report_id":"6f1c…"}}
```

Example automation flow (JSON-RPC over Streamable HTTP):

```bash
curl -sS https://talonhound.example.com/mcp \
  -H 'Authorization: Bearer th_mcp_REPLACE_ME' \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"threat_library_import_url","arguments":{"url":"https://vendor.example/research/apt-report"}}}'
```

```json
{
  "outcome": "import_started",
  "already_imported": false,
  "duplicate_reason": null,
  "report_id": "6f1c…",
  "job_id": "a2b9…",
  "source_url": "https://vendor.example/research/apt-report",
  "report": { "id": "6f1c…", "import_status": "processing", "analysis_status": "pending", "review_phase": "preparing", "failure": null, "…": "…" },
  "job": { "id": "a2b9…", "job_type": "analyze", "status": "queued", "stage": "queued", "dispatched_to_worker": true, "…": "…" },
  "ingestion_complete": false,
  "ingestion_failed": false,
  "readable_with_get_threat_report": false
}
```

Then poll with `{"name":"get_threat_library_import_status","arguments":{"report_id":"6f1c…"}}`, at an interval of 15–30 s, until `ingestion_complete` or `ingestion_failed` is true. Then read the report with `get_threat_report`.

## Rate limits and batch sizes

Defaults from `backend/lib/mcpConfig.js` (overridable via environment):

| Limit | Default | Env |
|-------|---------|-----|
| Overall MCP requests / minute / key | **120** | `MCP_RATE_LIMIT_PER_MIN` |
| `import_iocs` / minute | **30** | `MCP_RATE_LIMIT_IMPORT_PER_MIN` |
| `search_iocs` / minute | **60** | `MCP_RATE_LIMIT_SEARCH_PER_MIN` |
| `bulk_lookup_iocs` / minute | **60** | `MCP_RATE_LIMIT_BULK_PER_MIN` |
| Bulk lookup / import batch max | **100** | `MCP_BULK_LOOKUP_MAX` / `MCP_IMPORT_MAX` |
| Search page max | **50** | `MCP_SEARCH_PAGE_MAX` |
| Max value length (chars) | **2048** | `MCP_VALUE_MAX_CHARS` |
| `enrich_ioc` + `bulk_enrich_iocs` / minute | **10** | `MCP_RATE_LIMIT_ENRICH_PER_MIN` (max 120) |
| `bulk_enrich_iocs` / minute | **2** | `MCP_RATE_LIMIT_BULK_ENRICH_PER_MIN` (max 30) |
| IOCs per `bulk_enrich_iocs` | **25** | `MCP_ENRICH_BULK_MAX` (hard max 50) |
| Provider operations per enrichment request | **100** | `MCP_ENRICH_MAX_OPERATIONS` (hard max 250) |
| Active enrichment jobs per key | **5** | `MCP_ENRICH_MAX_ACTIVE_JOBS` (max 20) |
| `wait_seconds` max | **20** | `MCP_ENRICH_WAIT_MAX_SECONDS` (max 25) |
| `add_ioc_tags` + `remove_ioc_tags` / minute | **30** | `MCP_RATE_LIMIT_TAG_WRITE_PER_MIN` (max 300) |
| Tags per `add_ioc_tags` / `remove_ioc_tags` call | **10** | `MCP_TAG_WRITE_MAX` (hard max 25) |
| `list_tags` max | **100** | `MCP_TAG_LIST_MAX` (max 200) |
| `threat_library_import_url` / minute | **10** | `MCP_RATE_LIMIT_REPORT_IMPORT_PER_MIN` (max 60) |
| Threat Library review write tools / minute | **30** | `MCP_RATE_LIMIT_THREAT_LIBRARY_WRITE_PER_MIN` (max 300) |
| `threat_library_list_reports` + `threat_library_check_report_urls` / minute | **60** | `MCP_RATE_LIMIT_THREAT_LIBRARY_CATALOG_PER_MIN` (max 1000) |
| Report URLs per `threat_library_check_report_urls` / catalog page size | **100** / **200** | fixed |

Exceeding limits returns HTTP **429**. Disable MCP entirely with `MCP_ENABLED=false`.

## Audit

Successful (and many failed) MCP operations are written through the shared audit log:

| Field | Value |
|-------|--------|
| `source` | `mcp` |
| Metadata `channel` | `mcp` |
| Tool calls (non-import) | action `mcp.tool_call` |
| Imports (including dry-run) | action `mcp.ioc_import` |
| Enrichment request (one per `enrich_ioc` / `bulk_enrich_iocs`) | action `enrichment.job.requested` (job id, providers, `force_refresh`, planned per-provider status) |
| Per-provider work | the provider's existing actions (`enrichment.virustotal.*`, `enrichment.ip.*`, `enrichment.abuseipdb.refresh`, `enrichment.rdap.*`, `enrichment.spamhaus_drop.refresh`) with `source = mcp`, API key id/name and the job id |
| Enrichment job finished | action `enrichment.job.completed` (`job_status`, status summary) |
| Tag added / removed (one per tag that actually changed) | the GUI's `ioc.tag.added` / `ioc.tag.removed`, with `source = mcp`, API key id/name and `tool` |
| Threat Library URL import (new or duplicate) | the GUI's `threat_library.report.imported.url` (duplicates carry `already_imported: true`), with `source = mcp`, API key id/name and `tool`; failures `threat_library.report.import_failed`. Worker analysis events keep the owner as actor. |

Audit metadata typically includes API key id/name, access profile, owner user id, tool name, and import counters (`submitted`, `created` / `would_create`, `invalid`, etc.).

## Security model and prompt-injection boundary

- **Least privilege:** prefer `mcp_read` unless import is required.
- **Owner binding:** every MCP key must have an accountable user; rights cannot exceed that user.
- **No elevation:** token scopes alone never grant GUI-level admin powers.
- **No delete tools:** agents cannot remove IOCs or sources via MCP.
- **No feed/admin tools:** published feeds, users, and system settings are out of scope.
- **Prompt injection:** treat model-proposed imports as untrusted. Always dry-run, review `source_id`, and prefer human confirmation before write. IOC **values** and optional `note` strings may originate from hostile documents — they are stored as data, not executed as code, but they can pollute inventory if imported blindly.
- **Secrets:** never paste live `th_mcp_` keys into chats, tickets, or documentation. Revoke compromised keys immediately.

## TLS trust for MCP clients

Certificate trust and MCP authentication are separate:

- **Auth** always uses a TalonHound MCP API key (`Authorization: Bearer th_mcp_…`).
- **TLS** is the same HTTPS certificate that protects the TalonHound web UI and API (`https://<host>/mcp`).

### Case 1 — certificate already trusted by the client OS/runtime

Connect directly:

`https://<talonhound-host>/mcp`

with the MCP API key. No extra TLS configuration is required.

### Case 2 — TalonHound self-signed certificate

1. Open **Settings → TLS Certificate** (Administration) in the TalonHound UI.
2. Click **Download Public Certificate** (`talonhound-certificate.pem`). The private key is never downloadable.
3. Configure the MCP client/runtime to trust that public certificate.
4. Connect directly to `https://<talonhound-host>/mcp`.
5. Authenticate with the existing MCP API key.

Example for Node-based clients (including Claude Code toolchains that honor Node CA settings):

```bash
export NODE_EXTRA_CA_CERTS=/path/to/talonhound-certificate.pem
```

Do **not** disable TLS verification:

- `NODE_TLS_REJECT_UNAUTHORIZED=0`
- `curl -k` / `--insecure`
- localhost TLS bypass proxies

Only the System Administrator can **replace** the active certificate. Admins can view status and download the public certificate.

## Client configuration

Placeholders only — replace host and token with your values. Do not commit real keys.

### Generic HTTP client

```http
POST /mcp HTTP/1.1
Host: talonhound.example.com
Authorization: Bearer th_mcp_REPLACE_ME
Content-Type: application/json
```

### Cursor (`mcp.json` style)

```json
{
  "mcpServers": {
    "talonhound": {
      "url": "https://<host>/mcp",
      "headers": {
        "Authorization": "Bearer th_mcp_REPLACE_ME"
      }
    }
  }
}
```

Exact client schema may vary by Cursor version; the server expects Streamable HTTP at `/mcp` with a Bearer MCP key.

## Troubleshooting

| Symptom | Likely cause | What to check |
|---------|--------------|---------------|
| 401 Missing/invalid Bearer | No or wrong header | `Authorization: Bearer th_mcp_…` |
| 401 Invalid API key | Wrong/revoked/deleted key | Recreate key; confirm not deleted |
| 403 API key disabled / expired | Key toggled off or past `expires_at` | Re-enable or issue a new key |
| 403 not authorized for MCP | Non-MCP profile / missing MCP scopes | Use `mcp_read` or `mcp_analyst` |
| 403 no accountable owner | Key created without owner | Recreate with owner user |
| 403 / tool `RBAC_DENIED` on import | Owner is readonly or not analyst/admin | Change owner or use a read-only workflow |
| Tool `MISSING_SCOPE` | Profile lacks required scope | Use analyst profile for import |
| 429 rate limit | Burst over defaults | Back off; raise env limits only if needed |
| 503 MCP is disabled | `MCP_ENABLED=false` | Set to true / unset and restart backend |
| Import rejects `source_id` | Inactive, archived, or system source | Call `list_ioc_sources` again |
| Enrichment missing in context | No `mcp:enrichment:read` or nothing stored | Scope + prior GUI enrichment; MCP never triggers fetch |

Health check: authenticated `GET /mcp/health` returns `{ ok, mcp, enabled, transport, limits }`.

## Testing

- `npm run test:mcp` (backend, in CI) runs the unit suites. `lib/mcpIocService.test.js` answers SQL from strict fake pools: any query the pool does not recognise throws, so a new read in a tool fails loudly until the fixture learns it. Shared answers for reads used by several tools live in `backend/test-support/`, e.g. `attributionQueryMock.js` for the effective Threat Actors / Malware Families read, filtered by the bound IOC pair.
- `npm run test:mcp-integration` (in CI, after migrations) runs `lookup_ioc` / `get_ioc_context` against a migrated, disposable PostgreSQL: row-value `IN (VALUES …)` pairs, uuid/bigint casts, catalog joins, attribution suppression and withdrawal, enrichment scope gating. It skips without a database. Never point it at production.
- Authorization assertions (scopes, owner RBAC, read-only vs action tools) are never mocked to succeed: `lib/mcpPermissions.test.js`, `lib/mcpAuth.test.js` and `routes/mcp.test.js` exercise the real checks.

## Token revocation

To revoke MCP access:

1. **Disable** the API key in the UI (immediate 403 for that credential), or
2. **Delete** the API key (treated as invalid / 401).

Also disable or remove the owner user if the entire identity should lose access. Rotating means creating a new key and updating every MCP client configuration.

## Limitations (v0.1)

- No IOC delete / suppress / bulk-admin tools (tag removal covers analyst tags only)
- No feed administration or published-feed operations via MCP
- No *implicit* enrichment: read tools only return stored enrichment; external providers run only through the explicit `enrich_ioc` / `bulk_enrich_iocs` action tools
- Enrichment jobs run in the backend process; a backend restart marks in-flight jobs `interrupted` (request them again)
- Threat Library import over MCP is URL-only (no PDF / THIB upload); review, Create IOCs and Retry stay in the UI
- Stateless Streamable HTTP only (no durable MCP sessions)
- Batch sizes capped (default 100)
- Import only into existing selectable IOC Sources

See also [`docs/releases/0.1.1-beta.4.md`](releases/0.1.1-beta.4.md) and migration `018_mcp_server.sql`.
