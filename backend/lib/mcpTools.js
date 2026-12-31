/**
 * MCP tool registration for McpServer (Zod-validated inputs).
 */

import { z } from 'zod';
import {
  authorizeMcpTool,
  MCP_ENRICHMENT_ACTION_TOOLS,
  MCP_TAG_ACTION_TOOLS,
  MCP_THREAT_LIBRARY_IMPORT_ACTION_TOOLS,
  MCP_THREAT_LIBRARY_WRITE_ACTION_TOOLS,
  MCP_PUBLISHED_FEED_WRITE_ACTION_TOOLS
} from './mcpPermissions.js';
import {
  mcpLookupIoc,
  mcpSearchIocs,
  mcpGetIocContext,
  mcpGetThreatReport,
  mcpBulkLookupIocs,
  mcpListIocSources,
  mcpImportIocs,
  mcpActorAuditFields
} from './mcpIocService.js';
import { getMcpConfig } from './mcpConfig.js';
import { getIntelligenceSummary } from './dashboard/mcpSummary.js';
import { mcpListEnrichmentProviders, mcpEnrichIocs, mcpGetEnrichmentJob } from './mcpEnrichmentService.js';
import { mcpListTags, mcpAddIocTags, mcpRemoveIocTags } from './mcpTagService.js';
import { mcpListIocsByMalwareFamily, mcpListMalwareFamilies } from './mcpMalwareFamilyService.js';
import { mcpThreatLibraryImportUrl, mcpGetThreatLibraryImportStatus } from './mcpThreatLibraryImportService.js';
import { mcpThreatLibraryListReports, mcpThreatLibraryCheckReportUrls } from './mcpThreatLibraryCatalogService.js';
import {
  CATALOG_DEFAULT_LIMIT,
  CATALOG_MAX_LIMIT,
  CATALOG_URL_CHECK_MAX,
  CATALOG_URL_MATCHES_MAX,
  CATALOG_IMPORT_STATUSES,
  CATALOG_REVIEW_PHASES,
  CATALOG_SORTS,
  CATALOG_PUBLISHER_MAX_LENGTH
} from './threatLibrary/reportCatalog.js';
import {
  mcpThreatLibraryGetReview,
  mcpThreatLibraryGetWorkflowStatus,
  mcpThreatLibraryReviewIocs,
  mcpThreatLibraryCreateIocs,
  mcpThreatLibraryFinalizeReport,
  mcpThreatLibraryReviewIocSource,
  REVIEW_ACTIONS,
  REVIEW_STATUS_FILTERS
} from './threatLibrary/mcpThreatLibraryReviewService.js';
import { AUDIT_ACTION, AUDIT_ENTITY, AUDIT_SEVERITY, AUDIT_STATUS } from './auditConstants.js';
import {
  mcpListPublishedFeeds,
  mcpGetPublishedFeed,
  mcpPreviewPublishedFeed,
  mcpGetPublishedFeedMembership,
  mcpCreatePublishedFeed,
  mcpUpdatePublishedFeed,
  mcpRegeneratePublishedFeed
} from './mcpPublishedFeedService.js';
import { redactKnownSecrets } from './secretRedaction.js';

const MCP_DEDICATED_AUDIT_TOOLS = new Set([
  'import_iocs',
  ...MCP_ENRICHMENT_ACTION_TOOLS,
  ...MCP_TAG_ACTION_TOOLS,
  ...MCP_THREAT_LIBRARY_IMPORT_ACTION_TOOLS,
  ...MCP_THREAT_LIBRARY_WRITE_ACTION_TOOLS,
  ...MCP_PUBLISHED_FEED_WRITE_ACTION_TOOLS
]);

/** MCP responses bypass res.send, so registered secrets are removed here. */
function withoutSecrets(obj) {
  const text = JSON.stringify(obj);
  const safe = redactKnownSecrets(text);
  return safe === text ? obj : JSON.parse(safe);
}

function toolText(obj) {
  const safe = withoutSecrets(obj);
  return {
    content: [{ type: 'text', text: JSON.stringify(safe, null, 2) }],
    structuredContent: safe
  };
}

function toolError(message, code = 'ERROR', details = null) {
  // Additive structured details (e.g. ambiguity candidates, source-label hints).
  const extra = details && typeof details === 'object'
    ? Object.fromEntries(Object.entries(details).filter(([k]) => k !== 'code' && k !== 'message'))
    : {};
  const error = withoutSecrets({ code, message, ...extra });
  return {
    isError: true,
    content: [{ type: 'text', text: JSON.stringify({ error }) }],
    structuredContent: { error }
  };
}

async function withAuth(toolName, ctx, handler) {
  const auth = ctx.mcpAuth || {
    scopes: ctx.req?.mcpAuth?.scopes || ctx.req?.apiKey?.scopes || [],
    ownerRole: ctx.req?.mcpAuth?.ownerRole || ctx.req?.user?.role
  };
  const gate = authorizeMcpTool(toolName, auth);
  if (!gate.ok) {
    return toolError(gate.message, gate.code);
  }
  try {
    const outcome = await handler();
    if (outcome?.error) {
      return toolError(outcome.error.message, outcome.error.code || 'ERROR', outcome.error);
    }
    // Dedicated-audit tools write their own domain audit events (IOC import,
    // enrichment, tags, Threat Library import/review) — skip the generic MCP row.
    if (ctx.audit?.auditSuccess && ctx.req && !MCP_DEDICATED_AUDIT_TOOLS.has(toolName)) {
      const actor = mcpActorAuditFields(ctx.mcpAuth || ctx.req.mcpAuth, ctx.req.user);
      await ctx.audit.auditSuccess({
        req: ctx.req,
        action: AUDIT_ACTION.MCP_TOOL_CALL,
        entityType: AUDIT_ENTITY.IOC,
        entityId: null,
        entityDisplay: toolName,
        severity: AUDIT_SEVERITY.INFO,
        actorUsername: actor.actorUsername,
        actorEmail: actor.actorEmail,
        actorRole: actor.actorRole,
        actorPublicId: actor.actorPublicId,
        source: 'mcp',
        metadata: {
          ...actor.metadataExtras,
          tool: toolName,
          status: 'success'
        }
      }).catch(() => {});
    }
    return toolText(outcome.body);
  } catch (err) {
    if (ctx.audit?.auditFailure && ctx.req) {
      const actor = mcpActorAuditFields(ctx.mcpAuth || ctx.req.mcpAuth, ctx.req.user);
      await ctx.audit.auditFailure({
        req: ctx.req,
        action: AUDIT_ACTION.MCP_TOOL_CALL,
        entityType: AUDIT_ENTITY.IOC,
        entityDisplay: toolName,
        severity: AUDIT_SEVERITY.WARNING,
        status: AUDIT_STATUS.FAILED,
        actorUsername: actor.actorUsername,
        actorEmail: actor.actorEmail,
        actorRole: actor.actorRole,
        actorPublicId: actor.actorPublicId,
        source: 'mcp',
        metadata: {
          ...actor.metadataExtras,
          tool: toolName,
          error: 'internal_error'
        }
      }).catch(() => {});
    }
    return toolError('Temporary backend error', 'INTERNAL_ERROR');
  }
}

/**
 * @param {import('@modelcontextprotocol/sdk/server/mcp.js').McpServer} server
 * @param {{ pool: import('pg').Pool, audit?: object, getRequestContext: () => object, threatLibraryQueue?: import('bullmq').Queue|null }} deps
 */
export function registerMcpTools(server, deps) {
  const config = getMcpConfig();

  const ctxFrom = () => {
    const c = deps.getRequestContext() || {};
    return {
      pool: deps.pool,
      audit: deps.audit,
      req: c.req,
      user: c.req?.user,
      mcpAuth: c.req?.mcpAuth,
      config
    };
  };

  server.registerTool(
    'lookup_ioc',
    {
      title: 'Lookup IOC',
      description:
        'Exact lookup of a single observable in TalonHound. Provide the raw value; type is optional because TalonHound detects and normalizes it. '
        + 'Returns found/not found with identity, status, confidence, sources, and the IOC\'s TalonHound classifications (slugs) and tags (names) as shown on the IOC Details page. '
        + '`classifications` is the canonical effective set: classifications proposed by source feeds (controlled vocabulary) minus analyst suppressions, plus analyst classifications; `classification_context` lists who asserts each (`feed` source_name and/or `analyst`). '
        + '`tags` are IOC-level tags: the IOC\'s own tags (analyst-added and source-integration/feed) plus a Threat Library report tag only when the IOC\'s own evidence in that report names it. `tag_context` explains every tag: sources of type `direct` (origin manual/integration) and/or `threat_library` (report_id, title, tlp, basis `ioc_evidence`). `report_context_tags` lists the tags of linked reports — report-level context (campaign, sector, theme), NOT assertions about this IOC unless `ioc_evidence` is true. Report tags never change classifications. '
        + '`sources` = the IOC\'s source memberships (feeds and IOC Sources), one per provider, each with its OWN status/first_seen/last_changed_at — never merge them into one timeline; `historical_sources` = expired/removed memberships; `evidence_sources` = deduplicated providers with intelligence on this IOC (sources plus `Threat Library` when an active report lists it as an indicator). Different providers naming the same thing differently (e.g. malware family names) is normal provider disagreement, not a data error. '
        + '`first_seen` / `last_seen` = earliest / latest SOURCE OBSERVATION of the IOC across all its sources (same as IOC Details "First / Last seen in source"): feed provider dates; for Threat Library the report publisher observation of the value (e.g. an appendix First Seen / Last Seen), else the report publication day — never the TalonHound import time; `imported_at` = when TalonHound first stored the IOC; `first_seen_provenance` / `last_seen_provenance` are set when the value is such a Threat Library report-side date ({date, basis: publisher_observation | report_publication, precision: date, report_id, report_title}; date precision = no time is known, never read 00:00 as a real time). '
        + 'An empty classifications/tags array means TalonHound holds none for this IOC. For per-source provenance and stored enrichment, call get_ioc_context. '
        + 'File hashes (md5/sha1/sha256) also match through proven file-artifact aliases of the same file (same identity search_iocs uses): `matched_via` is `exact` or `file_artifact_alias`, `queried` is what you asked for and `record` is the stored IOC returned (e.g. queried sha256, record md5); alias hits list every IOC of that file in `artifact_memberships` (primary first: active, strongest hash, oldest).'
        + ' Read-only: returns persisted TalonHound data and never triggers external/paid enrichment.',
      inputSchema: {
        value: z.string().min(1).max(config.valueMaxChars).describe('IOC value (IP, domain, URL, or hash)'),
        type: z.enum(['ip', 'domain', 'url', 'hash', 'email']).optional().describe('Optional explicit IOC type')
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('lookup_ioc', ctxFrom(), () => mcpLookupIoc(deps.pool, args, ctxFrom()))
  );

  server.registerTool(
    'search_iocs',
    {
      title: 'Search IOCs',
      description:
        'Search the TalonHound IOC inventory. Provide `query` and/or the structured filters '
        + '`type`/`classification`/`source` (combined with AND); at least one is required. '
        + '`query` accepts either TalonHound Search DSL — `field operator "value"` with AND/OR/NOT, '
        + 'e.g. `ioc contains "evil.com"`, `type equals "domain" AND confidence equals "high"` '
        + '(fields: ioc, type, source, tag, threat_actor, classification, status, confidence, '
        + 'first_seen, created_at; operators: contains, equals, not_equals, starts_with, ends_with, '
        + 'in, not_in) — or plain text, which is treated as a bounded IOC-value contains-search. '
        + '`tag` matches IOC-level tags: tags assigned to the IOC, or a linked Threat Library report\'s tag when the IOC\'s own evidence in that report names it '
        + '(report-only context tags do not match). Result items carry tags plus `tag_context` provenance. '
        + 'Results are bounded (server-enforced max page size); use `cursor` for pagination. '
        + 'Not for unbounded export. Read-only: returns persisted TalonHound data and never triggers external/paid enrichment.',
      inputSchema: {
        query: z.string().min(1).max(config.valueMaxChars).optional()
          .describe('Search DSL (e.g. type equals "domain") or plain text (bounded IOC value search)'),
        type: z.enum(['ip', 'domain', 'url', 'hash', 'email']).optional().describe('Filter by IOC type'),
        classification: z.string().max(128).optional().describe('Filter by threat classification (slug or label)'),
        source: z.string().max(128).optional().describe('Filter by IOC Source name'),
        limit: z.number().int().min(1).max(config.searchPageMax).optional(),
        cursor: z.string().max(512).optional()
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('search_iocs', ctxFrom(), () => mcpSearchIocs(deps.pool, args, ctxFrom()))
  );

  server.registerTool(
    'get_ioc_context',
    {
      title: 'Get IOC context',
      description:
        'Return analyst-facing TalonHound context for one IOC. Includes TalonHound classifications (canonical effective set + `classification_context`) and tags (with tags_detail carrying per-tag origin: analyst `manual` vs source `integration`/`feed` vs `threat_library` report evidence; `report_context_tags` = report-level context, not IOC tags), '
        + '`threat_actors` and `malware_families` (effective Overview associations: analyst ∪ source-reported; each item has id when catalog-resolved, name, attribution=`analyst`|`source_reported`|`mixed`, association_kind e.g. `associated_via_source_pulse`, and bounded `sources[]` provenance with source_name/feed_key/evidence_ref_id/source_label; `analyst_threat_actor_ids` / `analyst_malware_family_ids` list only analyst-managed catalog ids), '
        + 'sources / historical_sources / evidence_sources and first_seen / last_seen / imported_at (+ *_provenance) (same semantics as lookup_ioc), and — kept separate under `source_intelligence` so provenance is never ambiguous — the source/feed-provided feed_tags, feed_classifications, and parsed malware/family/threat_type labels. When the credential has mcp:enrichment:read, `enrichment` carries every stored *direct* enrichment result applicable to the IOC type (VirusTotal, and for IP IOCs also IPinfo/AbuseIPDB/Spamhaus DROP; for domain/URL also RDAP when stored). For URL IOCs, VirusTotal `summary.web_analysis` adds normalized web signals when present (targeted_brand, behavior_tags, http, content_sha256, redirection_chain, bounded outgoing_links, categories) — derived from stored enrichment only, never a live VirusTotal call. For URL IOCs whose host is an IP literal, `derived_infrastructure` mirrors the UI Derived Infrastructure panel: extracted_host plus stored IPinfo/AbuseIPDB/Spamhaus for that host — without treating the host as a registered IOC. A provider appears only when a stored result exists. Returns previously persisted enrichment only — it NEVER triggers external/paid enrichment; to refresh, call enrich_ioc explicitly (requires mcp:enrichment:write) and read this again once the job finishes. `threat_context` (always present) carries the Threat Library Threat Context shown on IOC Details: `claims` (role, assessment, confidence, evidence_text, section, page_number, occurrence_count, occurrences[≤5: zone, section_heading, page, form, surrounding_text — where THIS IOC appears in the report, in document order], report {id, title, published_at, published_date, published_at_precision, published_at_source, created_at, tlp, tlp_display, source_name, source_type, summary, entities[≤20: id, entity_type, name, description]}) — published_at/published_date = when the ORIGINAL source was published (published_date is the calendar day the source stated; precision `date` means no time is known, so never treat 00:00 as a real time), created_at = when TalonHound imported it; claims are ordered by publication date (newest first, unknown last) then import date and `relationships` from persisted, non-deleted threat reports linked to this IOC — read from stored Threat Library data only, never re-fetched or re-analyzed. Empty arrays mean no linked report. Evidence precedence, strongest first: explicit relationship > IOC-specific claim > IOC-specific occurrence > report summary > report-level entity. Report-level entities are co-mentioned in the same report and do not imply a direct relationship with this IOC unless supported by an explicit claim, relationship, or IOC-specific occurrence evidence; a report title or entity name alone never attributes the IOC to an actor, malware, or C2 role. Discover the Malware Families catalog with list_malware_families.',
      inputSchema: {
        value: z.string().min(1).max(config.valueMaxChars).optional(),
        type: z.enum(['ip', 'domain', 'url', 'hash', 'email']).optional(),
        id: z.union([z.string(), z.number()]).optional().describe('IOC id or public_id')
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('get_ioc_context', ctxFrom(), () => mcpGetIocContext(deps.pool, args, ctxFrom()))
  );

  server.registerTool(
    'get_threat_report',
    {
      title: 'Get threat report',
      description:
        'Return one persisted Threat Library report by id (take it from get_ioc_context.threat_context.claims[].report.id) for same-report drill-down: report metadata (title, source_name, source_type, source_url, published_at + published_date + published_at_precision + published_at_source = original publication date and how it was extracted, never the import date; created_at = import date, language, tlp, tlp_display, tlp_source, import_status, review_phase), `summary`, `counts` ({ all, indicators, context_only, entities, relationships } — `indicators` is the report Indicator membership count matching the UI Indicators tab; `all` is the full candidate roster size; use `indicators.total` for roster paging), a paged `indicators` roster of ALL candidates in document order (items: id, value, original_value, type, is_ioc, assessment, role, confidence, section, page_number, evidence_text, occurrence_count, review_status, match_state, ioc_id, ioc_type; default 100, max 500 per call, use indicator_offset to page), `entities` (≤50 report-level co-mentions: id, entity_type, name, description), `relationships` (≤100 explicit links, same shape as threat_context.relationships) and `extraction_quality` ({ status clean|info|warning|high, mode A|B, counts, codes } or null for older reports — a deterministic warning that the Indicators set may be incomplete or contain a suspicious row; it never changes membership). Each roster row carries its OWN role/assessment — use those, not the report title or entity list, to say what a given IOC is in this report. Entities are co-mentioned in the report and do not imply a direct relationship with any indicator unless an explicit relationship or the claim/occurrence evidence of that indicator supports it. Never returns the report body, artifacts or parser internals; reads stored data only, never re-fetches, re-parses or analyzes the report. Read-only: returns persisted TalonHound data and never triggers external/paid enrichment.',
      inputSchema: {
        id: z.string().min(36).max(36).describe('Threat Library report id (uuid)'),
        indicator_limit: z.number().int().min(1).max(500).optional().describe('Indicators per call (default 100, max 500)'),
        indicator_offset: z.number().int().min(0).optional().describe('Indicator offset for paging (default 0)')
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('get_threat_report', ctxFrom(), () => mcpGetThreatReport(deps.pool, args))
  );

  server.registerTool(
    'bulk_lookup_iocs',
    {
      title: 'Bulk lookup IOCs',
      description:
        `Check a batch of extracted IOCs efficiently. Returns existing, missing, and invalid buckets. Maximum ${config.bulkLookupMax} items per request. Uses batched database lookup (not N+1). `
        + 'Existing items carry confidence, classifications (+ `classification_context`), tags, `tag_context`, `report_context_tags`, note and first_seen / last_seen / imported_at (+ *_provenance) with the same semantics as lookup_ioc, plus `matched_via` (`exact` | `file_artifact_alias`), `queried` and `record` — a file hash with no IOC row of its own is found via a proven alias of the same file. Read-only: returns persisted TalonHound data and never triggers external/paid enrichment.',
      inputSchema: {
        iocs: z.array(
          z.union([
            z.string().min(1).max(config.valueMaxChars),
            z.object({
              value: z.string().min(1).max(config.valueMaxChars),
              type: z.enum(['ip', 'domain', 'url', 'hash', 'email']).optional()
            })
          ])
        ).min(1).max(config.bulkLookupMax)
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('bulk_lookup_iocs', ctxFrom(), () => mcpBulkLookupIocs(deps.pool, args, ctxFrom()))
  );

  server.registerTool(
    'list_ioc_sources',
    {
      title: 'List IOC Sources',
      description:
        'List active IOC Sources the authenticated owner may use for import_iocs. Does not expose deleted, archived, inactive, or internal system sources. Read-only: returns persisted TalonHound data and never triggers external/paid enrichment.',
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('list_ioc_sources', ctxFrom(), () => mcpListIocSources(deps.pool, args, ctxFrom()))
  );

  server.registerTool(
    'import_iocs',
    {
      title: 'Import IOCs',
      description:
        `Import IOCs into an existing TalonHound IOC Source using the same manual ingestion path as the GUI. Requires source_id from list_ioc_sources. Set dry_run=true to validate without writing. Maximum ${config.importMax} IOCs. Does not create a special MCP/AI source — use a real IOC Source such as "Threat Hunting".`,
      inputSchema: {
        source_id: z.number().int().positive().describe('Existing IOC Source id'),
        iocs: z.array(
          z.union([
            z.string().min(1).max(config.valueMaxChars),
            z.object({
              value: z.string().min(1).max(config.valueMaxChars),
              type: z.enum(['ip', 'domain', 'url', 'hash', 'email']).optional()
            })
          ])
        ).min(1).max(config.importMax),
        dry_run: z.boolean().optional().describe('When true, validate and resolve without committing'),
        note: z.string().max(2000).optional().describe('Optional note applied to newly created IOCs')
      },
      annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('import_iocs', ctx, async () => {
        const outcome = await mcpImportIocs(deps.pool, args, ctx);
        if (!outcome.error && ctx.audit?.auditSuccess && ctx.req) {
          const actor = mcpActorAuditFields(ctx.mcpAuth, ctx.req.user);
          const body = outcome.body || {};
          await ctx.audit.auditSuccess({
            req: ctx.req,
            action: AUDIT_ACTION.MCP_IOC_IMPORT,
            entityType: AUDIT_ENTITY.IOC_SOURCE,
            entityId: String(body.source?.id || args.source_id),
            entityDisplay: body.source?.name || String(args.source_id),
            severity: AUDIT_SEVERITY.INFO,
            actorUsername: actor.actorUsername,
            actorEmail: actor.actorEmail,
            actorRole: actor.actorRole,
            actorPublicId: actor.actorPublicId,
            source: 'mcp',
            metadata: {
              ...actor.metadataExtras,
              tool: 'import_iocs',
              dry_run: Boolean(args.dry_run),
              source_id: body.source?.id ?? args.source_id,
              source_name: body.source?.name || null,
              submitted: body.submitted,
              created: body.created ?? body.would_create ?? 0,
              already_existing: body.already_existing,
              source_membership_added: body.source_membership_added ?? body.source_membership_would_add ?? 0,
              invalid: body.invalid,
              failed: body.failed ?? 0
            }
          }).catch(() => {});
        }
        return outcome;
      });
    }
  );

  // ---------------------------------------------------------------------------
  // Enrichment: discovery + job status (read) and explicit triggers (action).
  // ---------------------------------------------------------------------------

  const providerIdsSchema = z.union([
    z.literal('all'),
    z.array(z.string().min(1).max(64)).min(1).max(20)
  ]);

  server.registerTool(
    'list_enrichment_providers',
    {
      title: 'List enrichment providers',
      description:
        'List the enrichment providers TalonHound actually supports, from its provider registry: id (use in enrich_ioc `providers`), name, supported_observable_types '
        + '(url coverage for IP/domain providers means the URL host — Derived Infrastructure), external (outbound third-party call that may consume API quota), '
        + 'enabled / configured / triggerable / available, and the automation rate budget. Never exposes API keys or provider configuration. '
        + 'Read-only: never triggers enrichment.',
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async () => withAuth('list_enrichment_providers', ctxFrom(), () => mcpListEnrichmentProviders(deps.pool))
  );

  server.registerTool(
    'enrich_ioc',
    {
      title: 'Enrich IOC (triggers providers)',
      description:
        'ACTION: triggers external enrichment for ONE existing IOC and may consume provider API quota. Requires mcp:enrichment:write and an analyst/admin owner. '
        + '`ioc_id` is the IOC public_id (UUID) from lookup_ioc / search_iocs / get_ioc_context (numeric id also accepted); TalonHound resolves the stored observable and type — '
        + 'callers never pass values, URLs or provider endpoints. `providers` = "all" (every enabled provider applicable to the IOC type, incl. URL-host Derived Infrastructure) '
        + 'or provider ids from list_enrichment_providers. Without force_refresh a provider whose stored result is still fresh is skipped (`skipped_fresh`, no external call); '
        + 'force_refresh=true refreshes anyway but never bypasses provider rate limits, cooldowns or role rules (some providers allow forced refresh for admin owners only → `forbidden`). '
        + 'Runs as a background job: returns job_id + per-provider status (queued, running, completed, skipped_fresh, deduplicated = joined an identical in-flight request, '
        + 'unsupported, provider_unavailable, rate_limited, forbidden, failed); optional wait_seconds blocks briefly for completion. Job status: completed / partially_completed / failed. '
        + 'Results are persisted through the normal TalonHound pipeline — read them with get_ioc_context. Every trigger is audited with MCP provenance.',
      inputSchema: {
        ioc_id: z.union([z.string().min(1).max(64), z.number().int().positive()]).describe('IOC public_id (UUID) or numeric id'),
        providers: providerIdsSchema.optional().describe('"all" (default) or provider ids from list_enrichment_providers'),
        force_refresh: z.boolean().optional().describe('Refresh even when a fresh stored result exists (default false)'),
        wait_seconds: z.number().int().min(0).max(config.enrichWaitMaxSeconds).optional()
          .describe(`Wait up to this many seconds for the job to finish (default 0, max ${config.enrichWaitMaxSeconds})`)
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('enrich_ioc', ctx, () => mcpEnrichIocs(deps.pool, args, ctx, { bulk: false }));
    }
  );

  server.registerTool(
    'bulk_enrich_iocs',
    {
      title: 'Bulk enrich IOCs (triggers providers)',
      description:
        `ACTION: triggers external enrichment for up to ${config.enrichBulkMax} existing IOCs in one background job and may consume provider API quota. `
        + 'Requires mcp:enrichment:write and an analyst/admin owner. Same semantics as enrich_ioc (TalonHound-resolved IOC types, freshness skip, force_refresh rules, '
        + `deduplication, per-provider status). Hard limits: ${config.enrichBulkMax} IOCs and ${config.enrichMaxOperations} provider operations (IOCs × providers that would actually run) per call — `
        + 'larger sets must be chunked deliberately; never use this to enrich the whole inventory. Provider calls are paced by per-provider automation budgets, so large jobs take minutes: '
        + 'poll get_enrichment_job, then read results with get_ioc_context.',
      inputSchema: {
        ioc_ids: z.array(z.union([z.string().min(1).max(64), z.number().int().positive()]))
          .min(1).max(config.enrichBulkMax).describe('IOC public_ids (UUID) or numeric ids'),
        providers: providerIdsSchema.optional().describe('"all" (default) or provider ids from list_enrichment_providers'),
        force_refresh: z.boolean().optional().describe('Refresh even when fresh stored results exist (default false)'),
        wait_seconds: z.number().int().min(0).max(config.enrichWaitMaxSeconds).optional()
          .describe(`Wait up to this many seconds for the job to finish (default 0, max ${config.enrichWaitMaxSeconds})`)
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('bulk_enrich_iocs', ctx, () => mcpEnrichIocs(deps.pool, args, ctx, { bulk: true }));
    }
  );

  server.registerTool(
    'get_enrichment_job',
    {
      title: 'Get enrichment job',
      description:
        'Status of an enrichment job created by enrich_ioc / bulk_enrich_iocs (same owner only): job status (queued, running, completed, partially_completed, failed), '
        + 'per-IOC, per-provider status with error_code / message / last_enriched_at, and a status summary. Deduplicated items show the status of the in-flight request they joined. '
        + 'Read-only: never triggers enrichment. Read the enrichment itself with get_ioc_context.',
      inputSchema: {
        job_id: z.string().min(36).max(36).describe('Enrichment job id (uuid)')
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('get_enrichment_job', ctx, () => mcpGetEnrichmentJob(deps.pool, args, ctx));
    }
  );

  // ---------------------------------------------------------------------------
  // Tags: catalog (read) and analyst tag assignments (action).
  // ---------------------------------------------------------------------------

  const tagNamesSchema = z.array(z.string().min(1).max(100)).min(1).max(config.tagWriteMax);

  server.registerTool(
    'list_tags',
    {
      title: 'List tags',
      description:
        'List the enabled TalonHound tag catalog — the tags an analyst can assign on IOC Details (name, category, description). '
        + 'add_ioc_tags only accepts names from this catalog. Optional `query` = case-insensitive name contains filter. '
        + `Bounded (max ${config.tagListMax}); \`truncated\` = more tags match, narrow the query. Requires an analyst/admin owner. `
        + 'Read-only: never changes tags and never triggers external/paid enrichment.',
      inputSchema: {
        query: z.string().max(100).optional().describe('Tag name contains filter (case-insensitive)'),
        limit: z.number().int().min(1).max(config.tagListMax).optional()
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('list_tags', ctx, () => mcpListTags(deps.pool, args, ctx));
    }
  );

  server.registerTool(
    'list_malware_families',
    {
      title: 'List malware families',
      description:
        'List the active TalonHound Malware Families catalog (canonical name, slug, aliases, description) — the same catalog the IOC Details malware-family picker uses. '
        + 'The catalog ships pre-populated with MITRE ATT&CK Enterprise malware (ATT&CK "malware" software only; ATT&CK tools are not included) plus analyst-created families; '
        + '`references` carries official reference identities (source=mitre-attack, external_id e.g. S0367, url). A catalog entry is a known reference entity, NOT evidence that any IOC belongs to it. '
        + 'Optional `query` = case-insensitive contains filter on name or alias, or an exact ATT&CK software id (e.g. "S0367"); results are relevance ordered (exact name/alias first). '
        + `Bounded (max ${config.malwareFamilyListMax} per call); page with \`offset\` / \`next_offset\`; \`truncated\` = more families match; \`total_matches\` = all matching families. Requires an analyst/admin owner. `
        + 'Read-only: never creates catalog entries, never changes IOC associations, and never triggers external/paid enrichment. '
        + 'IOC associations (analyst vs AlienVault OTX source-reported provenance) are on get_ioc_context.malware_families.',
      inputSchema: {
        query: z.string().max(100).optional().describe('Name or alias contains filter (case-insensitive), or exact ATT&CK id such as S0367'),
        limit: z.number().int().min(1).max(config.malwareFamilyListMax).optional(),
        offset: z.number().int().min(0).max(100000).optional().describe('Paging offset (use next_offset from the previous call)')
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('list_malware_families', ctx, () => mcpListMalwareFamilies(deps.pool, args, ctx));
    }
  );

  server.registerTool(
    'list_iocs_by_malware_family',
    {
      title: 'List IOCs by malware family',
      description:
        'Malware Family → IOC discovery: the unique IOCs TalonHound associates with one malware family, e.g. "which IOCs are associated with SpyEye?" or '
        + '"Cobalt Strike-related IPs and domains reported by OTX". Identify the family with exactly one of: `malware_family_id` (catalog uuid, preferred — from list_malware_families), '
        + '`malware_family` (exact canonical name, slug or alias — e.g. "Geodo" resolves to Emotet; ambiguous names are rejected with candidates, never fuzzy-matched), '
        + 'or `source_label` (a raw source-reported label that is NOT in the catalog, e.g. an OTX Pulse malware_families value; if a name is not a catalog family but such a label exists, the error says so). '
        + 'Associations combine analyst-managed links and CURRENT source-reported assertions (AlienVault OTX Pulse metadata, publisher report evidence). '
        + '`scope` (preferred, same as the UI) = all (default, unique union) | direct (a source explicitly ties the IOC to the family, e.g. a publisher IOC table row) | '
        + 'context (the IOC is in a source Pulse whose metadata names the family — context, NOT proof of a sample) | analyst (analyst attribution). '
        + 'An IOC can be in several scopes, so all != direct + context + analyst; a scope filter keeps all of a matching IOC\'s evidence. '
        + 'Legacy filters: `attribution_origin` = all | analyst | source; `association` = all | pulse_context | direct (ignored when `scope` is set). '
        + '`lifecycle` = current (default) | historical (withdrawn/stale source assertions only, never mixed into current). '
        + '`observable_type` filters (ip, ipv6, domain, url, hash = md5/sha1/sha256, or a specific hash type). `status` = all (default) | active | expired | suppressed | disabled. '
        + 'Results are deduplicated by IOC (type+value): one IOC in many Pulses counts once (`source_assertions` / `source_references` give the evidence volume). '
        + '`summary` has scopes {all, direct, context, analyst} (unique IOCs, overlapping), all_unique / analyst_unique / source_unique, pulse_context_unique, direct_unique, otx_pulses, by_type. '
        + 'Each IOC item: id, public_id, value, type, status, confidence, last_seen_at, relationship_scopes, attribution (analyst | source_reported | mixed), association_kinds, reported_labels (as the source wrote them), source_names, evidence (≤3 assertions, direct first: source/pulse id/title/url). '
        + 'Bounded: limit ≤ 100 (default 25), page with offset / next_offset. Read-only: never changes associations or the catalog and never triggers enrichment; use get_ioc_context for full IOC detail. Requires an analyst/admin owner.',
      inputSchema: {
        malware_family_id: z.string().max(64).optional().describe('Catalog malware family uuid (preferred)'),
        malware_family: z.string().max(128).optional().describe('Exact canonical name, slug or alias (no fuzzy matching)'),
        source_label: z.string().max(128).optional().describe('Raw source-reported malware family label (for labels not in the catalog)'),
        observable_type: z.union([z.string().max(64), z.array(z.string().max(16)).max(10)]).optional()
          .describe('ip | ipv6 | domain | url | hash | md5 | sha1 | sha256 (comma list or array)'),
        scope: z.enum(['all', 'direct', 'context', 'analyst']).optional()
          .describe('Relationship scope (unique IOCs; scopes overlap): all | direct | context | analyst'),
        attribution_origin: z.enum(['all', 'analyst', 'source']).optional(),
        association: z.enum(['all', 'pulse_context', 'direct']).optional(),
        lifecycle: z.enum(['current', 'historical']).optional(),
        status: z.enum(['all', 'active', 'expired', 'suppressed', 'disabled']).optional(),
        limit: z.number().int().min(1).max(100).optional(),
        offset: z.number().int().min(0).max(10000).optional()
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('list_iocs_by_malware_family', ctx, () => mcpListIocsByMalwareFamily(deps.pool, args));
    }
  );

  server.registerTool(
    'add_ioc_tags',
    {
      title: 'Add IOC tags',
      description:
        'ACTION: add analyst tags to ONE existing IOC — the same write as adding a tag on IOC Details (origin `manual`). '
        + 'Requires mcp:tags:write and an analyst/admin owner. `ioc_id` = IOC public_id (UUID) from lookup_ioc / search_iocs / get_ioc_context (numeric id also accepted). '
        + `\`tags\` = 1-${config.tagWriteMax} existing, enabled tag names from list_tags (matched case-insensitively). All-or-nothing: if any name is unknown or disabled, `
        + 'nothing is changed (error TAG_NOT_ALLOWED) — MCP never creates catalog tags or re-enables disabled ones. Idempotent: tags already assigned by an analyst are reported in `already_present`. '
        + 'Returns `added`, `already_present` and the resulting effective IOC `tags` / `tags_detail`. Each added tag is audited (ioc.tag.added) with MCP provenance.',
      inputSchema: {
        ioc_id: z.union([z.string().min(1).max(64), z.number().int().positive()]).describe('IOC public_id (UUID) or numeric id'),
        tags: tagNamesSchema.describe('Tag names from list_tags')
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('add_ioc_tags', ctx, () => mcpAddIocTags(deps.pool, args, ctx));
    }
  );

  server.registerTool(
    'remove_ioc_tags',
    {
      title: 'Remove IOC tags',
      description:
        'ACTION: remove analyst tags (origin `manual`) from ONE existing IOC — the same rule as removing a tag on IOC Details. '
        + 'Requires mcp:tags:write and an analyst/admin owner. Source/feed (integration) tags and Threat Library report tags are never removed: they are reported in '
        + '`not_removable` with their origins; names the IOC does not carry are in `not_assigned`. Returns `removed` and the resulting effective IOC `tags` / `tags_detail`. '
        + 'Each removed tag is audited (ioc.tag.removed) with MCP provenance.',
      inputSchema: {
        ioc_id: z.union([z.string().min(1).max(64), z.number().int().positive()]).describe('IOC public_id (UUID) or numeric id'),
        tags: tagNamesSchema.describe('Tag names to remove')
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('remove_ioc_tags', ctx, () => mcpRemoveIocTags(deps.pool, args, ctx));
    }
  );

  // ---------------------------------------------------------------------------
  // Threat Library: URL import (action) and processing status (read).
  // ---------------------------------------------------------------------------

  server.registerTool(
    'threat_library_import_url',
    {
      title: 'Import Threat Library report from URL',
      description:
        'ACTION: import a public threat-intelligence report into the TalonHound Threat Library by URL — the same operation as Threat Library → Import Intelligence → URL → Start Import. '
        + 'Requires mcp:ioc:read + mcp:threat_library:import and an analyst/admin owner. `url` must be a public http(s) URL: localhost, private/link-local/metadata addresses, '
        + 'single-label hosts, embedded credentials and non-http(s) schemes are rejected (INVALID_URL), and the background fetch re-checks every redirect hop with DNS pinning. '
        + 'Duplicates use the UI identity (canonical URL): if the report is already in the library nothing is fetched or queued and `outcome` = `already_exists` with the existing `report_id`. '
        + 'Otherwise `outcome` = `import_started`: a report and an analyze job are created and queued for the normal Threat Library worker (fetch → extraction → analysis); '
        + 'the response carries report_id, job_id and the persisted processing state (`report.review_phase` preparing | review_ready | finalized | failed, import/analysis status, job status). '
        + 'A queued job is NOT a finished import: poll get_threat_library_import_status until `ingestion_complete` or `ingestion_failed`, then read the report with get_threat_report / threat_library_get_review. '
        + 'A URL that serves a PDF is extracted with the PDF extractor and the PDF is retained with the report, as in the UI. '
        + 'Never auto-approves IOC candidates and never runs Create IOCs or finalize — those are separate MCP tools (threat_library_review_iocs / threat_library_create_iocs / threat_library_finalize_report) that require explicit analyst decisions and mcp:threat_library:write. Audited as the UI import events with MCP provenance.',
      inputSchema: {
        url: z.string().min(1).max(config.valueMaxChars).describe('Public http(s) URL of the threat report')
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('threat_library_import_url', ctx, () => mcpThreatLibraryImportUrl(deps.pool, args, ctx, {
        threatLibraryQueue: deps.threatLibraryQueue || null
      }));
    }
  );

  server.registerTool(
    'get_threat_library_import_status',
    {
      title: 'Get Threat Library import status',
      description:
        'Processing state of one Threat Library report (e.g. the report_id returned by threat_library_import_url): '
        + '`report` (title, source_url, import_status, analysis_status, review_phase preparing | review_ready | finalized | failed, `failure` {stage, code, reason} when failed), '
        + '`latest_job` (id, job_type, status, stage, dispatched_to_worker, error_message, created_at, finished_at), and flags `ingestion_complete` (analysis produced the reviewable set), '
        + '`ingestion_failed` and `readable_with_get_threat_report`. Read-only: persisted status only; never re-fetches, retries or analyzes a report.',
      inputSchema: {
        report_id: z.string().min(36).max(36).describe('Threat Library report id (uuid)')
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('get_threat_library_import_status', ctxFrom(), () => mcpGetThreatLibraryImportStatus(deps.pool, args))
  );

  // ---------------------------------------------------------------------------
  // Threat Library: report catalog discovery (read-only, report source URLs).
  // ---------------------------------------------------------------------------

  const catalogBound = z.string().min(1).max(64);
  const oneOrMany = (values) => z.union([z.enum(values), z.array(z.enum(values)).min(1).max(values.length)]);

  server.registerTool(
    'threat_library_list_reports',
    {
      title: 'List Threat Library reports',
      description:
        'Read-only catalog of reports already imported into the Threat Library — use it before recommending new imports. '
        + 'Each item: report_id, title, publisher (report source name), source_type, source_url (stored original), source_url_identity (canonical import identity), tlp, '
        + 'imported_at (when TalonHound imported it — persisted, drives import order), published_at / published_date / published_at_precision (original publication; null when unknown), '
        + 'import_status, analysis_status, review_phase (preparing | review_ready | finalized | failed), finalized, finalized_at, processing_state (processing | needs_review | complete | failed), '
        + 'fully_processed, requires_review, requires_further_processing, next_action and failure {stage, code} when failed. A failed or still-in-review report exists but is not fully processed. '
        + 'Filters (AND): imported_from / imported_to and published_from / published_to take a UTC day (YYYY-MM-DD = the whole UTC day, so from=to=day lists one day) or an ISO-8601 timestamp (inclusive; no offset = UTC); '
        + 'a published_* filter excludes reports without a publication date. publisher = case-insensitive contains match on the publisher; '
        + `import_status (${CATALOG_IMPORT_STATUSES.join('|')}) and review_phase (${CATALOG_REVIEW_PHASES.join('|')}) take one value or a list. `
        + `sort: ${CATALOG_SORTS.join(' | ')} (default imported_desc = newest imported first; published sorts put unknown dates last); ties always break on import time then id, so paging is stable. `
        + `limit default ${CATALOG_DEFAULT_LIMIT}, max ${CATALOG_MAX_LIMIT}; pass next_cursor back as cursor with the SAME filters and sort while has_more is true. `
        + 'Examples: latest report = limit 1; reports imported on a day = imported_from=imported_to=YYYY-MM-DD. '
        + 'Never returns report bodies, summaries, extracted IOCs or candidates; never imports, refreshes, reviews or finalizes anything.',
      inputSchema: {
        imported_from: catalogBound.optional().describe('Imported at or after: UTC day YYYY-MM-DD or ISO-8601 timestamp'),
        imported_to: catalogBound.optional().describe('Imported at or before: UTC day (whole day included) or ISO-8601 timestamp'),
        published_from: catalogBound.optional().describe('Published at or after: UTC day or ISO-8601 timestamp'),
        published_to: catalogBound.optional().describe('Published at or before: UTC day (whole day included) or ISO-8601 timestamp'),
        publisher: z.string().min(1).max(CATALOG_PUBLISHER_MAX_LENGTH).optional().describe('Publisher contains (case-insensitive)'),
        import_status: oneOrMany(CATALOG_IMPORT_STATUSES).optional().describe('Persisted import_status value(s)'),
        review_phase: oneOrMany(CATALOG_REVIEW_PHASES).optional().describe('Review phase value(s)'),
        sort: z.enum(CATALOG_SORTS).optional().describe('Default imported_desc'),
        limit: z.number().int().min(1).max(CATALOG_MAX_LIMIT).optional().describe(`Page size (default ${CATALOG_DEFAULT_LIMIT}, max ${CATALOG_MAX_LIMIT})`),
        cursor: z.string().min(1).max(1024).optional().describe('next_cursor from the previous page (same filters and sort)')
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
    },
    async (args) => withAuth('threat_library_list_reports', ctxFrom(), () => mcpThreatLibraryListReports(deps.pool, args))
  );

  server.registerTool(
    'threat_library_check_report_urls',
    {
      title: 'Check report URLs against the Threat Library',
      description:
        `Read-only batch check whether report SOURCE URLs (articles / advisories / PDFs by URL — not URL IOCs) are already in the Threat Library. Up to ${CATALOG_URL_CHECK_MAX} URLs per call; results keep input order (each carries its \`index\`). `
        + 'Matching uses the exact import identity of threat_library_import_url: normalized_url = canonical form (scheme and host lowercased, default port, fragment, credentials, empty `?` and one trailing path slash dropped; '
        + 'http vs https, path case and the query string are kept, so those variants are different reports) compared against active URL-imported reports (match_basis import_identity) '
        + 'and against the stored source_url of active non-URL reports such as a PDF upload of the same article (match_basis source_url, same canonical form; import dedup does not see these). '
        + 'Per URL: queried_url, normalized_url, valid (+ invalid_reason empty | not_http_url), exists, match_count, ambiguous, import_would_deduplicate (threat_library_import_url would answer already_exists), matched_report_id (only when exactly one report matches), '
        + 'finalized (true only when every match is finalized), requires_further_processing, requires_review, report (the single match) and matches[] '
        + `(all matching reports, oldest import first, ≤${CATALOG_URL_MATCHES_MAX}; same item shape as threat_library_list_reports plus match_basis: report_id, title, publisher, source_type, source_url, imported_at, published_at, import_status, analysis_status, review_phase, finalized, processing_state, next_action …). `
        + 'When several reports share one identity, ambiguous=true and matched_report_id=null — read matches (threat_library_import_url resolves such a duplicate to the oldest). '
        + 'A failed, still-processing or review-pending report counts as existing (exists=true) but not finalized: do not re-import it — it needs processing or analyst review. '
        + '`summary` totals the batch. Never fetches the URLs, never imports, refreshes, reviews or finalizes anything, and returns no IOCs or report content.',
      inputSchema: {
        urls: z.array(z.string().max(config.valueMaxChars).nullable())
          .min(1).max(CATALOG_URL_CHECK_MAX)
          .describe(`Report source URLs (1–${CATALOG_URL_CHECK_MAX}); empty/null entries are answered as invalid`)
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
    },
    async (args) => withAuth('threat_library_check_report_urls', ctxFrom(), () => mcpThreatLibraryCheckReportUrls(deps.pool, args))
  );

  // ---------------------------------------------------------------------------
  // Threat Library: post-import review lifecycle (same services as the UI).
  // ---------------------------------------------------------------------------

  const selectionSchema = z.object({
    mode: z.enum(['all_matching', 'explicit']).describe('all_matching resolves the filter server-side; explicit uses candidate_ids'),
    filters: z.object({
      tab: z.string().min(1).max(64).optional(),
      source: z.enum(['all', 'original', 'linked', 'linked_only']).optional(),
      match: z.enum(['all', 'existing', 'new']).optional(),
      type: z.enum(['all', 'ip', 'domain', 'url', 'hash', 'cidr', 'email']).optional(),
      result: z.enum(['all', 'created', 'already_existing', 'unsupported', 'not_created']).optional(),
      search: z.string().max(200).optional()
    }).optional(),
    excluded_candidate_ids: z.array(z.union([z.number().int().positive(), z.string().min(1).max(64)])).max(10000).optional(),
    scope_token: z.string().regex(/^[a-f0-9]{64}$/).optional()
  }).strict().optional();

  const candidateIdsSchema = z.array(z.union([
    z.number().int().positive(),
    z.string().min(1).max(64)
  ])).max(50000).optional().describe(
    'Candidate ids from threat_library_get_review (UUID `id` or numeric `candidate_id`). Required for explicit review/create — never defaults to all extracted observables.'
  );

  server.registerTool(
    'threat_library_get_review',
    {
      title: 'Get Threat Library review state',
      description:
        'Read-only Threat Library report review surface for one report_id (after ingestion_complete): '
        + 'report metadata, review_phase, authoritative counts (all / indicators / total_unique / linked_only / context_only / pending / approved / pending_actionable / creatable), '
        + 'linked IOC Sources with lifecycle, extraction_quality warnings, gates (create_iocs_permitted / finalize_permitted / finalize_blockers), '
        + 'and a paged candidate list with review_decision, indicator membership, linked-source provenance, create_eligibility and publisher evidence. '
        + 'Optional filters: review_status (' + REVIEW_STATUS_FILTERS.join('|') + '), membership (all|union|indicators|pending_actionable|creatable|linked_only). '
        + 'Persisted data only — same membership and counters as the UI. Use report_revision on subsequent mutations to reject stale applies.',
      inputSchema: {
        report_id: z.string().min(36).max(36).describe('Threat Library report id (uuid)'),
        review_status: z.enum(REVIEW_STATUS_FILTERS).optional().describe('Filter candidates by review decision'),
        membership: z.enum(['all', 'union', 'indicators', 'pending_actionable', 'creatable', 'linked_only']).optional(),
        limit: z.number().int().min(1).max(500).optional().describe('Candidate page size (default 100, max 500)'),
        offset: z.number().int().min(0).optional().describe('Candidate page offset')
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('threat_library_get_review', ctxFrom(), () => mcpThreatLibraryGetReview(deps.pool, args))
  );

  server.registerTool(
    'threat_library_get_workflow_status',
    {
      title: 'Get Threat Library workflow status',
      description:
        'Read-only consolidated lifecycle status for one report: conceptual stages import → extraction → review → create_iocs → finalize mapped to persisted review_phase / pending_actionable / creatable / finalize gates. '
        + 'Returns current_stage, completed_stages, remaining_actions (with tool names), blockers and next_steps. Safe to poll. Never mutates.',
      inputSchema: {
        report_id: z.string().min(36).max(36).describe('Threat Library report id (uuid)')
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('threat_library_get_workflow_status', ctxFrom(), () => mcpThreatLibraryGetWorkflowStatus(deps.pool, args))
  );

  server.registerTool(
    'threat_library_review_iocs',
    {
      title: 'Review Threat Library IOC candidates',
      description:
        'ACTION: apply analyst review decisions to Threat Library candidates — same service as POST /api/threat-library/reports/:id/review. '
        + 'Requires mcp:threat_library:write and analyst/admin owner. action = ' + REVIEW_ACTIONS.join('|') + '. '
        + 'approve / context_only / ignore require explicit candidate_ids (UUID or numeric) or an all_matching selection (commit needs scope_token from a prior dry_run). '
        + 'Never auto-approves every extracted observable. Context Only and ignored rows stay excluded from Create IOCs. '
        + 'dry_run/preview=true reports eligible/skipped without writing, including promote_eligibility (promotable, blocked_class, reason, publisher evidence). '
        + 'promote_to_ioc refuses connectivity checks, generic references, documentation addresses, placeholders, and provider infrastructure that is only mentioned. '
        + 'A narrative operational value requires corroboration (audited, min 12 characters). Publisher assertion of that exact observable does not. '
        + 'Optional expected_revision (from threat_library_get_review) rejects stale applies (STALE_REPORT). '
        + 'Audited as the UI review events with MCP provenance.',
      inputSchema: {
        report_id: z.string().min(36).max(36).describe('Threat Library report id (uuid)'),
        action: z.enum(REVIEW_ACTIONS).describe('Review action'),
        candidate_ids: candidateIdsSchema,
        selection: selectionSchema,
        dry_run: z.boolean().optional().describe('When true, preview only (no writes)'),
        preview: z.boolean().optional().describe('Alias of dry_run'),
        corroboration: z.string().max(500).optional().describe('Required when promote_eligibility.requires_corroboration is true. Stored on the candidate and audited. Does not override a blocked class.'),
        expected_revision: z.string().min(1).max(128).optional().describe('report_revision from threat_library_get_review')
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('threat_library_review_iocs', ctx, () => mcpThreatLibraryReviewIocs(deps.pool, args, ctx));
    }
  );

  server.registerTool(
    'threat_library_create_iocs',
    {
      title: 'Create IOCs from approved Threat Library indicators',
      description:
        'ACTION: Create IOCs — the same backend path as the Threat Library Create IOCs button (applyCandidateReviewActions action=create_iocs). '
        + 'Requires mcp:threat_library:write and analyst/admin owner. Processes only analyst-approved, creatable Indicators (union membership including linked IOC Sources); '
        + 'pending / ignored / Context Only are never created; a CIDR Indicator becomes an ip / ipv6 network IOC that keeps its prefix (never expanded to hosts). Requires explicit candidate_ids or all_matching selection — never defaults to every extracted observable. '
        + 'confirm=true commits; omit confirm or dry_run=true for preview. Idempotent: existing IOCs are reused (already_existing), not duplicated. '
        + 'Returns newly_created_count vs existing_reused_count, skipped/failed reasons, operation_id. Concurrent Create IOCs on the same report returns create_iocs_in_progress.',
      inputSchema: {
        report_id: z.string().min(36).max(36).describe('Threat Library report id (uuid)'),
        candidate_ids: candidateIdsSchema,
        selection: selectionSchema,
        confirm: z.boolean().optional().describe('Must be true to commit Create IOCs (default is preview)'),
        dry_run: z.boolean().optional().describe('When true, preview only'),
        operation_id: z.string().uuid().optional().describe('Optional idempotency / correlation id'),
        expected_revision: z.string().min(1).max(128).optional()
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('threat_library_create_iocs', ctx, () => mcpThreatLibraryCreateIocs(deps.pool, args, ctx));
    }
  );

  server.registerTool(
    'threat_library_finalize_report',
    {
      title: 'Finalize Threat Library report',
      description:
        'ACTION: finalize a Threat Library report — same finalizeReport service as POST /api/threat-library/reports/:id/finalize. '
        + 'Requires mcp:threat_library:write and analyst/admin owner. Blocked while any actionable Indicator is still pending (pending_review_remaining) or the report is not review-ready. '
        + 'Context Only / ignored / non-actionable rows do not block. Extraction quality warnings do not block (same as UI). '
        + 'dry_run=true returns would_finalize + blockers without writing. Never force-finalizes via direct status updates.',
      inputSchema: {
        report_id: z.string().min(36).max(36).describe('Threat Library report id (uuid)'),
        dry_run: z.boolean().optional().describe('When true, readiness check only'),
        expected_revision: z.string().min(1).max(128).optional()
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('threat_library_finalize_report', ctx, () => mcpThreatLibraryFinalizeReport(deps.pool, args, ctx));
    }
  );

  server.registerTool(
    'threat_library_review_ioc_source',
    {
      title: 'Inspect, approve, or dismiss a linked IOC Source',
      description:
        'ACTION: inspect / approve / dismiss a publisher-linked IOC Source on a Threat Library report — same paths as the UI IOC Source buttons. '
        + 'Requires mcp:threat_library:write and analyst/admin owner. report_id + source_id (from threat_library_get_review.linked_ioc_sources). '
        + 'Discovered packs must be inspected before approve (approve while discovered returns invalid_source_transition). '
        + 'inspect queues preview fetch; approve (after inspected) queues extract and may include selected_paths; dismiss records intentional omission. '
        + 'Poll threat_library_get_review / get_threat_library_import_status for lifecycle and new candidates.',
      inputSchema: {
        report_id: z.string().min(36).max(36).describe('Threat Library report id (uuid)'),
        source_id: z.string().min(36).max(36).describe('Linked IOC Source public id (uuid)'),
        action: z.enum(['inspect', 'approve', 'dismiss']).describe('inspect queues preview; approve queues extract; dismiss omits the pack'),
        selected_paths: z.array(z.string().min(1).max(1024)).max(500).optional(),
        reason: z.string().min(12).max(1000).optional().describe('Dismiss: the evidence that this link is not the report\'s package. Required to finalize a newly imported report.')
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('threat_library_review_ioc_source', ctx, () => mcpThreatLibraryReviewIocSource(deps.pool, args, ctx, {
        threatLibraryQueue: deps.threatLibraryQueue || null
      }));
    }
  );

  server.registerTool(
    'list_published_feeds',
    {
      title: 'List Published Feeds',
      description:
        'List Published Feed definitions (id, name, filter_mode, status, item counts). '
        + 'Requires mcp:published_feeds:read. Never returns access keys or secrets. Read-only.',
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async () => withAuth('list_published_feeds', ctxFrom(), () => mcpListPublishedFeeds(deps.pool))
  );

  server.registerTool(
    'get_published_feed',
    {
      title: 'Get Published Feed',
      description:
        'Get one Published Feed definition by numeric id, including curated_ioc_public_ids when filter_mode=curated. '
        + 'Requires mcp:published_feeds:read. Never returns access keys or secrets.',
      inputSchema: {
        id: z.union([z.number().int().positive(), z.string().min(1)]).describe('Published Feed numeric id')
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('get_published_feed', ctxFrom(), () => mcpGetPublishedFeed(deps.pool, args))
  );

  server.registerTool(
    'preview_published_feed',
    {
      title: 'Preview Published Feed Membership',
      description:
        'Read-only membership preview for a proposed feed definition OR an existing feed_id. '
        + 'Same WHERE builders as generation (basic / query / curated). Never writes and never regenerates. '
        + 'Optional compare_to_feed_id returns added/removed/unchanged_count. Requires mcp:published_feeds:read.',
      inputSchema: {
        feed_id: z.union([z.number().int().positive(), z.string().min(1)]).optional()
          .describe('Preview an existing feed by id'),
        filter_mode: z.enum(['basic', 'query', 'curated']).optional(),
        advanced_query: z.string().max(20000).optional(),
        curated_ioc_public_ids: z.array(z.string().uuid()).max(5000).optional(),
        curated_iocs: z.array(z.object({
          public_id: z.string().uuid(),
          reason: z.string().max(2000).optional()
        })).max(5000).optional(),
        ioc_types: z.array(z.string()).max(4).optional(),
        time_window: z.string().optional(),
        include_feed_keys: z.array(z.string()).max(500).optional(),
        include_tags: z.array(z.string()).max(100).optional(),
        exclude_tags: z.array(z.string()).max(100).optional(),
        exclude_false_positive: z.boolean().optional(),
        exclude_expired: z.boolean().optional(),
        min_confidence: z.number().optional(),
        limit: z.number().int().min(1).max(200).optional(),
        offset: z.number().int().min(0).optional(),
        compare_to_feed_id: z.union([z.number().int().positive(), z.string().min(1)]).optional()
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('preview_published_feed', ctxFrom(), () => mcpPreviewPublishedFeed(deps.pool, args))
  );

  server.registerTool(
    'get_published_feed_membership',
    {
      title: 'Get Published Feed Membership',
      description:
        'Paginated live membership evaluation for one Published Feed (same path as preview). '
        + 'Includes refresh/status fields from the feed row. Requires mcp:published_feeds:read.',
      inputSchema: {
        id: z.union([z.number().int().positive(), z.string().min(1)]).describe('Published Feed numeric id'),
        limit: z.number().int().min(1).max(200).optional(),
        offset: z.number().int().min(0).optional()
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false }
    },
    async (args) => withAuth('get_published_feed_membership', ctxFrom(), () => mcpGetPublishedFeedMembership(deps.pool, args))
  );

  server.registerTool(
    'create_published_feed',
    {
      title: 'Create Published Feed',
      description:
        'Create a Published Feed (basic / query / curated). Requires mcp:published_feeds:write and an ADMIN owner. '
        + 'Set dry_run=true to validate without writing. Audited as FEED_CREATED with MCP provenance. '
        + 'Does not create access keys.',
      inputSchema: {
        name: z.string().min(1).max(200),
        description: z.string().max(4000).optional().nullable(),
        enabled: z.boolean().optional(),
        filter_mode: z.enum(['basic', 'query', 'curated']).optional(),
        advanced_query: z.string().max(20000).optional().nullable(),
        curated_ioc_public_ids: z.array(z.string().uuid()).max(5000).optional(),
        curated_iocs: z.array(z.object({
          public_id: z.string().uuid(),
          reason: z.string().max(2000).optional()
        })).max(5000).optional(),
        ioc_types: z.array(z.string()).max(4).optional(),
        formats: z.array(z.enum(['txt', 'json', 'stix'])).min(1).max(3).optional(),
        time_window: z.string().optional(),
        include_feed_keys: z.array(z.string()).max(500).optional(),
        include_tags: z.array(z.string()).max(100).optional(),
        exclude_tags: z.array(z.string()).max(100).optional(),
        exclude_false_positive: z.boolean().optional(),
        exclude_expired: z.boolean().optional(),
        min_confidence: z.number().optional().nullable(),
        max_items: z.number().int().positive().optional().nullable(),
        refresh_interval_minutes: z.number().int().min(5).optional(),
        include_source_metadata: z.boolean().optional(),
        include_classification: z.boolean().optional(),
        include_enrichment: z.boolean().optional(),
        dry_run: z.boolean().optional().describe('When true, validate without writing')
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('create_published_feed', ctx, () => mcpCreatePublishedFeed(deps.pool, args, ctx));
    }
  );

  server.registerTool(
    'update_published_feed',
    {
      title: 'Update Published Feed',
      description:
        'Update a Published Feed definition. Requires mcp:published_feeds:write and an ADMIN owner. '
        + 'For curated mode, providing curated_iocs / curated_ioc_public_ids replaces the membership set. '
        + 'dry_run=true validates without writing. Audited as FEED_UPDATED with MCP provenance.',
      inputSchema: {
        id: z.union([z.number().int().positive(), z.string().min(1)]),
        name: z.string().min(1).max(200).optional(),
        description: z.string().max(4000).optional().nullable(),
        enabled: z.boolean().optional(),
        filter_mode: z.enum(['basic', 'query', 'curated']).optional(),
        advanced_query: z.string().max(20000).optional().nullable(),
        curated_ioc_public_ids: z.array(z.string().uuid()).max(5000).optional(),
        curated_iocs: z.array(z.object({
          public_id: z.string().uuid(),
          reason: z.string().max(2000).optional()
        })).max(5000).optional(),
        ioc_types: z.array(z.string()).max(4).optional(),
        formats: z.array(z.enum(['txt', 'json', 'stix'])).min(1).max(3).optional(),
        time_window: z.string().optional(),
        include_feed_keys: z.array(z.string()).max(500).optional(),
        include_tags: z.array(z.string()).max(100).optional(),
        exclude_tags: z.array(z.string()).max(100).optional(),
        exclude_false_positive: z.boolean().optional(),
        exclude_expired: z.boolean().optional(),
        min_confidence: z.number().optional().nullable(),
        max_items: z.number().int().positive().optional().nullable(),
        refresh_interval_minutes: z.number().int().min(5).optional(),
        include_source_metadata: z.boolean().optional(),
        include_classification: z.boolean().optional(),
        include_enrichment: z.boolean().optional(),
        dry_run: z.boolean().optional()
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('update_published_feed', ctx, () => mcpUpdatePublishedFeed(deps.pool, args, ctx));
    }
  );

  server.registerTool(
    'regenerate_published_feed',
    {
      title: 'Regenerate Published Feed',
      description:
        'Force-regenerate a Published Feed snapshot. Requires mcp:published_feeds:write and an ADMIN owner. '
        + 'Audited as FEED_RUN_TRIGGERED with MCP provenance. Does not expose access keys.',
      inputSchema: {
        id: z.union([z.number().int().positive(), z.string().min(1)])
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('regenerate_published_feed', ctx, () => mcpRegeneratePublishedFeed(deps.pool, args, ctx));
    }
  );

  server.registerTool(
    'get_intelligence_summary',
    {
      title: 'Intelligence summary',
      description:
        'Read-only summary of what changed in TalonHound during a selected window: reports imported and finalized, new canonical IOCs, additional-source observations, tag and mention rankings, source contribution, operational attention, and intelligence highlights. '
        + 'Uses the same metric contracts as the Overview page. IOC metrics stay unavailable until dashboard facts have finished building. Historical gaps are returned as limitations, not zeros. '
        + 'Does not modify records, create feeds, trigger enrichment, reprocess reports, or finalize reports. Never triggers external/paid enrichment.',
      inputSchema: {
        preset: z.enum(['24h', '7d', '30d', '90d', 'custom', 'since_checkpoint']).optional(),
        start: z.string().max(40).optional(),
        end: z.string().max(40).optional(),
        from: z.string().max(40).optional(),
        to: z.string().max(40).optional(),
        timezone: z.string().max(80).optional(),
        clock: z.enum(['imported', 'published']).optional(),
        sections: z.array(z.string().max(40)).max(16).optional(),
        limit: z.number().int().min(1).max(15).optional()
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
    },
    async (args) => {
      const ctx = ctxFrom();
      return withAuth('get_intelligence_summary', ctx, async () => {
        // withAuth serializes `outcome.body`; a bare summary object would become text: undefined.
        const summary = await getIntelligenceSummary(deps.pool, args || {});
        return summary?.error ? summary : { body: summary };
      });
    }
  );
}
