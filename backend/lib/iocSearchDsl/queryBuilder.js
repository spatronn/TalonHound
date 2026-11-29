import { getSearchTimezone } from './config.js';
import { likeEscape, normalizeIocValue, resolveRelativeDate } from './normalize.js';
import { isFileArtifactsReadEnabled } from '../fileArtifacts/flags.js';
import { inferExactHashType } from '../fileArtifacts/hashNormalize.js';
import { artifactAliasIocMembershipSql } from '../fileArtifacts/hashIdentitySql.js';
import { inheritedTagIocMembershipSql } from '../threatLibrary/reportTagInheritance.js';
import { buildEffectiveClassificationPredicate } from './classificationPredicate.js';
import { dashboardEvidenceMembershipSql, parseDashboardEvidenceToken } from '../dashboard/evidencePredicate.js';

// Compiles a validated AST into a single boolean SQL expression plus a positional
// parameter array. EVERY user-derived value is bound as a parameter — no DSL token is
// ever concatenated into SQL text. Column/table/operator SQL is chosen exclusively
// from the whitelisted field registry, so the AST cannot introduce arbitrary SQL.
//
// The generated expression references the ioc_items row via the alias `i`; callers
// must select `FROM ioc_items i`.

const IOC_ALIAS = 'i';

/** Resolved active artifact id from a link row (follows merge tombstones). */
const RESOLVED_ARTIFACT_ID_SQL = `COALESCE(
  CASE
    WHEN fa.status = 'merged' AND fa.merged_into_artifact_id IS NOT NULL
      THEN fa.merged_into_artifact_id
    ELSE fa.id
  END,
  fa.id
)`;

function normalizeTagValue(value) {
  return String(value).trim().replace(/\s+/g, ' ').toLowerCase();
}

/** Match ioc_source_attributions.source_label_normalized (trim + collapse + lower). */
function normalizeSourceLabelKey(value) {
  return String(value ?? '').trim().replace(/\s+/g, ' ').toLowerCase();
}

/** Match threat_entities.normalized_name / threat_entity_aliases.normalized_alias. */
function normalizeEntityMatchValue(value) {
  return String(value ?? '').trim().toLowerCase().replace(/\s+/g, ' ');
}

class Builder {
  constructor(tz, { fileArtifactsReadEnabled = false, now = Date.now() } = {}) {
    this.params = [];
    this.tz = tz;
    this.fileArtifactsReadEnabled = Boolean(fileArtifactsReadEnabled);
    // Evaluation instant for relative date literals. Captured once per compilation so
    // every `now-…` in one query shares the same reference point.
    this.now = now instanceof Date ? now.getTime() : Number(now);
    if (!Number.isFinite(this.now)) throw new Error('buildWhereClause: invalid now');
  }

  bind(value) {
    this.params.push(value);
    return `$${this.params.length}`;
  }

  // A date literal becomes one of:
  //   relative (`now-5d`)  -> resolved HERE, at compile time, in application code to a
  //                           concrete instant and bound as a plain timestamptz parameter.
  //                           Never `NOW() - interval` in SQL: the column stays bare on the
  //                           left side so the created_at btree index is usable, and the
  //                           cutoff is deterministic per compilation. Independent of the
  //                           configured timezone (it is a duration, not a wall-clock date).
  //   explicit offset/Z     -> plain timestamptz.
  //   bare wall-clock       -> `::timestamp AT TIME ZONE <configured tz>`; the timezone
  //                           name is itself bound, so the comparison never depends on
  //                           session state.
  dateExpr(parsed) {
    if (parsed.relative) {
      return `${this.bind(resolveRelativeDate(parsed.relative, this.now).toISOString())}::timestamptz`;
    }
    if (parsed.hasTimezone) {
      return `${this.bind(parsed.value)}::timestamptz`;
    }
    const valuePh = this.bind(parsed.value);
    const tzPh = this.bind(this.tz);
    return `(${valuePh}::timestamp AT TIME ZONE ${tzPh})`;
  }

  build(node) {
    switch (node.type) {
      case 'and':
        return `(${node.children.map((c) => this.build(c)).join(' AND ')})`;
      case 'or':
        return `(${node.children.map((c) => this.build(c)).join(' OR ')})`;
      case 'not':
        // NOT classification … excludes the whole IOC identity (same as not_equals /
        // not_in), not just the row that carries the classification.
        if (node.child.type === 'condition' && node.child.field === 'classification') {
          const flipped = { equals: 'not_equals', in: 'not_in', not_equals: 'equals', not_in: 'in' }[node.child.operator];
          if (flipped) return `(${this.buildCondition({ ...node.child, operator: flipped })})`;
        }
        return `(NOT ${this.build(node.child)})`;
      case 'condition':
        return this.buildCondition(node);
      default:
        throw new Error(`Unknown AST node type: ${node.type}`);
    }
  }

  buildCondition(node) {
    switch (node.field) {
      case 'ioc':
        return this.buildIoc(node);
      case 'tag':
        return this.buildTag(node);
      case 'source':
        return this.buildSource(node);
      case 'threat_actor':
        return this.buildThreatActor(node);
      case 'malware_family':
        return this.buildMalwareFamily(node);
      case 'source_threat_actor':
        return this.buildSourceAttribution(node, 'threat_actor');
      case 'source_malware_family':
        return this.buildSourceAttribution(node, 'malware_family');
      case 'report_id':
        return this.buildReportId(node);
      case 'related_entity':
        return this.buildRelatedEntity(node);
      case 'entity_type':
        return this.buildEntityType(node);
      case 'classification':
        return this.buildClassification(node);
      case 'type':
        return this.buildType(node);
      case 'known_hash_type':
        return this.buildKnownHashType(node);
      case 'md5':
      case 'sha1':
      case 'sha256':
        return this.buildFileHash(node);
      case 'imphash':
      case 'tlsh':
      case 'ssdeep':
        return this.buildNonIdentityAttr(node);
      case 'status':
        return this.buildSimpleEnum(node, `COALESCE(${IOC_ALIAS}.status, 'active')`, { lower: false });
      case 'confidence':
        return this.buildSimpleEnum(node, `${IOC_ALIAS}.confidence`, { lower: true });
      case 'first_seen':
        return this.buildFirstSeen(node);
      case 'created_at':
        return this.buildItemDate(node, `${IOC_ALIAS}.created_at`);
      case 'dashboard_evidence':
        return this.buildDashboardEvidence(node);
      case 'last_seen':
        return this.buildLastSeen(node);
      case 'last_changed':
        return this.buildLastChanged(node);
      default:
        throw new Error(`Unsupported field in builder: ${node.field}`);
    }
  }

  // ---- text: ioc --------------------------------------------------------
  // Complete md5/sha1/sha256 literals (when file-artifact reads are on) resolve through
  // the same proven-alias membership as `md5|sha1|sha256 equals`, so searching the
  // canonical SHA256 finds an MD5-only IOC linked to that artifact. Partial / non-hash
  // `ioc contains` stays substring ILIKE and never touches file_artifact_hashes.
  buildIoc(node) {
    const raw = node.values[0];
    const norm = normalizeIocValue(raw);
    const col = `${IOC_ALIAS}.observable`;
    const hashType = this.fileArtifactsReadEnabled ? inferExactHashType(norm) : null;
    if (
      hashType
      && (node.operator === 'contains'
        || node.operator === 'equals'
        || node.operator === 'not_contains'
        || node.operator === 'not_equals')
    ) {
      const positive = this.buildExactHashIdentityMembership(hashType, norm);
      if (node.operator === 'not_contains' || node.operator === 'not_equals') {
        return `(NOT ${positive})`;
      }
      return positive;
    }
    switch (node.operator) {
      case 'contains':
        return `${col} ILIKE ${this.bind(`%${likeEscape(norm)}%`)} ESCAPE '\\'`;
      case 'not_contains':
        return `${col} NOT ILIKE ${this.bind(`%${likeEscape(norm)}%`)} ESCAPE '\\'`;
      case 'starts_with':
        return `${col} ILIKE ${this.bind(`${likeEscape(norm)}%`)} ESCAPE '\\'`;
      case 'ends_with':
        return `${col} ILIKE ${this.bind(`%${likeEscape(norm)}`)} ESCAPE '\\'`;
      // Case-insensitive exact match expressed as a wildcard-free ILIKE so it uses the
      // observable trigram GIN index. LOWER(col) = $ cannot use that index and forces a
      // multi-million-row walk of the created_at index (measured ~1.7s vs ~28ms here).
      case 'equals':
        return `${col} ILIKE ${this.bind(likeEscape(norm))} ESCAPE '\\'`;
      case 'not_equals':
        return `${col} NOT ILIKE ${this.bind(likeEscape(norm))} ESCAPE '\\'`;
      default:
        throw new Error(`Unsupported operator for ioc: ${node.operator}`);
    }
  }

  /**
   * Direct hash IOC ∪ proven file-artifact alias links for one (hash_type, value).
   * Shared by typed `md5|sha1|sha256 equals` and full-hash `ioc contains|equals`.
   * Uses `(type, id) IN (UNION …)` — never `direct OR (… IN …)` — so the planner
   * stays on the hash / PK indexes instead of scanning every ioc_items partition.
   */
  buildExactHashIdentityMembership(hashType, value) {
    const valuePh = this.bind(value);
    return `(${IOC_ALIAS}.observable_type, ${IOC_ALIAS}.id) IN (
      SELECT d.observable_type, d.id
        FROM ioc_items d
       WHERE d.observable_type = '${hashType}' AND LOWER(d.observable) = ${valuePh}
      UNION
      ${artifactAliasIocMembershipSql(`'${hashType}'`, valuePh)}
    )`;
  }

  // ---- text: source -----------------------------------------------------
  // Matches what the IOC list Source badge shows, without hard-coding aliases:
  //   1) ioc_items.source_name (canonical / stored identifier)
  //   2) integration_feeds.name via ioc_feed_memberships (feed display name)
  //   3) ioc_sources.name for manual IOC sources
  // Equals / in are case-insensitive exact matches on any of those identities.
  // Multiple feeds sharing one display name all contribute their member IOCs.
  // Negations invert the whole disjunction (NOT (A OR B OR C)).
  buildSource(node) {
    const negativeToPositive = {
      not_contains: 'contains',
      not_equals: 'equals',
      not_in: 'in'
    };
    if (Object.prototype.hasOwnProperty.call(negativeToPositive, node.operator)) {
      return `(NOT ${this.buildSourcePositive({
        ...node,
        operator: negativeToPositive[node.operator]
      })})`;
    }
    return this.buildSourcePositive(node);
  }

  buildSourcePositive(node) {
    const onSourceName = this.buildTextColumn(node, `${IOC_ALIAS}.source_name`);
    const onFeedName = this.buildTextColumn(node, 'f.name');
    const onManualName = this.buildTextColumn(node, 's.name');
    const viaFeedDisplay = `EXISTS (
      SELECT 1
      FROM ioc_feed_memberships m
      JOIN integration_feeds f ON f.integration_id = m.feed_id
      WHERE m.ioc_item_id = ${IOC_ALIAS}.id
        AND m.ioc_observable_type = ${IOC_ALIAS}.observable_type
        AND (${onFeedName})
    )`;
    const viaManualSource = `EXISTS (
      SELECT 1
      FROM ioc_sources s
      WHERE s.id = ${IOC_ALIAS}.ioc_source_id
        AND (${onManualName})
    )`;
    return `(${onSourceName} OR ${viaFeedDisplay} OR ${viaManualSource})`;
  }

  buildTextColumn(node, col) {
    switch (node.operator) {
      case 'contains':
        return `${col} ILIKE ${this.bind(`%${likeEscape(node.values[0])}%`)} ESCAPE '\\'`;
      case 'not_contains':
        return `${col} NOT ILIKE ${this.bind(`%${likeEscape(node.values[0])}%`)} ESCAPE '\\'`;
      case 'starts_with':
        return `${col} ILIKE ${this.bind(`${likeEscape(node.values[0])}%`)} ESCAPE '\\'`;
      case 'ends_with':
        return `${col} ILIKE ${this.bind(`%${likeEscape(node.values[0])}`)} ESCAPE '\\'`;
      // Case-insensitive exact match via wildcard-free ILIKE so it uses the source_name
      // trigram GIN index instead of forcing LOWER(col) = $ (which cannot).
      case 'equals':
        return `${col} ILIKE ${this.bind(likeEscape(node.values[0]))} ESCAPE '\\'`;
      case 'not_equals':
        return `${col} NOT ILIKE ${this.bind(likeEscape(node.values[0]))} ESCAPE '\\'`;
      case 'in':
        return `LOWER(${col}) = ANY(${this.bind(node.values.map((v) => v.toLowerCase()))}::text[])`;
      case 'not_in':
        return `LOWER(${col}) <> ALL(${this.bind(node.values.map((v) => v.toLowerCase()))}::text[])`;
      default:
        throw new Error(`Unsupported operator for text column: ${node.operator}`);
    }
  }

  // ---- text: tag (EXISTS over ioc_tags + tags) --------------------------
  // ---- text: tag (IOC-level tags) ---------------------------------------
  // Matches an IOC whose IOC-level tags satisfy the predicate: tags assigned directly
  // (ioc_tags) OR a tag of an active Threat Library report linked to the IOC that the
  // IOC's own report evidence names (threat_report_tags; report-only context tags do
  // not match — see threatLibrary/reportTagInheritance.js). Same row-wise
  // `(observable_type, id) IN (<direct> UNION <inherited>)` membership as file hashes —
  // never `EXISTS … OR EXISTS …`, which defeats semi-joins and walks every row.
  buildTag(node) {
    const base = (cond) =>
      `(${IOC_ALIAS}.observable_type, ${IOC_ALIAS}.id) IN (
      SELECT it.ioc_observable_type, it.ioc_id
        FROM ioc_tags it
        JOIN tags t ON t.id = it.tag_id
       WHERE ${cond}
      UNION
      ${inheritedTagIocMembershipSql(cond)}
    )`;
    switch (node.operator) {
      case 'contains':
        return base(`t.name ILIKE ${this.bind(`%${likeEscape(normalizeTagValue(node.values[0]))}%`)} ESCAPE '\\'`);
      case 'not_contains':
        return `NOT ${base(`t.name ILIKE ${this.bind(`%${likeEscape(normalizeTagValue(node.values[0]))}%`)} ESCAPE '\\'`)}`;
      case 'starts_with':
        return base(`t.name ILIKE ${this.bind(`${likeEscape(normalizeTagValue(node.values[0]))}%`)} ESCAPE '\\'`);
      case 'ends_with':
        return base(`t.name ILIKE ${this.bind(`%${likeEscape(normalizeTagValue(node.values[0]))}`)} ESCAPE '\\'`);
      case 'equals':
        return base(`t.name = ${this.bind(normalizeTagValue(node.values[0]))}`);
      case 'not_equals':
        return `NOT ${base(`t.name = ${this.bind(normalizeTagValue(node.values[0]))}`)}`;
      case 'in':
        return base(`t.name = ANY(${this.bind(node.values.map(normalizeTagValue))}::text[])`);
      case 'not_in':
        return `NOT ${base(`t.name = ANY(${this.bind(node.values.map(normalizeTagValue))}::text[])`)}`;
      default:
        throw new Error(`Unsupported operator for tag: ${node.operator}`);
    }
  }

  // ---- text: threat_actor (EXISTS over ioc_threat_actors junction) -------
  // Analyst-confirmed only. Source-reported labels are source_threat_actor.
  buildThreatActor(node) {
    const base = (cond) =>
      `EXISTS (SELECT 1 FROM ioc_threat_actors ita ` +
      `JOIN threat_actors ta ON ta.id = ita.threat_actor_id ` +
      `WHERE ita.ioc_id = ${IOC_ALIAS}.id AND ita.ioc_observable_type = ${IOC_ALIAS}.observable_type ` +
      `AND ${cond})`;
    return this.buildCatalogNameOps(node, base, 'ta.name', 'threat_actor');
  }

  // ---- text: malware_family (EXISTS over ioc_malware_families junction) ---
  // Analyst-confirmed only — mirrors threat_actor. Source-reported labels are
  // source_malware_family and are never folded into this field.
  buildMalwareFamily(node) {
    const base = (cond) =>
      `EXISTS (SELECT 1 FROM ioc_malware_families imf ` +
      `JOIN malware_families mf ON mf.id = imf.malware_family_id ` +
      `WHERE imf.ioc_id = ${IOC_ALIAS}.id AND imf.ioc_observable_type = ${IOC_ALIAS}.observable_type ` +
      `AND ${cond})`;
    return this.buildCatalogNameOps(node, base, 'mf.name', 'malware_family');
  }

  // Shared text ops for analyst catalog name columns (threat_actors / malware_families).
  buildCatalogNameOps(node, base, nameCol, fieldLabel) {
    const v = node.values[0];
    switch (node.operator) {
      case 'contains':
        return base(`${nameCol} ILIKE ${this.bind(`%${likeEscape(v)}%`)} ESCAPE '\\'`);
      case 'not_contains':
        return `NOT ${base(`${nameCol} ILIKE ${this.bind(`%${likeEscape(v)}%`)} ESCAPE '\\'`)}`;
      case 'starts_with':
        return base(`${nameCol} ILIKE ${this.bind(`${likeEscape(v)}%`)} ESCAPE '\\'`);
      case 'ends_with':
        return base(`${nameCol} ILIKE ${this.bind(`%${likeEscape(v)}`)} ESCAPE '\\'`);
      case 'equals':
        return base(`LOWER(${nameCol}) = ${this.bind(v.toLowerCase())}`);
      case 'not_equals':
        return `NOT ${base(`LOWER(${nameCol}) = ${this.bind(v.toLowerCase())}`)}`;
      case 'in':
        return base(`LOWER(${nameCol}) = ANY(${this.bind(node.values.map((x) => x.toLowerCase()))}::text[])`);
      case 'not_in':
        return `NOT ${base(`LOWER(${nameCol}) = ANY(${this.bind(node.values.map((x) => x.toLowerCase()))}::text[])`)}`;
      default:
        throw new Error(`Unsupported operator for ${fieldLabel}: ${node.operator}`);
    }
  }

  // ---- text: source_threat_actor / source_malware_family ------------------
  // Source-reported attributions in ioc_source_attributions (source_label).
  // Current assertions only; distinct from analyst threat_actor / malware_family.
  // entity_kind is a whitelisted literal (never user text).
  buildSourceAttribution(node, entityKind) {
    const kindLiteral = entityKind === 'threat_actor' ? 'threat_actor' : 'malware_family';
    const fieldLabel = entityKind === 'threat_actor' ? 'source_threat_actor' : 'source_malware_family';
    const base = (cond) =>
      `EXISTS (SELECT 1 FROM ioc_source_attributions a ` +
      `WHERE a.ioc_id = ${IOC_ALIAS}.id AND a.ioc_observable_type = ${IOC_ALIAS}.observable_type ` +
      `AND a.entity_kind = '${kindLiteral}' AND a.assertion_status = 'current' ` +
      `AND ${cond})`;
    const v = node.values[0];
    switch (node.operator) {
      case 'contains':
        return base(`a.source_label ILIKE ${this.bind(`%${likeEscape(v)}%`)} ESCAPE '\\'`);
      case 'not_contains':
        return `NOT ${base(`a.source_label ILIKE ${this.bind(`%${likeEscape(v)}%`)} ESCAPE '\\'`)}`;
      case 'starts_with':
        return base(`a.source_label ILIKE ${this.bind(`${likeEscape(v)}%`)} ESCAPE '\\'`);
      case 'ends_with':
        return base(`a.source_label ILIKE ${this.bind(`%${likeEscape(v)}`)} ESCAPE '\\'`);
      case 'equals':
        return base(`a.source_label_normalized = ${this.bind(normalizeSourceLabelKey(v))}`);
      case 'not_equals':
        return `NOT ${base(`a.source_label_normalized = ${this.bind(normalizeSourceLabelKey(v))}`)}`;
      case 'in':
        return base(
          `a.source_label_normalized = ANY(${this.bind(node.values.map(normalizeSourceLabelKey))}::text[])`
        );
      case 'not_in':
        return `NOT ${base(
          `a.source_label_normalized = ANY(${this.bind(node.values.map(normalizeSourceLabelKey))}::text[])`
        )}`;
      default:
        throw new Error(`Unsupported operator for ${fieldLabel}: ${node.operator}`);
    }
  }

  // ---- text: report_id (candidate→IOC linkage to a Threat Library report) -
  // Matches IOCs with proven association via threat_report_candidates.matched_ioc_id
  // for a report whose public_id (UUID) or numeric id equals the value. Prefer equals/in.
  buildReportId(node) {
    const membership = (reportPred) =>
      `(${IOC_ALIAS}.observable_type, ${IOC_ALIAS}.id) IN (
      SELECT c.matched_ioc_observable_type, c.matched_ioc_id
        FROM threat_report_candidates c
        JOIN threat_reports r ON r.id = c.report_id
       WHERE c.matched_ioc_id IS NOT NULL
         AND c.matched_ioc_observable_type IS NOT NULL
         AND (${reportPred})
    )`;
    const reportPredForValues = (values) => this.buildReportIdValuePred(values);
    switch (node.operator) {
      case 'equals':
        return membership(reportPredForValues(node.values));
      case 'not_equals':
        return `NOT ${membership(reportPredForValues(node.values))}`;
      case 'in':
        return membership(reportPredForValues(node.values));
      case 'not_in':
        return `NOT ${membership(reportPredForValues(node.values))}`;
      default:
        throw new Error(`Unsupported operator for report_id: ${node.operator}`);
    }
  }

  // UUID public_id (primary) and integer id. Values are always bound; invalid
  // UUID-shaped input is compared as text so the cast never throws.
  buildReportIdValuePred(values) {
    const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    const uuids = [];
    const ids = [];
    const texts = [];
    for (const raw of values) {
      const v = String(raw).trim();
      if (UUID_RE.test(v)) uuids.push(v.toLowerCase());
      else if (/^\d+$/.test(v)) ids.push(v);
      else texts.push(v);
    }
    const parts = [];
    if (uuids.length === 1) {
      parts.push(`r.public_id = ${this.bind(uuids[0])}::uuid`);
    } else if (uuids.length > 1) {
      parts.push(`r.public_id = ANY(${this.bind(uuids)}::uuid[])`);
    }
    if (ids.length === 1) {
      parts.push(`r.id = ${this.bind(ids[0])}::bigint`);
    } else if (ids.length > 1) {
      parts.push(`r.id = ANY(${this.bind(ids)}::bigint[])`);
    }
    if (texts.length === 1) {
      parts.push(`r.public_id::text = ${this.bind(texts[0])}`);
    } else if (texts.length > 1) {
      parts.push(`r.public_id::text = ANY(${this.bind(texts)}::text[])`);
    }
    return parts.length ? parts.join(' OR ') : 'FALSE';
  }

  // IOC endpoint of a threat_relationships row: direct subject/object_ioc_id, or a
  // subject/object_candidate whose matched_ioc points at this IOC. Shared by
  // related_entity and entity_type. Never uses threat_report_entities (co-mention).
  threatRelationshipIocEndpointSql() {
    return `(
      tr.subject_ioc_id = ${IOC_ALIAS}.id
      OR tr.object_ioc_id = ${IOC_ALIAS}.id
      OR EXISTS (
        SELECT 1 FROM threat_report_candidates sc
         WHERE sc.id = tr.subject_candidate_id
           AND sc.matched_ioc_id = ${IOC_ALIAS}.id
           AND sc.matched_ioc_observable_type = ${IOC_ALIAS}.observable_type
      )
      OR EXISTS (
        SELECT 1 FROM threat_report_candidates oc
         WHERE oc.id = tr.object_candidate_id
           AND oc.matched_ioc_id = ${IOC_ALIAS}.id
           AND oc.matched_ioc_observable_type = ${IOC_ALIAS}.observable_type
      )
    )`;
  }

  // ---- text: related_entity (evidence-backed threat_relationships only) --
  // Fuzzy ops match threat_entities.name; equals/in also match threat_entity_aliases
  // via normalized_name / normalized_alias (case-insensitive, whitespace-collapsed).
  buildRelatedEntity(node) {
    const iocEnd = this.threatRelationshipIocEndpointSql();
    const base = (entityCond) =>
      `EXISTS (SELECT 1 FROM threat_relationships tr ` +
      `WHERE ${iocEnd} AND EXISTS (` +
      `SELECT 1 FROM threat_entities e ` +
      `WHERE (e.id = tr.subject_entity_id OR e.id = tr.object_entity_id) AND ${entityCond}` +
      `))`;
    const v = node.values[0];
    const equalsName = (bound) =>
      `(e.normalized_name = ${bound} OR EXISTS (` +
      `SELECT 1 FROM threat_entity_aliases ea ` +
      `WHERE ea.entity_id = e.id AND ea.normalized_alias = ${bound}))`;
    switch (node.operator) {
      case 'contains':
        return base(`e.name ILIKE ${this.bind(`%${likeEscape(v)}%`)} ESCAPE '\\'`);
      case 'not_contains':
        return `NOT ${base(`e.name ILIKE ${this.bind(`%${likeEscape(v)}%`)} ESCAPE '\\'`)}`;
      case 'starts_with':
        return base(`e.name ILIKE ${this.bind(`${likeEscape(v)}%`)} ESCAPE '\\'`);
      case 'ends_with':
        return base(`e.name ILIKE ${this.bind(`%${likeEscape(v)}`)} ESCAPE '\\'`);
      case 'equals':
        return base(equalsName(this.bind(normalizeEntityMatchValue(v))));
      case 'not_equals':
        return `NOT ${base(equalsName(this.bind(normalizeEntityMatchValue(v))))}`;
      case 'in': {
        const ph = this.bind(node.values.map(normalizeEntityMatchValue));
        return base(
          `(e.normalized_name = ANY(${ph}::text[]) OR EXISTS (` +
            `SELECT 1 FROM threat_entity_aliases ea ` +
            `WHERE ea.entity_id = e.id AND ea.normalized_alias = ANY(${ph}::text[])))`
        );
      }
      case 'not_in': {
        const ph = this.bind(node.values.map(normalizeEntityMatchValue));
        return `NOT ${base(
          `(e.normalized_name = ANY(${ph}::text[]) OR EXISTS (` +
            `SELECT 1 FROM threat_entity_aliases ea ` +
            `WHERE ea.entity_id = e.id AND ea.normalized_alias = ANY(${ph}::text[])))`
        )}`;
      }
      default:
        throw new Error(`Unsupported operator for related_entity: ${node.operator}`);
    }
  }

  // ---- enum: entity_type (evidence-backed relationship to that entity type)
  // entity_type alone means related via threat_relationships to some entity of
  // that type — not report co-mention via threat_report_entities.
  buildEntityType(node) {
    const iocEnd = this.threatRelationshipIocEndpointSql();
    const one = (typeValue) => {
      const ph = this.bind(String(typeValue).toLowerCase());
      return (
        `EXISTS (SELECT 1 FROM threat_relationships tr ` +
        `WHERE ${iocEnd} AND EXISTS (` +
        `SELECT 1 FROM threat_entities e ` +
        `WHERE (e.id = tr.subject_entity_id OR e.id = tr.object_entity_id) ` +
        `AND e.entity_type = ${ph}))`
      );
    };
    switch (node.operator) {
      case 'equals':
        return one(node.values[0]);
      case 'not_equals':
        return `(NOT ${one(node.values[0])})`;
      case 'in':
        return `(${node.values.map((v) => one(v)).join(' OR ')})`;
      case 'not_in':
        return `(${node.values.map((v) => `(NOT ${one(v)})`).join(' AND ')})`;
      default:
        throw new Error(`Unsupported operator for entity_type: ${node.operator}`);
    }
  }

  // ---- enum: classification (canonical effective classification) --------
  // Same rule as IOC Details / REST / MCP / exports:
  //   (feed classifications − analyst suppressions) ∪ asserted classifications
  // See classificationPredicate.js; input matches a slug or a catalog label.
  buildClassification(node) {
    return buildEffectiveClassificationPredicate({
      bind: (value) => this.bind(value),
      iocAlias: IOC_ALIAS,
      operator: node.operator,
      values: node.values,
      fileArtifactsReadEnabled: this.fileArtifactsReadEnabled
    });
  }

  // ---- enum: type/status/confidence (single column) ---------------------
  buildSimpleEnum(node, col, { lower }) {
    const expr = lower ? `LOWER(${col})` : col;
    const val = (v) => (lower ? v.toLowerCase() : v.toLowerCase());
    switch (node.operator) {
      case 'equals':
        return `${expr} = ${this.bind(val(node.values[0]))}`;
      case 'not_equals':
        return `${expr} <> ${this.bind(val(node.values[0]))}`;
      case 'in':
        return `${expr} = ANY(${this.bind(node.values.map(val))}::text[])`;
      case 'not_in':
        return `${expr} <> ALL(${this.bind(node.values.map(val))}::text[])`;
      default:
        throw new Error(`Unsupported operator for enum: ${node.operator}`);
    }
  }

  /**
   * type: when FILE_ARTIFACTS_READ_ENABLED, match canonical displayed type
   * (primary hash type on linked artifact; otherwise raw observable_type).
   * When read is off, keep raw i.observable_type (legacy).
   */
  buildType(node) {
    if (!this.fileArtifactsReadEnabled) {
      return this.buildSimpleEnum(node, `${IOC_ALIAS}.observable_type`, { lower: false });
    }
    return this.buildArtifactHashTypeEnum(node, { primaryOnly: true });
  }

  /**
   * known_hash_type: any known exact hash on the linked artifact (alias/forensic),
   * or raw observable_type when the IOC is not linked.
   */
  buildKnownHashType(node) {
    return this.buildArtifactHashTypeEnum(node, { primaryOnly: false });
  }

  buildArtifactHashTypeEnum(node, { primaryOnly }) {
    const values = (node.values || []).map((v) => String(v).toLowerCase());
    const hashMatch = primaryOnly
      ? `ph.is_primary = TRUE AND ph.hash_type = __PH__`
      : `h.hash_type = __PH__`;
    const hashJoin = primaryOnly
      ? `JOIN file_artifact_hashes ph
           ON ph.artifact_id = ${RESOLVED_ARTIFACT_ID_SQL}
          AND ph.is_primary = TRUE`
      : `JOIN file_artifact_hashes h
           ON h.artifact_id = ${RESOLVED_ARTIFACT_ID_SQL}`;

    const oneValue = (typeValue) => {
      const ph = this.bind(typeValue);
      const matchSql = hashMatch.replace('__PH__', ph);
      return `(
        EXISTS (
          SELECT 1
          FROM file_artifact_ioc_links fal
          JOIN file_artifacts fa ON fa.id = fal.artifact_id
          ${hashJoin}
          WHERE fal.ioc_item_id = ${IOC_ALIAS}.id
            AND fal.ioc_observable_type = ${IOC_ALIAS}.observable_type
            AND ${matchSql}
        )
        OR (
          NOT EXISTS (
            SELECT 1 FROM file_artifact_ioc_links fal2
            WHERE fal2.ioc_item_id = ${IOC_ALIAS}.id
              AND fal2.ioc_observable_type = ${IOC_ALIAS}.observable_type
          )
          AND ${IOC_ALIAS}.observable_type = ${ph}
        )
      )`;
    };

    switch (node.operator) {
      case 'equals':
        return oneValue(values[0]);
      case 'not_equals':
        return `(NOT ${oneValue(values[0])})`;
      case 'in':
        return `(${values.map((v) => oneValue(v)).join(' OR ')})`;
      case 'not_in':
        return `(${values.map((v) => `(NOT ${oneValue(v)})`).join(' AND ')})`;
      default:
        throw new Error(`Unsupported operator for hash type enum: ${node.operator}`);
    }
  }

  // ---- hash: md5 / sha1 / sha256 (exact file-hash identity) --------------
  // Selects the ioc_items rows that match this exact hash two ways, and lets the
  // canonical page/probe SQL (searchPageSql.js) resolve every matched row to its
  // file-artifact identity (SHA256 primary) and dedupe:
  //   1) Direct hash IOC: an ioc_items row of this hash type whose observable equals the
  //      value. observable_type is a whitelisted literal (never user text), so the partial
  //      expression index idx_ioc_items_<type>_lower_observable is usable.
  //   2) Artifact known-hash identity (FA read only): every IOC linked to the file
  //      artifact that owns this exact (hash_type, value), driven from the global-unique
  //      hash index and resolved through any merge tombstone (mirrors read-path semantics).
  //
  // The two identity sources are combined as a single row-wise membership test
  // `(observable_type, id) IN (<direct> UNION <artifact>)`, NOT `direct OR (… IN …)`.
  // The OR form forces Postgres to sequential-scan every ioc_items partition (~3M rows,
  // ~1.9s measured) because it cannot bitmap-combine an indexable predicate with a
  // semi-join. The UNION-of-ids form keeps both branches index-only and the outer
  // membership a keyed lookup on the ioc_items primary key (~2ms measured). id alone is
  // not unique across type partitions, so the key is the full (observable_type, id).
  // Only `equals` reaches here (registry whitelist); the value is already trimmed,
  // lowercased and length/hex-validated by the parser, and is still bound as a parameter.
  buildFileHash(node) {
    const HASH_TYPE_LITERAL = { md5: 'md5', sha1: 'sha1', sha256: 'sha256' };
    const hashType = HASH_TYPE_LITERAL[node.field];
    if (!hashType) {
      throw new Error(`Unsupported hash field in builder: ${node.field}`);
    }
    if (node.operator !== 'equals') {
      throw new Error(`Unsupported operator for ${node.field}: ${node.operator}`);
    }
    const value = String(node.values[0]).trim().toLowerCase();

    // Without the file-artifact read/canonical layer there is no artifact identity to
    // resolve to and no dedup, so a direct exact hash IOC is the only sound match. This
    // bare predicate already uses the partial hash index directly (no OR to defeat it).
    if (!this.fileArtifactsReadEnabled) {
      const valuePh = this.bind(value);
      return `(${IOC_ALIAS}.observable_type = '${hashType}' AND LOWER(${IOC_ALIAS}.observable) = ${valuePh})`;
    }

    return this.buildExactHashIdentityMembership(hashType, value);
  }

  // ---- attr: imphash / tlsh / ssdeep (non-identity file-artifact attribute) --
  // These are NOT IOC identities and never appear as ioc_items rows — they live only on
  // file artifacts (file_artifact_non_identity_attrs). A match selects every IOC linked to
  // the artifact(s) carrying this exact attribute value, resolved through merge tombstones;
  // the canonical page/probe SQL (searchPageSql.js) then resolves each matched IOC to its
  // artifact identity (SHA256 primary) and dedupes. One attribute value can legitimately
  // sit on many artifacts (weak signal), yielding several distinct canonical IOCs — while
  // the same artifact reached more than once collapses to a single result.
  //
  // Same index-friendly row-wise membership as buildFileHash (no `OR`, no per-row EXISTS):
  // a NON-correlated semi-join driven by the (attr_type, attr_value) lookup index, then an
  // ioc_items primary-key membership. attr_type is a whitelisted literal (never user text);
  // the value is validated/normalized by the parser and bound as a parameter.
  //
  // Case-folding per attr type (see normalize.js): imphash/tlsh are hex → compared case-
  // insensitively (parser already lowercased; tlsh also lowers the column via the
  // lower(attr_value) index); ssdeep is base64 → compared case-SENSITIVELY on the raw column.
  buildNonIdentityAttr(node) {
    const ATTR_TYPE_LITERAL = { imphash: 'imphash', tlsh: 'tlsh', ssdeep: 'ssdeep' };
    const attrType = ATTR_TYPE_LITERAL[node.field];
    if (!attrType) {
      throw new Error(`Unsupported attribute field in builder: ${node.field}`);
    }
    if (node.operator !== 'equals') {
      throw new Error(`Unsupported operator for ${node.field}: ${node.operator}`);
    }
    const value = String(node.values[0]);
    const valuePh = this.bind(value);
    // tlsh: case-insensitive hex → LOWER(attr_value) (backed by the (attr_type, lower(attr_value))
    // index; the parser already lowercased the bound value). imphash/ssdeep: compared on the
    // raw column (imphash value pre-lowercased by the parser; ssdeep kept case-exact).
    const valuePred = attrType === 'tlsh'
      ? `LOWER(na.attr_value) = ${valuePh}`
      : `na.attr_value = ${valuePh}`;

    return `(${IOC_ALIAS}.observable_type, ${IOC_ALIAS}.id) IN (
      SELECT fal.ioc_observable_type, fal.ioc_item_id
        FROM file_artifact_non_identity_attrs na
        JOIN file_artifacts nfa ON nfa.id = na.artifact_id
        JOIN file_artifact_ioc_links fal
          ON fal.artifact_id = COALESCE(
               CASE
                 WHEN nfa.status = 'merged' AND nfa.merged_into_artifact_id IS NOT NULL
                   THEN nfa.merged_into_artifact_id
                 ELSE nfa.id
               END,
               nfa.id
             )
       WHERE na.attr_type = '${attrType}' AND ${valuePred}
    )`;
  }

  // ---- date: item-level columns -----------------------------------------
  buildItemDate(node, col) {
    switch (node.operator) {
      case 'after':
        return `${col} > ${this.dateExpr(node.dates[0])}`;
      case 'before':
        return `${col} < ${this.dateExpr(node.dates[0])}`;
      case 'between':
        return `(${col} >= ${this.dateExpr(node.dates[0])} AND ${col} <= ${this.dateExpr(node.dates[1])})`;
      default:
        throw new Error(`Unsupported operator for date: ${node.operator}`);
    }
  }

  // ---- date: first_seen (analyst "First seen in source") ----------------
  // IOC-level value is MIN(first_seen_in_feed) over ioc_feed_memberships, falling back
  // to ioc_items.first_seen_at when the IOC has no feed membership. Identical to the
  // export column so filter and export agree.
  buildFirstSeen(node) {
    const membershipFilter =
      `m.ioc_item_id = ${IOC_ALIAS}.id AND m.ioc_observable_type = ${IOC_ALIAS}.observable_type`;
    const firstSeenExpr =
      `COALESCE((SELECT MIN(m.first_seen_in_feed) FROM ioc_feed_memberships m WHERE ${membershipFilter}), ${IOC_ALIAS}.first_seen_at)`;
    switch (node.operator) {
      case 'after':
        return `${firstSeenExpr} > ${this.dateExpr(node.dates[0])}`;
      case 'before':
        return `${firstSeenExpr} < ${this.dateExpr(node.dates[0])}`;
      case 'between':
        return `(${firstSeenExpr} >= ${this.dateExpr(node.dates[0])} AND ${firstSeenExpr} <= ${this.dateExpr(node.dates[1])})`;
      default:
        throw new Error(`Unsupported operator for first_seen: ${node.operator}`);
    }
  }

  // ---- date: last_seen (canonical last source observation) --------------
  // IOC-level value is MAX(last_seen_in_feed) over ioc_feed_memberships.
  buildLastSeen(node) {
    const membershipFilter =
      `m.ioc_item_id = ${IOC_ALIAS}.id AND m.ioc_observable_type = ${IOC_ALIAS}.observable_type`;
    const seenExpr = 'm.last_seen_in_feed';
    if (node.operator === 'after') {
      return (
        `EXISTS (SELECT 1 FROM ioc_feed_memberships m WHERE ${membershipFilter} ` +
        `AND ${seenExpr} > ${this.dateExpr(node.dates[0])})`
      );
    }
    const maxSub =
      `(SELECT MAX(${seenExpr}) FROM ioc_feed_memberships m WHERE ${membershipFilter})`;
    if (node.operator === 'before') {
      return `${maxSub} < ${this.dateExpr(node.dates[0])}`;
    }
    if (node.operator === 'between') {
      return `(${maxSub} >= ${this.dateExpr(node.dates[0])} AND ${maxSub} <= ${this.dateExpr(node.dates[1])})`;
    }
    throw new Error(`Unsupported operator for last_seen: ${node.operator}`);
  }

  // ---- date: last_changed (per-membership analyst semantic) -------------
  // IOC-level value is MAX(COALESCE(last_changed_in_source, first_seen_in_feed)) over
  // ioc_feed_memberships.
  //   after  -> EXISTS a membership newer than cutoff (equivalent to MAX > cutoff)
  //   before -> IOC-level MAX < cutoff (scalar subquery; no-membership IOCs excluded)
  //   between-> IOC-level MAX within [from, to]
  buildLastChanged(node) {
    const membershipFilter =
      `m.ioc_item_id = ${IOC_ALIAS}.id AND m.ioc_observable_type = ${IOC_ALIAS}.observable_type`;
    const changedExpr = 'COALESCE(m.last_changed_in_source, m.first_seen_in_feed)';
    if (node.operator === 'after') {
      return (
        `EXISTS (SELECT 1 FROM ioc_feed_memberships m WHERE ${membershipFilter} ` +
        `AND ${changedExpr} > ${this.dateExpr(node.dates[0])})`
      );
    }
    const maxSub =
      `(SELECT MAX(${changedExpr}) FROM ioc_feed_memberships m WHERE ${membershipFilter})`;
    if (node.operator === 'before') {
      return `${maxSub} < ${this.dateExpr(node.dates[0])}`;
    }
    if (node.operator === 'between') {
      return `(${maxSub} >= ${this.dateExpr(node.dates[0])} AND ${maxSub} <= ${this.dateExpr(node.dates[1])})`;
    }
    throw new Error(`Unsupported operator for last_changed: ${node.operator}`);
  }

  buildDashboardEvidence(node) {
    if (node.operator !== 'equals') throw new Error('dashboard_evidence supports equals only');
    const parsed = parseDashboardEvidenceToken(node.values?.[0]);
    if (!parsed) throw new Error('Invalid dashboard evidence token');
    return dashboardEvidenceMembershipSql(this, parsed);
  }
}

// Build the WHERE expression + params for an AST.
// Returns { sql, params }. `sql` is a single boolean expression referencing alias `i`.
// `now` (Date | epoch ms) is the evaluation instant for relative date literals; it
// defaults to the wall clock at compile time, so callers that re-compile a stored query
// (Published Feed regeneration, export re-parse) get a fresh cutoff each time.
export function buildWhereClause(ast, {
  timezone = getSearchTimezone(),
  fileArtifactsReadEnabled = isFileArtifactsReadEnabled(),
  now = Date.now()
} = {}) {
  const builder = new Builder(timezone, { fileArtifactsReadEnabled, now });
  const sql = builder.build(ast);
  return { sql, params: builder.params };
}
