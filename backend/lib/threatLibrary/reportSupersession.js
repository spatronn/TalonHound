/**
 * Logical-report supersession for Threat Library reports: reading it (detail
 * API, MCP, write guards) and the explicit, audited reconciliation of two
 * EXISTING reports of one publisher article.
 *
 * Supersession is non-destructive. `threat_reports.superseded_by_report_id`
 * points a duplicate at its primary; the duplicate keeps every row it owns
 * (candidates and their review state, entities, relationships, tags,
 * artifacts, jobs, extraction runs, audit). Listings, the IOC threat context
 * and report-tag inheritance read only primaries; the duplicate's public id
 * stays resolvable and names its primary.
 *
 * Reconciliation never merges or copies intelligence. It refuses (and writes
 * nothing) unless the duplicate is provably redundant for everything that
 * carries an analyst obligation or reaches IOCs:
 *   - a shared, proven source identity key (redirect / corroborated canonical
 *     / WordPress post id / submitted URL / with `verifyMoved`, a live redirect
 *     from one report's address to the other's) — titles, dates, IOC sets are never
 *     identity evidence;
 *   - every IOC the duplicate links (matched_ioc_id) is linked by the primary;
 *   - every duplicate candidate exists on the primary (type + value), and any
 *     non-pending analyst decision on the duplicate equals the primary's;
 *   - every duplicate relationship exists on the primary;
 *   - every live linked IOC Source of the duplicate was extracted by the
 *     primary too (same canonical URL and content hash);
 *   - the duplicate is not finalized while the primary is not;
 *   - neither report has a queued / running job.
 * AI-derived context that only the duplicate has (entities, report tags) is
 * NOT copied into the primary (no silent combination); it is listed in the
 * supersession record and stays readable on the duplicate.
 *
 * Explicit acceptances (operator, with a reason of at least 12 characters;
 * recorded in the supersession record and the audit row):
 *   - secondaryOnlyContext: pending, unlinked candidates and entity-to-entity
 *     relationships that only the duplicate carries;
 *   - decisionConflicts ["<type>|<value>"]: a named candidate whose decided
 *     review status differs, when the primary holds a decision of its own.
 * Nothing can accept a missing IOC link, an unnamed decision conflict, a
 * pending-vs-decided conflict, or a relationship that names an IOC/candidate.
 */

import { readArtifactBuffer } from './artifactStore.js';
import { lockIdentityKeys, recordIdentityKeys, resolvePrimaryReport } from './importIdentity.js';
import { resolveSourceIdentity } from './sourceIdentity.js';
import { withMovedArticleProof } from './movedArticle.js';
import { markReportSuperseded } from './sourceIdentityClaim.js';
import { AUDIT_ACTION, AUDIT_SEVERITY, AUDIT_STATUS } from '../auditConstants.js';
import { reportAuditEntity, reportAuditSnapshot } from './audit.js';

const DECIDED_REVIEW_STATUSES = new Set(['approved', 'created_ioc', 'ignored', 'context_only', 'rejected']);
const LIVE_IOC_SOURCE_STATUSES = new Set(['attached', 'extracting', 'extracted']);

/**
 * Reports in one logical group: the primary and every report superseded
 * (transitively) into it.
 * @param {{ query: Function }} db
 * @param {number} primaryId
 */
async function loadSupersessionGroup(db, primaryId) {
  const { rows } = await db.query(
    `WITH RECURSIVE tree AS (
       SELECT id, 0 AS depth FROM threat_reports WHERE id = $1
       UNION ALL
       SELECT r.id, t.depth + 1 FROM threat_reports r JOIN tree t ON r.superseded_by_report_id = t.id
        WHERE t.depth < 16
     )
     SELECT r.id, r.public_id, r.title, r.source_url, r.import_status, r.created_at,
            r.superseded_at, r.supersession, r.superseded_by_report_id
       FROM threat_reports r JOIN tree t ON t.id = r.id
      WHERE r.deleted_at IS NULL
      ORDER BY r.created_at ASC, r.id ASC
      LIMIT 50`,
    [primaryId]
  );
  return rows;
}

/**
 * Read model for the detail API / MCP: which logical report this row belongs
 * to and which URL variants (superseded reports) it groups.
 * @param {{ query: Function }} db
 * @param {object} report threat_reports row
 * @returns {Promise<{ superseded_by: object|null, source_variants: object[] }>}
 */
export async function loadReportIdentitySummary(db, report) {
  if (!report?.id) return { superseded_by: null, source_variants: [] };
  const primary = report.superseded_by_report_id ? await resolvePrimaryReport(db, report.id) : report;
  const group = primary ? await loadSupersessionGroup(db, primary.id) : [];
  const { rows: keyRows } = await db.query(
    `SELECT report_id, identity_key, evidence FROM threat_report_identity_keys
      WHERE report_id = ANY($1::bigint[]) ORDER BY id`,
    [group.map((g) => g.id)]
  );
  const keysByReport = new Map();
  for (const k of keyRows) {
    const id = Number(k.report_id);
    if (!keysByReport.has(id)) keysByReport.set(id, []);
    keysByReport.get(id).push({ key: k.identity_key, evidence: k.evidence || [] });
  }
  const variants = group.map((g) => ({
    report_id: g.public_id,
    title: g.title,
    source_url: g.source_url,
    import_status: g.import_status,
    imported_at: g.created_at,
    relation: Number(g.id) === Number(primary.id) ? 'primary' : 'superseded',
    superseded_at: g.superseded_at || null,
    supersession_reason: g.supersession?.reason || null,
    identity_keys: keysByReport.get(Number(g.id)) || []
  }));
  const supersededBy = report.superseded_by_report_id && primary && Number(primary.id) !== Number(report.id)
    ? {
        report_id: primary.public_id,
        title: primary.title,
        superseded_at: report.superseded_at,
        reason: report.supersession?.reason || null,
        evidence: report.supersession?.evidence || []
      }
    : null;
  return { superseded_by: supersededBy, source_variants: variants.length > 1 ? variants : [] };
}

/**
 * Write-guard for analyst actions: a superseded report is read-only.
 * @param {{ query: Function }} db
 * @param {object} report
 * @returns {Promise<null|{ code: 'REPORT_SUPERSEDED', message: string, primary_report_id: string|null }>}
 */
export async function supersededReportConflict(db, report) {
  if (!report?.superseded_by_report_id) return null;
  const primary = await resolvePrimaryReport(db, report.id);
  return {
    code: 'REPORT_SUPERSEDED',
    message: 'This report is a duplicate of another Threat Library report of the same article and is read-only. Work on the primary report.',
    primary_report_id: primary?.public_id || null
  };
}

/**
 * Source identity of an already-imported URL report, recomputed from what the
 * worker retained at fetch time (url_fetch artifact: submitted + final URL,
 * stored source.html). No network.
 * @param {{ query: Function }} db
 * @param {object} report
 * @param {{ readArtifact?: (storageKey: string) => Promise<Buffer> }} [deps]
 */
export async function resolveStoredReportIdentity(db, report, deps = {}) {
  const read = deps.readArtifact || readArtifactBuffer;
  if (report?.source_type !== 'url') return null;
  const { rows } = await db.query(
    `SELECT storage_key, source_metadata FROM threat_report_artifacts
      WHERE report_id = $1 AND artifact_type = 'url_fetch'
      ORDER BY (storage_key IS NOT NULL) DESC, id DESC LIMIT 1`,
    [report.id]
  );
  const artifact = rows[0] || null;
  let html = null;
  let htmlError = null;
  if (artifact?.storage_key) {
    try {
      html = (await read(artifact.storage_key)).toString('utf8');
    } catch (err) {
      htmlError = err?.code || err?.message || 'unreadable';
    }
  }
  const submittedUrl = artifact?.source_metadata?.url || report.source_url;
  if (!submittedUrl) return null;
  const identity = resolveSourceIdentity({
    submittedUrl,
    finalUrl: artifact?.source_metadata?.final_url || null,
    html
  });
  return { ...identity, artifact: { present: Boolean(artifact), html: Boolean(html), html_error: htmlError } };
}

function candidateKey(c) {
  return `${String(c.candidate_type || '').toLowerCase()}|${String(c.normalized_value || '')}`;
}

function relationshipKey(r) {
  const end = (kind, entity, candidateValue, ioc, portable) =>
    `${kind}:${entity ?? ''}:${candidateValue ?? ''}:${ioc ?? ''}:${portable ?? ''}`;
  return [
    r.relationship_type,
    end(r.subject_kind, r.subject_entity_id, r.subject_candidate_value, r.subject_ioc_id, r.subject_portable_ref),
    end(r.object_kind, r.object_entity_id, r.object_candidate_value, r.object_ioc_id, r.object_portable_ref)
  ].join('|');
}

async function loadReconciliationFacts(db, reportId) {
  // Sequential on purpose: `db` may be one transaction client, and pg does not
  // allow overlapping queries on a single client.
  const candidates = await db.query(
    `SELECT id, candidate_type, normalized_value, review_status, assessment, role,
            matched_ioc_id, matched_ioc_observable_type
       FROM threat_report_candidates WHERE report_id = $1`,
    [reportId]
  );
  const entities = await db.query(
    `SELECT re.entity_id, e.entity_type, e.name
       FROM threat_report_entities re JOIN threat_entities e ON e.id = re.entity_id
      WHERE re.report_id = $1`,
    [reportId]
  );
  const relationships = await db.query(
    `SELECT tr.relationship_type, tr.subject_kind, tr.subject_entity_id, tr.subject_ioc_id,
            tr.subject_portable_ref, sc.normalized_value AS subject_candidate_value,
            tr.object_kind, tr.object_entity_id, tr.object_ioc_id, tr.object_portable_ref,
            oc.normalized_value AS object_candidate_value,
            se.name AS subject_name, oe.name AS object_name
       FROM threat_relationships tr
       LEFT JOIN threat_report_candidates sc ON sc.id = tr.subject_candidate_id
       LEFT JOIN threat_report_candidates oc ON oc.id = tr.object_candidate_id
       LEFT JOIN threat_entities se ON se.id = tr.subject_entity_id
       LEFT JOIN threat_entities oe ON oe.id = tr.object_entity_id
      WHERE tr.report_id = $1`,
    [reportId]
  );
  const tags = await db.query(
    `SELECT t.name FROM threat_report_tags rt JOIN tags t ON t.id = rt.tag_id WHERE rt.report_id = $1`,
    [reportId]
  );
  const iocSources = await db.query(
    `SELECT lifecycle_status AS status, extraction_status, canonical_url, content_hash
       FROM threat_report_ioc_sources WHERE report_id = $1`,
    [reportId]
  );
  const references = await db.query(`SELECT COUNT(*)::int AS n FROM threat_report_source_references WHERE report_id = $1`, [reportId]);
  const activeJobs = await db.query(`SELECT COUNT(*)::int AS n FROM threat_library_jobs WHERE report_id = $1 AND status IN ('queued', 'running')`, [reportId]);
  return {
    candidates: candidates.rows,
    entities: entities.rows,
    relationships: relationships.rows,
    tags: tags.rows.map((t) => t.name),
    iocSources: iocSources.rows,
    sourceReferenceCount: references.rows[0]?.n || 0,
    activeJobs: activeJobs.rows[0]?.n || 0
  };
}

export const RECONCILIATION_ACCEPTANCE_REASON_MIN = 12;

/**
 * Normalise the explicit acceptances an operator may pass to a reconciliation.
 * `decisionConflicts` names candidates as "<type>|<value>".
 * @param {{ reason?: string|null, secondaryOnlyContext?: boolean, decisionConflicts?: string[] }|null|undefined} accept
 */
export function normalizeReconciliationAcceptance(accept) {
  const reason = String(accept?.reason ?? '').trim();
  const decisionConflicts = [...new Set((accept?.decisionConflicts || []).map((k) => {
    const [type, ...rest] = String(k).split('|');
    return `${type.trim().toLowerCase()}|${rest.join('|').trim()}`;
  }).filter((k) => /^[^|]+[|].+/.test(k)))];
  const secondaryOnlyContext = accept?.secondaryOnlyContext === true;
  return {
    reason: reason || null,
    secondaryOnlyContext,
    decisionConflicts,
    any: secondaryOnlyContext || decisionConflicts.length > 0
  };
}

/** A pending, unlinked candidate is context the duplicate alone carries: never an IOC link or a decision. */
function isAcceptableContextCandidate(c) {
  return c.review_status === 'pending' && c.matched_ioc_id == null;
}

/** Entity-to-entity relationships only: nothing that names an IOC or a candidate. */
function isAcceptableContextRelationship(r) {
  return r.subject_kind === 'entity' && r.object_kind === 'entity'
    && r.subject_ioc_id == null && r.object_ioc_id == null
    && r.subject_candidate_value == null && r.object_candidate_value == null;
}

function isExtractedSource(x) {
  return String(x.status) === 'extracted' && String(x.extraction_status) === 'succeeded' && Boolean(x.content_hash);
}

/**
 * Decide whether `secondary` can be superseded into `primary`. Pure over the
 * loaded facts; writes nothing.
 * @param {{ query: Function }} db
 * @param {{ primary: object, secondary: object, primaryIdentity: object|null, secondaryIdentity: object|null }} input
 */
export async function planReportReconciliation(db, { primary, secondary, primaryIdentity, secondaryIdentity, accept = null }) {
  const blockers = [];
  const acceptance = normalizeReconciliationAcceptance(accept);
  if (!primary || !secondary) {
    return { ok: false, blockers: ['report_not_found'] };
  }
  if (Number(primary.id) === Number(secondary.id)) blockers.push('same_report');
  if (primary.deleted_at || secondary.deleted_at) blockers.push('report_deleted');
  if (primary.superseded_by_report_id) blockers.push('primary_is_superseded');
  if (secondary.superseded_by_report_id) blockers.push('secondary_already_superseded');
  if (secondary.finalized_at && !primary.finalized_at) blockers.push('secondary_finalized_but_primary_not');
  if (primary.source_type !== 'url' || secondary.source_type !== 'url') blockers.push('not_url_reports');

  // Identity: a key both reports proved, from their own retained fetch evidence.
  const pKeys = new Map((primaryIdentity?.keys || []).map((k) => [k.key, k]));
  const sharedKeys = (secondaryIdentity?.keys || [])
    .filter((k) => pKeys.has(k.key))
    .map((k) => ({ key: k.key, primary_evidence: pKeys.get(k.key).evidence, secondary_evidence: k.evidence }));
  if (!sharedKeys.length) blockers.push('no_shared_source_identity');

  if (acceptance.any && (acceptance.reason || '').length < RECONCILIATION_ACCEPTANCE_REASON_MIN) {
    blockers.push('acceptance_reason_required');
  }

  const p = await loadReconciliationFacts(db, primary.id);
  const s = await loadReconciliationFacts(db, secondary.id);

  const primaryIocs = new Set(p.candidates.filter((c) => c.matched_ioc_id != null)
    .map((c) => `${c.matched_ioc_observable_type || c.candidate_type}:${c.matched_ioc_id}`));
  const missingIocLinks = s.candidates
    .filter((c) => c.matched_ioc_id != null)
    .map((c) => `${c.matched_ioc_observable_type || c.candidate_type}:${c.matched_ioc_id}`)
    .filter((k) => !primaryIocs.has(k));
  if (missingIocLinks.length) blockers.push('secondary_links_iocs_primary_does_not');

  const primaryByKey = new Map(p.candidates.map((c) => [candidateKey(c), c]));
  const missingCandidates = [];
  const acceptableMissing = [];
  const conflictingDecisions = [];
  const acceptedConflicts = [];
  const pendingCoveredByPrimary = [];
  for (const c of s.candidates) {
    const twin = primaryByKey.get(candidateKey(c));
    if (!twin) {
      (isAcceptableContextCandidate(c) ? acceptableMissing : missingCandidates).push(candidateKey(c));
      continue;
    }
    if (DECIDED_REVIEW_STATUSES.has(c.review_status) && c.review_status !== twin.review_status) {
      const conflict = { candidate: candidateKey(c), secondary: c.review_status, primary: twin.review_status };
      // Accepted only when named explicitly AND the primary holds a decision of its own.
      if (acceptance.decisionConflicts.includes(conflict.candidate) && DECIDED_REVIEW_STATUSES.has(twin.review_status)) {
        acceptedConflicts.push(conflict);
      } else {
        conflictingDecisions.push(conflict);
      }
    }
    if (c.review_status === 'pending') {
      pendingCoveredByPrimary.push({ candidate: candidateKey(c), primary_review_status: twin.review_status });
    }
  }
  if (missingCandidates.length || (acceptableMissing.length && !acceptance.secondaryOnlyContext)) {
    blockers.push('secondary_has_candidates_primary_lacks');
  }
  if (conflictingDecisions.length) blockers.push('conflicting_analyst_decisions');

  const primaryRels = new Set(p.relationships.map(relationshipKey));
  const missingRelRows = s.relationships.filter((r) => !primaryRels.has(relationshipKey(r)));
  const missingRelationships = missingRelRows.map(relationshipKey);
  const acceptableRels = missingRelRows.filter(isAcceptableContextRelationship);
  if (missingRelRows.length && (!acceptance.secondaryOnlyContext || acceptableRels.length !== missingRelRows.length)) {
    blockers.push('secondary_has_relationships_primary_lacks');
  }

  // A queued / running job would be stranded (dispatch skips superseded reports).
  if (s.activeJobs > 0 || p.activeJobs > 0) blockers.push('active_job');

  // A live linked IOC Source is fine only when the primary extracted the very
  // same source (same canonical URL and content hash): nothing is hidden.
  const primaryExtracted = p.iocSources.filter(isExtractedSource);
  const equivalentSources = [];
  const unmatchedLiveSources = [];
  for (const x of s.iocSources.filter((src) => LIVE_IOC_SOURCE_STATUSES.has(String(src.status)))) {
    const twin = isExtractedSource(x)
      && primaryExtracted.find((y) => y.canonical_url === x.canonical_url && y.content_hash === x.content_hash);
    (twin ? equivalentSources : unmatchedLiveSources).push({
      canonical_url: x.canonical_url,
      content_hash: x.content_hash || null,
      status: x.status
    });
  }
  if (unmatchedLiveSources.length) blockers.push('secondary_has_live_linked_ioc_sources');

  const primaryEntityIds = new Set(p.entities.map((e) => Number(e.entity_id)));
  const primaryTags = new Set(p.tags);
  const secondaryOnly = {
    entities: s.entities.filter((e) => !primaryEntityIds.has(Number(e.entity_id)))
      .map((e) => ({ entity_type: e.entity_type, name: e.name })),
    tags: s.tags.filter((t) => !primaryTags.has(t)).sort(),
    source_reference_count: s.sourceReferenceCount
  };

  return {
    ok: blockers.length === 0,
    blockers,
    shared_keys: sharedKeys,
    checks: {
      primary: { candidates: p.candidates.length, entities: p.entities.length, relationships: p.relationships.length, tags: p.tags.length, ioc_links: primaryIocs.size },
      secondary: { candidates: s.candidates.length, entities: s.entities.length, relationships: s.relationships.length, tags: s.tags.length, ioc_links: new Set(s.candidates.filter((c) => c.matched_ioc_id != null).map((c) => c.matched_ioc_id)).size },
      missing_ioc_links: missingIocLinks,
      missing_candidates: acceptance.secondaryOnlyContext ? missingCandidates : [...missingCandidates, ...acceptableMissing],
      conflicting_decisions: conflictingDecisions,
      missing_relationships: missingRelationships,
      unmatched_live_sources: unmatchedLiveSources,
      secondary_pending_covered_by_primary: pendingCoveredByPrimary.length
    },
    // What was explicitly accepted. It stays on the duplicate row; nothing is copied.
    accepted: {
      reason: acceptance.reason,
      context_candidates: acceptance.secondaryOnlyContext ? acceptableMissing : [],
      context_relationships: acceptance.secondaryOnlyContext
        ? acceptableRels.map((r) => ({ relationship_type: r.relationship_type, subject: r.subject_name, object: r.object_name }))
        : [],
      decision_conflicts: acceptedConflicts,
      equivalent_linked_sources: equivalentSources
    },
    secondary_only: secondaryOnly
  };
}

async function loadReportForUpdate(client, publicId) {
  const { rows } = await client.query(
    'SELECT * FROM threat_reports WHERE public_id = $1::uuid FOR UPDATE',
    [publicId]
  );
  return rows[0] || null;
}

/**
 * Supersede `secondaryPublicId` into `primaryPublicId` after re-checking every
 * invariant inside one transaction (rows locked, identity keys locked). The
 * supersession row update, identity keys and the audit row commit together;
 * any failure rolls everything back. Re-running on an already reconciled pair
 * is a no-op.
 * @param {import('pg').Pool} pool
 * @param {{
 *   primaryPublicId: string,
 *   secondaryPublicId: string,
 *   actor?: { publicId?: string, email?: string, username?: string, role?: string }|null,
 *   auditLogInTransaction: (client: object, event: object) => Promise<void>,
 *   dryRun?: boolean,
 *   verifyMoved?: boolean, // ask the publisher whether one address redirects to the other
 *   deps?: { readArtifact?: Function, fetchUrl?: Function },
 *   accept?: { reason?: string, secondaryOnlyContext?: boolean, decisionConflicts?: string[] }|null
 * }} input
 */
export async function reconcileDuplicateReports(pool, input) {
  const { primaryPublicId, secondaryPublicId, actor = null, auditLogInTransaction, dryRun = false, verifyMoved = false, deps = {}, accept = null } = input;
  // Network before the transaction: no row lock is held while a publisher answers.
  let moved = null;
  if (verifyMoved) {
    const load = async (publicId) => (await pool.query('SELECT * FROM threat_reports WHERE public_id = $1::uuid', [publicId])).rows[0] || null;
    const [p0, s0] = [await load(primaryPublicId), await load(secondaryPublicId)];
    const before = [p0 && await resolveStoredReportIdentity(pool, p0, deps), s0 && await resolveStoredReportIdentity(pool, s0, deps)];
    const after = await withMovedArticleProof(before[0], before[1], deps);
    const gained = (i) => (after[i]?.keys || []).filter((k) => !(before[i]?.keys || []).includes(k));
    moved = { primary: gained(0), secondary: gained(1) };
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Lock both rows in id order (no deadlock with a concurrent reverse request).
    const { rows: order } = await client.query(
      'SELECT id, public_id FROM threat_reports WHERE public_id = ANY($1::uuid[]) ORDER BY id',
      [[primaryPublicId, secondaryPublicId]]
    );
    for (const r of order) await loadReportForUpdate(client, r.public_id);
    const primary = await loadReportForUpdate(client, primaryPublicId);
    const secondary = await loadReportForUpdate(client, secondaryPublicId);
    if (primary && secondary && Number(secondary.superseded_by_report_id) === Number(primary.id)) {
      await client.query('ROLLBACK');
      return { status: 'already_reconciled', primary_report_id: primary.public_id, secondary_report_id: secondary.public_id };
    }
    const withMoved = (identity, keys) => (identity && keys?.length ? { ...identity, keys: [...identity.keys, ...keys] } : identity);
    const primaryIdentity = withMoved(primary ? await resolveStoredReportIdentity(client, primary, deps) : null, moved?.primary);
    const secondaryIdentity = withMoved(secondary ? await resolveStoredReportIdentity(client, secondary, deps) : null, moved?.secondary);
    const plan = await planReportReconciliation(client, { primary, secondary, primaryIdentity, secondaryIdentity, accept });
    if (!plan.ok || dryRun) {
      await client.query('ROLLBACK');
      return { status: plan.ok ? 'dry_run' : 'blocked', plan, primaryIdentity, secondaryIdentity };
    }
    await lockIdentityKeys(client, [...primaryIdentity.keys, ...secondaryIdentity.keys].map((k) => k.key));
    const decidedAt = new Date().toISOString();
    const supersession = {
      reason: 'reconciliation',
      decided_by: actor?.email || actor?.username || actor?.publicId || 'system',
      decided_at: decidedAt,
      identity_version: secondaryIdentity.version,
      primary_public_id: primary.public_id,
      evidence: plan.shared_keys,
      checks: plan.checks,
      accepted: plan.accepted,
      secondary_only: plan.secondary_only
    };
    const marked = await markReportSuperseded(client, {
      reportId: Number(secondary.id),
      primaryId: Number(primary.id),
      supersession
    });
    if (!marked) throw Object.assign(new Error('Secondary report could not be superseded'), { code: 'supersede_failed' });
    const primaryKeys = await recordIdentityKeys(client, primary.id, primaryIdentity.keys, 'reconciliation');
    const secondaryKeys = await recordIdentityKeys(client, secondary.id, secondaryIdentity.keys, 'reconciliation');
    for (const [row, identity] of [[primary, primaryIdentity], [secondary, secondaryIdentity]]) {
      await client.query(
        `UPDATE threat_reports SET source_identity = $2::jsonb WHERE id = $1 AND source_identity IS NULL`,
        [row.id, JSON.stringify({ ...identity, outcome: 'reconciled', claimed_at: decidedAt })]
      );
    }
    await auditLogInTransaction(client, {
      action: AUDIT_ACTION.THREAT_LIBRARY_REPORT_SUPERSEDED,
      ...reportAuditEntity(secondary),
      severity: AUDIT_SEVERITY.INFO,
      status: AUDIT_STATUS.SUCCESS,
      actor: actor || null,
      ...(actor ? {} : { actorRole: 'system', actorUsername: 'reconciliation' }),
      source: 'system',
      metadata: {
        ...reportAuditSnapshot(secondary),
        superseded_by_report_id: primary.public_id,
        superseded_by_title: primary.title,
        reason: 'reconciliation',
        shared_identity_keys: plan.shared_keys.map((k) => k.key),
        checks: plan.checks,
        accepted: plan.accepted,
        secondary_only: plan.secondary_only
      }
    });
    await client.query('COMMIT');
    return {
      status: 'reconciled',
      primary_report_id: primary.public_id,
      secondary_report_id: secondary.public_id,
      plan,
      identity_keys: { primary: primaryKeys, secondary: secondaryKeys }
    };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Order the reports of one logical article for the duplicate audit: the
 * report that already is the group's primary (not superseded) first, then
 * finalized before unfinalized, then the oldest import, then the lowest id.
 * A superseded report is never recommended as primary.
 * @param {object[]} members threat_reports rows of one identity group
 * @returns {object[]} new array, recommended primary first
 */
export function rankLogicalReportMembers(members) {
  return [...(members || [])].sort((a, b) =>
    (Number(a.superseded_by_report_id != null) - Number(b.superseded_by_report_id != null))
    || (Boolean(b.finalized_at) - Boolean(a.finalized_at))
    || (new Date(a.created_at) - new Date(b.created_at))
    || (Number(a.id) - Number(b.id)));
}

/**
 * True when `report` resolves (directly or through a supersession chain inside
 * `members`) to `primaryId`.
 * @param {object} report
 * @param {number|string} primaryId
 * @param {object[]} members
 */
export function isSupersededInto(report, primaryId, members) {
  const byId = new Map((members || []).map((m) => [Number(m.id), m]));
  const seen = new Set();
  let current = report;
  while (current?.superseded_by_report_id != null && !seen.has(Number(current.id))) {
    seen.add(Number(current.id));
    if (Number(current.superseded_by_report_id) === Number(primaryId)) return true;
    current = byId.get(Number(current.superseded_by_report_id));
  }
  return false;
}
