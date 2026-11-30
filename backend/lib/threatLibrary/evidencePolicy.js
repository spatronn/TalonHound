/**
 * Evidence tiers + promotion policy for Threat Library candidates.
 *
 * Deterministic decisions (no AI needed):
 *  - explicit IOC / C2 section occurrence → malicious, strong source assertion
 *  - only reference / source / footer occurrences → context_only
 *  - filename / code identifier / non-network → excluded from IOC review
 * Everything else is a body mention the model must classify (ai_needed).
 *
 * Confidence alone is never sufficient for malicious batch approval.
 */

import { NEGATIVE_ZONES, STRONG_IOC_ZONES, evidenceTierForZone } from './documentZones.js';
import { CONFIDENCE_POLICY } from './constants.js';
import { aggregateSourceObservation } from './sourceObservation.js';
import { decideMembership, MEMBERSHIP_OUTCOME, SECTION_AUTHORITY } from './membershipDecision.js';
import {
  SOURCE_RELATIONS,
  attachOccurrenceRelations,
  isStructuredCodeRow,
  lineContainingObservable,
  strongestSourceRelation,
  isInventoryRowLine
} from './indicatorScope.js';
import { NON_NETWORK_RESOLVED_TYPES, NETWORK_IOC_TYPES, validateCanonicalIocValue } from './observableTypeResolver.js';
import {
  isLoopbackOrLocalhostAddress,
  isPrivateOrReservedAddress,
  isRfcExampleDomain,
  isSpecialUseLocalName
} from './candidateValue.js';
import { hasDelegatedDnsSuffix } from './observableTypeResolver.js';
import {
  EXPLICIT_PUBLISHER_IOC_ASSERTIONS,
  hasAuthoritativePublisherIocScope,
  hasPublisherIocSectionOccurrence,
  isPublisherAssertedReportIoc,
  isPublisherAuthoritativeReportIocMember,
  publisherAuthoritativeIocMembershipSql
} from './indicatorMembership.js';

export {
  EXPLICIT_PUBLISHER_IOC_ASSERTIONS,
  hasAuthoritativePublisherIocScope,
  hasPublisherIocSectionOccurrence,
  isPublisherAssertedReportIoc,
  isPublisherAuthoritativeReportIocMember,
  publisherAuthoritativeIocMembershipSql
};

export const EVIDENCE_TIERS = Object.freeze({
  A: 'explicit_ioc_assertion',
  B: 'direct_malicious_behavior',
  C: 'contextual_mention',
  D: 'negative_context_only'
});

export const SOURCE_ASSERTIONS = Object.freeze({
  EXPLICIT_IOC: 'explicit_ioc',
  EXPLICIT_C2: 'explicit_c2',
  EXPLICIT_OPERATIONAL: 'explicit_operational_infrastructure',
  BODY_MENTION: 'body_mention',
  PROVIDER_SERVICE: 'provider_service',
  REFERENCE_ONLY: 'reference_only',
  SOURCE_METADATA: 'source_metadata',
  NON_IOC: 'non_ioc'
});

function evidenceRecord(candidate) {
  return candidate?.evidence && typeof candidate.evidence === 'object' ? candidate.evidence : {};
}

/** Confidence assigned to an explicit report assertion (report says it is an IOC). */
export const EXPLICIT_ASSERTION_CONFIDENCE = 0.9;

const MALICIOUS_ROLES = new Set([
  'command_and_control',
  'redirector',
  'payload_hosting',
  'malware_download',
  'phishing',
  'tracking',
  'malicious_infrastructure',
  'delivery',
  'malware_sample'
]);

const HASH_TYPES = new Set(['md5', 'sha1', 'sha256']);

/** Relation markers that decide a prose occurrence one way or the other. */
const DECISIVE_PROSE_MARKERS = new Set(['contextual', 'provider', 'benign', 'excluded_zone']);

/**
 * Every occurrence names the observable as a legitimate / signed component
 * (marker `benign`) or sits in an excluded zone: reference context, whatever
 * the zone or the model says.
 * @param {object} candidate annotated candidate
 */
function isBenignComponentOnly(candidate) {
  const occ = Array.isArray(candidate.occurrences) ? candidate.occurrences : [];
  // Only detection-rule / alert captions name the value ("Unusual Network
  // Connection to …: tool to X"): a rule matched it; the publisher asserts nothing.
  if (occ.length && occ.every((o) => o.relation_marker === 'detection_alert' || o.relation_marker === 'excluded_zone') &&
      occ.some((o) => o.relation_marker === 'detection_alert')) {
    return true;
  }
  // Only citation entries / the publisher's own tooling links (and excluded zones).
  if (occ.length && occ.every((o) => o.relation_marker === 'citation' || o.relation_marker === 'excluded_zone') &&
      occ.some((o) => o.relation_marker === 'citation')) {
    return true;
  }
  if (!occ.length || !occ.some((o) => o.relation_marker === 'benign')) return false;
  // The publisher's own stance (legitimate / dual-use / not inherently
  // malicious) decides unless another occurrence asserts the value: an
  // indicator row, an operational clause or an endpoint. Neutral mentions
  // elsewhere ("cloudflared talking to X") do not outweigh the stance.
  return occ.every((o) => o.asserted !== true && o.relation_marker !== 'operational' && o.relation_marker !== 'structural_row');
}

/**
 * The publisher disclaimed the report's observables as indicators (document
 * stance, `publisher_disclaimer`) and no occurrence of this value asserts it.
 * @param {object} candidate annotated candidate
 */
function isDisclaimedUnasserted(candidate) {
  if (candidate.publisher_disclaimer !== true) return false;
  const occ = Array.isArray(candidate.occurrences) ? candidate.occurrences : [];
  return occ.every((o) => o.asserted !== true && o.relation_marker !== 'operational' && o.relation_marker !== 'structural_row');
}

/**
 * Publisher stance and assertion disagree about the same value: one
 * occurrence calls it legitimate / dual-use, another asserts it. The
 * assertion keeps membership; the conflict is recorded for review.
 * @param {object} candidate annotated candidate
 */
function hasStanceConflict(candidate) {
  const occ = Array.isArray(candidate.occurrences) ? candidate.occurrences : [];
  return occ.some((o) => o.relation_marker === 'benign') &&
    occ.some((o) => o.asserted === true || o.relation_marker === 'operational' || o.relation_marker === 'structural_row');
}

/**
 * A file hash mentioned in prose with no decisive relation either way ("the
 * attachment with MD5 …", "RedCore Loader (MD5: …)"). When the publisher also
 * curated an IOC section, such a mention is not automatically context: a hash
 * names a sample, so the model assesses it. URLs / domains / IPs keep the
 * curated-scope rule (documentation, advisory and vendor links are the common
 * case); a URL reaches the model through an operational relation ("GET request
 * to", "fetches … from").
 * @param {object} candidate annotated candidate
 */
function isUndecidedProseSampleHash(candidate) {
  if (!HASH_TYPES.has(String(candidate.candidate_type || ''))) return false;
  const occ = Array.isArray(candidate.occurrences) ? candidate.occurrences : [];
  return occ.length > 0 && occ.every((o) => !DECISIVE_PROSE_MARKERS.has(String(o.relation_marker || '')));
}

/**
 * Roles a file hash can carry. A hash identifies a file, never a network
 * endpoint, so infrastructure roles (command_and_control, redirector,
 * payload_hosting, hosting_platform, …) are invalid on it whatever the model
 * or a bundle says. `tool` is the non-IOC artifact role set by excludeFromIoc.
 */
const FILE_HASH_ROLES = new Set(['malware_sample', 'security_tool', 'tool', 'reference', 'unknown']);

/**
 * Deterministic IOC type ↔ role compatibility. Mutates and returns the
 * candidate; an incompatible hash role becomes `malware_sample` when the
 * candidate is malicious/suspicious or the rejected role was a malicious one,
 * otherwise `reference`. Other types are left unchanged.
 * @param {object} candidate
 */
export function enforceRoleTypeCompatibility(candidate) {
  if (!candidate || !HASH_TYPES.has(String(candidate.candidate_type))) return candidate;
  const role = String(candidate.role || 'unknown');
  if (FILE_HASH_ROLES.has(role)) return candidate;
  const malicious =
    candidate.assessment === 'malicious' || candidate.assessment === 'suspicious' || MALICIOUS_ROLES.has(role);
  candidate.role = malicious ? 'malware_sample' : 'reference';
  return candidate;
}

/**
 * @param {object} candidate
 * @returns {'A'|'B'|'C'|'D'}
 */
export function strongestEvidenceTier(candidate) {
  const occ = Array.isArray(candidate.occurrences) ? candidate.occurrences : [];
  if (!occ.length) {
    return evidenceTierForZone(candidate.zone || candidate.section);
  }
  let best = 'D';
  const rank = { A: 4, B: 3, C: 2, D: 1 };
  for (const o of occ) {
    const t = evidenceTierForZone(o.zone || o.section_kind);
    if (rank[t] > rank[best]) best = t;
  }
  return best;
}

/**
 * Aggregate occurrence zones into promotion flags.
 *
 * `hasStrong` means the source ASSERTS the observable: an occurrence inside an
 * authoritative section that is a row (table / list / value line / endpoint)
 * or an operational clause. A narrative mention that merely sits inside a C2
 * or IOC section is `hasStrongZoneNarrative`, never an assertion by itself.
 * Occurrences without relation annotations (legacy records) fall back to zone.
 * @param {object} candidate
 */
export function summarizeOccurrenceEvidence(candidate) {
  const occ = Array.isArray(candidate.occurrences) ? candidate.occurrences : [];
  const zones = occ.map((o) => o.zone || o.section_kind).filter(Boolean);
  if (!zones.length && candidate.zone) zones.push(candidate.zone);

  const annotated = occ.some((o) => o.asserted != null || o.occurrence_kind != null);
  // A value read from a table's reference / prose cell never carries the
  // section's authority by itself (tl-candidates-v37).
  const strongZoneOcc = occ.filter(
    (o) => o.reference_cell !== true && o.description_cell !== true && o.hosts_file_entry !== true && o.truncated_duplicate !== true &&
      STRONG_IOC_ZONES.has(String(o.zone || o.section_kind || ''))
  );
  const assertedOcc = annotated ? strongZoneOcc.filter((o) => o.asserted === true) : strongZoneOcc;
  const hasStrong = occ.length ? assertedOcc.length > 0 : zones.some((z) => STRONG_IOC_ZONES.has(z));
  const hasStrongZoneNarrative = annotated && strongZoneOcc.some((o) => o.asserted !== true);
  const hasUnresolvedStrongNarrative =
    annotated && strongZoneOcc.some((o) => o.asserted !== true && (o.relation_marker === 'none' || o.relation_marker === 'empty'));
  const assertedZones = assertedOcc.map((o) => o.zone || o.section_kind);
  const hasC2 = (hasStrong ? assertedZones : zones).some((z) => z === 'c2_section');
  const hasOperational = (hasStrong ? assertedZones : zones).some((z) => z === 'operational_infrastructure');
  const hasBody = zones.some((z) => z === 'report_body' || z === 'unknown' || z === 'code');
  const onlyNegative = zones.length > 0 && zones.every((z) => NEGATIVE_ZONES.has(z));
  const hasEndpoint = occ.some((o) => o.form === 'ip_port' || o.port != null);
  // A sentence outside the curated table that names these values as indicators.
  const hasDeclaredIndicator = occ.some((o) => o.relation_marker === 'declared_indicator');

  let tier = strongestEvidenceTier({ ...candidate, occurrences: occ.length ? occ : [{ zone: candidate.zone }] });
  if (tier === 'A' && !hasStrong) tier = 'B';

  return {
    zones,
    hasStrong,
    hasStrongZoneNarrative,
    hasUnresolvedStrongNarrative,
    hasC2,
    hasOperational,
    hasBody,
    hasEndpoint,
    hasDeclaredIndicator,
    onlyNegative,
    tier
  };
}

/**
 * Terminal exclusion from the IOC review set (context retained, never promoted).
 * @param {object} candidate
 * @param {object} summary
 * @param {{ role: string, policy: string }} opts
 */
function excludeFromIoc(candidate, summary, opts) {
  candidate.assessment = 'context_only';
  candidate.role = opts.role;
  candidate.match_state = 'context_only';
  candidate.is_ioc = false;
  candidate.evidence_tier = summary.tier;
  candidate.evidence_summary = summary;
  candidate.policy_decision = opts.policy;
  candidate.source_assertion = SOURCE_ASSERTIONS.NON_IOC;
  candidate.evidence_strength = 'none';
  candidate.ai_needed = false;
  candidate.decision_source = 'deterministic';
  candidate.ai_role_suggestion = null;
  candidate.membership_decision = decideMembership(
    { excluded: true, exclusion_reason: opts.policy, refs: occurrenceRefs(candidate) },
    { explicit: false, source_assertion: SOURCE_ASSERTIONS.NON_IOC },
    { role: opts.role },
    {},
    { document_has_asserting_section: candidate.document_has_authoritative_scope === true },
    {}
  );
  return candidate;
}

/** Bounded evidence references of a decision (where the value was read). */
function occurrenceRefs(candidate) {
  return (Array.isArray(candidate.occurrences) ? candidate.occurrences : []).slice(0, 8).map((o) => ({
    block_id: o.block_id || null,
    section_path: Array.isArray(o.section_path) ? o.section_path.slice(-2) : null,
    form: o.form || null,
    table_row: o.table_row ?? null
  }));
}

/** Authority of the section holding an occurrence. */
function occurrenceAuthority(o) {
  if (o.section_authority) return o.section_authority;
  const zone = String(o.zone || o.section_kind || '');
  if (STRONG_IOC_ZONES.has(zone)) return SECTION_AUTHORITY.ASSERTING;
  if (NEGATIVE_ZONES.has(zone)) return SECTION_AUTHORITY.NON_ASSERTING;
  return SECTION_AUTHORITY.UNCERTAIN;
}

const RELATION_MARKERS_NOT_EVIDENCE = new Set(['benign', 'provider', 'citation', 'excluded_zone', 'detection_alert', 'context_cell', 'hosts_file_entry', 'truncated_duplicate']);

/**
 * The occurrence is a publisher row, read from its structure: a typed table
 * cell, or a line that holds the value as a list entry. A bullet of narrative
 * text is not a row, even though it sits in a list element.
 */
function isStructuredRowOccurrence(candidate, o) {
  if (RELATION_MARKERS_NOT_EVIDENCE.has(String(o.relation_marker || ''))) return false;
  if (o.reference_cell === true || o.description_cell === true) return false;
  if (String(o.form || '') === 'email_domain') return false;
  // Only an indicator column of an interpreted table produces this form.
  if (String(o.form || '') === 'table_row') return true;
  const text = String(o.surrounding_text || '');
  const line = lineContainingObservable(text, candidate.normalized_value) || text;
  if (String(o.block_type || '') === 'code') return isStructuredCodeRow(line, candidate.normalized_value);
  return isInventoryRowLine(line);
}

/** Policies that record a publisher stance or a non-actionable identity. */
const SCOPE_DEPENDENT_CONTEXT_POLICIES = new Set([
  'context_only_narrative_with_authoritative_scope',
  'context_only_contextual_mention_in_indicator_section'
]);

/**
 * Decide membership from the evidence the policy read, and align the row's
 * review fields with the outcome. A needs_review value is not context: it keeps
 * the model's assessment or stays unknown, and the model is asked about it.
 * @param {object} candidate
 * @param {{ relation: string|null, summary: object, undecidedSampleHash: boolean }} ctx
 */
function applyMembershipDecision(candidate, { relation, summary, undecidedSampleHash, aiUpdate = null }) {
  const occ = Array.isArray(candidate.occurrences) ? candidate.occurrences : [];
  const policy = String(candidate.policy_decision || '');
  const stanceBlocked = policy.startsWith('context_only_') && !SCOPE_DEPENDENT_CONTEXT_POLICIES.has(policy)
    || policy === 'demoted_provider_service' || policy === 'demoted_weak_evidence';
  // The merge records ai_classification after this pass: an update being applied now counts as applied.
  const ai = candidate.ai_classification && typeof candidate.ai_classification === 'object'
    ? candidate.ai_classification
    : aiUpdate?.assessment ? { assessment: aiUpdate.assessment, applied: true, supported: null } : {};
  const decision = decideMembership(
    {
      structured_row: occ.some((o) => occurrenceAuthority(o) !== SECTION_AUTHORITY.NON_ASSERTING && isStructuredRowOccurrence(candidate, o)),
      operational_clause: relation === SOURCE_RELATIONS.OPERATIONAL_MALICIOUS,
      undecided_sample_hash: undecidedSampleHash || isUndecidedProseSampleHash(candidate),
      unresolved_section_narrative: summary.hasUnresolvedStrongNarrative === true,
      refs: occurrenceRefs(candidate)
    },
    { explicit: policy === 'explicit_report_assertion', source_assertion: candidate.source_assertion || null },
    { role: candidate.role || null },
    { blocked: stanceBlocked, reason: stanceBlocked ? policy : null },
    { sections: occ.map(occurrenceAuthority), document_has_asserting_section: candidate.document_has_authoritative_scope === true },
    {
      // A replay whose quote no longer grounds (stale) does not keep the label.
      // A fresh model reading still records what the model said.
      assessment: ai.stale === true ? null : (ai.assessment || (candidate.decision_source === 'ai' ? candidate.assessment : null)),
      supported: ai.supported ?? null,
      applied: ai.applied ?? null
    }
  );
  candidate.membership_decision = decision;
  if (decision.outcome === MEMBERSHIP_OUTCOME.NEEDS_REVIEW && candidate.assessment === 'context_only') {
    const modelSaid = String(ai.assessment || '').toLowerCase();
    candidate.assessment = (modelSaid === 'malicious' || modelSaid === 'suspicious') && ai.supported === true ? modelSaid : 'unknown';
    if (!candidate.role || candidate.role === 'reference') candidate.role = 'unknown';
    candidate.match_state = undefined;
    candidate.source_assertion = SOURCE_ASSERTIONS.BODY_MENTION;
    candidate.evidence_strength = 'medium';
    candidate.ai_needed = !ai.assessment;
    candidate.decision_source = ai.assessment ? 'ai' : 'pending';
  } else if (decision.outcome === MEMBERSHIP_OUTCOME.NEEDS_REVIEW && !ai.assessment && candidate.decision_source !== 'ai') {
    candidate.ai_needed = true;
  }
}

function deterministicRole(candidate, summary) {
  if (HASH_TYPES.has(String(candidate.candidate_type))) return 'malware_sample';
  if (summary.hasC2 || summary.hasEndpoint) return 'command_and_control';
  if (summary.hasOperational) return 'hosting_platform';
  return 'malicious_infrastructure';
}

const EXPLICIT_ROLES = new Set([...MALICIOUS_ROLES, 'hosting_platform']);

/**
 * Restore / recompute reserved + loopback / localhost flags from the
 * normalized identity. Extractor flags can be missing on reload / AI-merge
 * paths; publisher assertion must never turn loopback into actionable C2.
 * @param {object} candidate
 */
export function annotateNonActionableNetworkIdentity(candidate) {
  if (!candidate) return candidate;
  const ev = evidenceRecord(candidate);
  if (candidate.reserved_address !== true && ev.reserved_address === true) candidate.reserved_address = true;
  if (candidate.rfc_example !== true && ev.rfc_example === true) candidate.rfc_example = true;
  if (candidate.non_actionable_local !== true && ev.non_actionable_local === true) {
    candidate.non_actionable_local = true;
  }
  const type = String(candidate.candidate_type || '').toLowerCase();
  const value = String(candidate.normalized_value || '').trim();
  if (!value) return candidate;
  if (type === 'ip' || type === 'ipv6' || type === 'cidr') {
    const addr = value.split('/')[0];
    if (isPrivateOrReservedAddress(addr)) candidate.reserved_address = true;
    if (isLoopbackOrLocalhostAddress(addr)) {
      candidate.non_actionable_local = true;
      candidate.reserved_address = true;
    }
  } else if (type === 'domain') {
    if (isRfcExampleDomain(value)) candidate.rfc_example = true;
    if (isLoopbackOrLocalhostAddress(value)) {
      candidate.non_actionable_local = true;
      candidate.rfc_example = true;
    } else if (isSpecialUseLocalName(value)) {
      // ".local" / ".internal" / ".lan": resolvable only inside a local network.
      candidate.non_actionable_local = true;
    }
  } else if (type === 'url') {
    // A URL is no more actionable than its host: http://localhost/…,
    // http://10.0.0.5/…, http://nas.local/… stay context like the bare host.
    const host = hostOfUrl(value);
    if (host) {
      const bare = host.replace(/^\[|\]$/g, '');
      if (isLoopbackOrLocalhostAddress(bare) || isSpecialUseLocalName(bare)) {
        candidate.non_actionable_local = true;
        candidate.reserved_address = true;
      } else if (/^[\d.]+$/.test(bare) || bare.includes(':')) {
        if (isPrivateOrReservedAddress(bare)) candidate.reserved_address = true;
      }
    }
  }
  return candidate;
}

function hostOfUrl(value) {
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `http://${value}`).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Apply structural evidence constraints (optionally merging an AI update).
 * @param {object} candidate — mutable candidate record
 * @param {object} [aiUpdate]
 */
export function applyEvidencePolicy(candidate, aiUpdate = null) {
  // Occurrence structure + relation first: every later decision (assertion,
  // tier, narrative demotion) reads the annotated occurrences, never raw zones.
  attachOccurrenceRelations(candidate);
  annotateNonActionableNetworkIdentity(candidate);
  const summary = summarizeOccurrenceEvidence(candidate);
  const resolvedType = candidate.resolved_type || candidate.candidate_type;
  candidate.occurrence_count = Array.isArray(candidate.occurrences)
    ? candidate.occurrences.length
    : candidate.occurrence_count || 0;

  // Gate 0 — incomplete URL path prefixes of a longer sibling URL in the same
  // document (bare "http://host/t/" next to "http://host/t/a779ab").
  if (candidate.incomplete_url_prefix === true || evidenceRecord(candidate).incomplete_url_prefix === true) {
    return excludeFromIoc(candidate, summary, {
      role: 'reference',
      policy: 'ioc_excluded_incomplete_url_prefix'
    });
  }

  // Gate 1 — non-network artifacts (mutex / code / config identifiers, relative
  // paths, filenames) never promote as IOC, whatever zone or AI says.
  const nonNetworkType =
    NON_NETWORK_RESOLVED_TYPES.has(String(resolvedType)) || NON_NETWORK_RESOLVED_TYPES.has(String(candidate.candidate_type));
  if (nonNetworkType || candidate.is_ioc === false) {
    return excludeFromIoc(candidate, summary, {
      role: resolvedType === 'code_identifier' || candidate.artifact_kind === 'code' ? 'tool' : 'reference',
      policy: 'ioc_excluded_non_network'
    });
  }

  // Gate 2 — legacy typing reasons that mark a mis-typed domain.
  if (
    candidate.candidate_type === 'domain' &&
    (candidate.typing_reason === 'file_extension' ||
      candidate.typing_reason === 'url_path_basename' ||
      candidate.typing_reason === 'camel_method' ||
      candidate.typing_reason === 'method_suffix')
  ) {
    return excludeFromIoc(candidate, summary, { role: 'reference', policy: 'ioc_excluded_typing' });
  }

  // Gate 3 — canonical shape. Only a supported IOC type with a valid canonical
  // value can enter review; a syntactic guess (relative path typed "url", a
  // sentence typed "domain") is excluded here even if an earlier stage or the
  // model called it malicious. AI confidence never bypasses this gate.
  if (candidate.candidate_type !== 'cve' && candidate.candidate_type !== 'attack_technique') {
    const type = String(candidate.candidate_type || '').toLowerCase();
    const canonical = NETWORK_IOC_TYPES.has(type)
      ? validateCanonicalIocValue(type, candidate.normalized_value)
      : { ok: false, reason: 'unsupported_ioc_type' };
    if (!canonical.ok) {
      candidate.canonical_rejection = canonical.reason;
      return excludeFromIoc(candidate, summary, { role: 'reference', policy: 'ioc_excluded_invalid_canonical' });
    }
    // Gate 3b — a "domain" whose last label is not a delegated DNS suffix
    // (systemd unit "sd-pam.service", stylesheet "08x.css", "a.internal") can
    // never resolve in public DNS: a system / file identifier, not a host —
    // even when the publisher listed it under "Host Indicators".
    // A value the publisher explicitly typed "Domain" in an indicator table
    // keeps that reading (explicit-table completeness; quality check 12 warns).
    const declaredDomain = (Array.isArray(candidate.table_rows) ? candidate.table_rows : [])
      .concat(Array.isArray(evidenceRecord(candidate).table_rows) ? evidenceRecord(candidate).table_rows : [])
      .some((r) => String(r?.declared_type || '').toLowerCase() === 'domain');
    if (type === 'domain' && !declaredDomain && !hasDelegatedDnsSuffix(candidate.normalized_value)) {
      candidate.canonical_rejection = 'undelegated_dns_suffix';
      return excludeFromIoc(candidate, summary, { role: 'reference', policy: 'ioc_excluded_undelegated_suffix' });
    }
  }

  const relation = candidate.source_relation || strongestSourceRelation(candidate);
  const hasAuthoritativeScope = candidate.document_has_authoritative_scope === true;
  // A bare documentation domain is a placeholder wherever it is listed.
  const placeholderApex = candidate.candidate_type === 'domain' && /^(?:www\.)?example\.(?:com|org|net)$/.test(String(candidate.normalized_value || ''));
  const explicit = (summary.hasStrong || summary.hasDeclaredIndicator) && !placeholderApex;
  const reportSource = candidate.is_report_source === true;
  const benignComponent = !explicit && (isBenignComponentOnly(candidate) || isDisclaimedUnasserted(candidate));
  candidate.stance_conflict = hasStanceConflict(candidate) || undefined;
  const proseForModel =
    !explicit && hasAuthoritativeScope && relation !== SOURCE_RELATIONS.OPERATIONAL_MALICIOUS && isUndecidedProseSampleHash(candidate);

  if (aiUpdate) {
    if (explicit) {
      if (aiUpdate.role && EXPLICIT_ROLES.has(String(aiUpdate.role))) candidate.role = aiUpdate.role;
      if (aiUpdate.confidence != null) {
        candidate.confidence = Math.max(Number(aiUpdate.confidence) || 0, EXPLICIT_ASSERTION_CONFIDENCE);
      }
      candidate.ai_role_suggestion = aiUpdate.role || null;
    } else if (
      benignComponent ||
      relation === SOURCE_RELATIONS.PROVIDER_SERVICE ||
      (hasAuthoritativeScope && relation === SOURCE_RELATIONS.CONTEXTUAL && !summary.hasUnresolvedStrongNarrative && !proseForModel)
    ) {
      // Source-scope / provider relation dominate AI maliciousness guesses.
      if (aiUpdate.role === 'hosting_platform' || aiUpdate.role === 'legitimate_service' || aiUpdate.role === 'reference') {
        candidate.role = aiUpdate.role;
      }
      candidate.ai_role_suggestion = aiUpdate.role || null;
    } else {
      if (aiUpdate.assessment) candidate.assessment = aiUpdate.assessment;
      if (aiUpdate.role) candidate.role = aiUpdate.role;
      if (aiUpdate.confidence != null) candidate.confidence = aiUpdate.confidence;
      candidate.decision_source = 'ai';
    }
  }

  // Domains that exist only as the host part of an email address
  // (intelreports@vendor.com, ops@gmail.com) are contact / account metadata,
  // not threat observables — including contact blurbs inside an IOC appendix.
  // Explicitly listed domains (standalone / table / list rows) are unaffected.
  const occs = Array.isArray(candidate.occurrences) ? candidate.occurrences : [];
  const onlyEmailDomain =
    String(candidate.candidate_type || '').toLowerCase() === 'domain' &&
    occs.length > 0 &&
    occs.every((o) => String(o?.form || '') === 'email_domain');

  // Loopback / reserved addresses stay Context Only even when the publisher
  // listed them inside an IOC / C2 section. Publisher declaration does not
  // override fundamental network semantics (a loopback listener is not
  // attacker-controlled remote infrastructure). RFC documentation domains
  // (example.com, …) still lose to an explicit publisher row — fixtures and
  // some reports use those suffixes as stand-ins for real C2 names.
  const nonActionableLocalOrReserved =
    candidate.non_actionable_local === true || candidate.reserved_address === true;
  // Unlabelled body lists whose lead-in names legitimate / shared services
  // (documentZones demoteLegitimateServiceListDiscovery). Values stay visible
  // as candidates but must not become Indicators in MODE B either.
  const onlyLegitimateServiceList =
    occs.length > 0 &&
    occs.every((o) => String(o?.zone_reason || '') === 'legitimate_service_list') &&
    !summary.hasStrong;
  // Values that exist only in a table's reference column ("Source" /
  // "Download" / "Homepage" of a tool row): where the subject is published,
  // not an observable the publisher attributes to the actor (tl-table-v9).
  // Values only in a row's prose cell that never asserted them (no role
  // clause, or not an explicit IOC table) are row context (tl-candidates-v37).
  const onlyReferenceCells = occs.length > 0 && occs.every((o) => o?.reference_cell === true || o?.description_cell === true);
  // Hosts the sample sinkholes in the hosts file ("0.0.0.0 telemetry.vendor")
  // are what it blocks, not where it connects (tl-table-v12).
  const onlyHostsFileEntries = occs.length > 0 && occs.every((o) => o?.hosts_file_entry === true);
  // A mistyped / truncated copy of a URL the publisher lists in a table
  // (tl-candidates-v40): the listed value is the Indicator.
  const onlyTruncatedDuplicate = occs.length > 0 && occs.every((o) => o?.truncated_duplicate === true);
  if ((onlyHostsFileEntries || onlyTruncatedDuplicate) && !reportSource) {
    candidate.assessment = 'context_only';
    candidate.role = 'reference';
    candidate.match_state = 'context_only';
    candidate.policy_decision = onlyHostsFileEntries ? 'context_only_hosts_file_entry' : 'context_only_truncated_duplicate';
    candidate.source_assertion = SOURCE_ASSERTIONS.REFERENCE_ONLY;
    candidate.evidence_strength = 'none';
    candidate.ai_needed = false;
    candidate.decision_source = 'deterministic';
    if (candidate.confidence == null) candidate.confidence = 0.8;
  } else if (onlyReferenceCells && !reportSource) {
    candidate.assessment = 'context_only';
    candidate.role = 'reference';
    candidate.match_state = 'context_only';
    // A resolution column ("Resolved IP") holds the row domain's DNS answer
    // (tl-table-v11); it is reported apart from tool reference links.
    candidate.policy_decision = occs.every((o) => o?.typing_reason === 'resolution_column')
      ? 'context_only_resolution_column'
      : occs.every((o) => o?.typing_reason === 'legitimate_column')
        ? 'context_only_legitimate_column'
        : occs.every((o) => o?.reference_cell === true)
        ? 'context_only_reference_column'
        : 'context_only_table_description';
    candidate.source_assertion = SOURCE_ASSERTIONS.REFERENCE_ONLY;
    candidate.evidence_strength = 'none';
    candidate.ai_needed = false;
    candidate.decision_source = 'deterministic';
    if (candidate.confidence == null) candidate.confidence = 0.8;
  } else if (onlyEmailDomain) {
    candidate.assessment = 'context_only';
    candidate.role = 'reference';
    candidate.match_state = 'context_only';
    candidate.policy_decision = 'context_only_email_domain';
    candidate.source_assertion = SOURCE_ASSERTIONS.REFERENCE_ONLY;
    candidate.evidence_strength = 'none';
    candidate.ai_needed = false;
    candidate.decision_source = 'deterministic';
    if (candidate.confidence == null) candidate.confidence = 0.75;
  } else if (onlyLegitimateServiceList) {
    candidate.assessment = 'context_only';
    candidate.role = 'legitimate_service';
    candidate.match_state = 'context_only';
    candidate.policy_decision = 'context_only_legitimate_service_list';
    candidate.source_assertion = SOURCE_ASSERTIONS.PROVIDER_SERVICE;
    candidate.evidence_strength = 'none';
    candidate.ai_needed = false;
    candidate.decision_source = 'deterministic';
    if (candidate.confidence == null) candidate.confidence = 0.8;
  } else if (!reportSource && nonActionableLocalOrReserved) {
    candidate.assessment = 'context_only';
    if (!candidate.role || candidate.role === 'unknown' || MALICIOUS_ROLES.has(String(candidate.role))) {
      candidate.role = 'reference';
    }
    candidate.match_state = 'context_only';
    candidate.policy_decision = candidate.non_actionable_local === true
      ? 'context_only_non_actionable_local'
      : 'context_only_reserved_address';
    candidate.source_assertion = SOURCE_ASSERTIONS.REFERENCE_ONLY;
    candidate.evidence_strength = 'none';
    candidate.ai_needed = false;
    candidate.decision_source = 'deterministic';
    if (candidate.confidence == null) candidate.confidence = 0.75;
  } else if (explicit && !reportSource) {
    candidate.assessment = 'malicious';
    if (!candidate.role || candidate.role === 'unknown' || !EXPLICIT_ROLES.has(String(candidate.role))) {
      candidate.role = deterministicRole(candidate, summary);
    }
    if (candidate.confidence == null || Number(candidate.confidence) < EXPLICIT_ASSERTION_CONFIDENCE) {
      candidate.confidence = EXPLICIT_ASSERTION_CONFIDENCE;
    }
    candidate.source_assertion = summary.hasC2 || summary.hasEndpoint
      ? SOURCE_ASSERTIONS.EXPLICIT_C2
      : summary.hasOperational
        ? SOURCE_ASSERTIONS.EXPLICIT_OPERATIONAL
        : SOURCE_ASSERTIONS.EXPLICIT_IOC;
    candidate.evidence_strength = 'strong';
    candidate.policy_decision = 'explicit_report_assertion';
    candidate.ai_needed = false;
    candidate.decision_source = candidate.decision_source === 'ai' ? 'deterministic' : (candidate.decision_source || 'deterministic');
    candidate.match_state = undefined;
  } else if (reportSource || summary.onlyNegative || candidate.rfc_example === true) {
    candidate.assessment = 'context_only';
    if (!candidate.role || candidate.role === 'unknown' || MALICIOUS_ROLES.has(String(candidate.role))) {
      const onlyVendorNav = summary.zones.length > 0 && summary.zones.every((z) => z === 'vendor_about' || z === 'navigation');
      candidate.role = onlyVendorNav && !reportSource ? 'legitimate_service' : 'reference';
    }
    candidate.match_state = 'context_only';
    candidate.policy_decision = reportSource
      ? 'context_only_report_source'
      : candidate.rfc_example === true
        ? 'context_only_rfc_example'
        : 'context_only_negative_zone';
    candidate.source_assertion = reportSource || summary.zones.every((z) => z === 'source_metadata' || z === 'header_footer')
      ? SOURCE_ASSERTIONS.SOURCE_METADATA
      : SOURCE_ASSERTIONS.REFERENCE_ONLY;
    candidate.evidence_strength = 'none';
    candidate.ai_needed = false;
    candidate.decision_source = 'deterministic';
    if (candidate.confidence == null) candidate.confidence = 0.75;
  } else if (benignComponent) {
    // The source names this exact value as a legitimate / signed component.
    candidate.assessment = 'context_only';
    candidate.role = 'reference';
    candidate.match_state = 'context_only';
    candidate.policy_decision = 'context_only_benign_component';
    candidate.source_assertion = SOURCE_ASSERTIONS.REFERENCE_ONLY;
    candidate.evidence_strength = 'none';
    candidate.ai_needed = false;
    candidate.decision_source = 'deterministic';
    if (candidate.confidence == null) candidate.confidence = 0.8;
  } else if (relation === SOURCE_RELATIONS.PROVIDER_SERVICE) {
    candidate.assessment = 'context_only';
    candidate.role = candidate.role && (candidate.role === 'hosting_platform' || candidate.role === 'legitimate_service')
      ? candidate.role
      : 'hosting_platform';
    candidate.match_state = 'context_only';
    candidate.policy_decision = 'context_only_provider_service';
    candidate.source_assertion = SOURCE_ASSERTIONS.PROVIDER_SERVICE;
    candidate.evidence_strength = 'none';
    candidate.ai_needed = false;
    candidate.decision_source = 'deterministic';
    if (candidate.confidence == null) candidate.confidence = 0.8;
  } else if (relation === SOURCE_RELATIONS.REFERENCE && !explicit) {
    // Reporting / contact / bibliography relations (and excluded-zone chrome)
    // stay Context Only in both MODE A and MODE B — demoting a false IOC list
    // must not promote agency complaint portals as Indicators.
    candidate.assessment = 'context_only';
    if (!candidate.role || candidate.role === 'unknown' || MALICIOUS_ROLES.has(String(candidate.role))) {
      candidate.role = 'reference';
    }
    candidate.match_state = 'context_only';
    candidate.policy_decision = 'context_only_reference_relation';
    candidate.source_assertion = SOURCE_ASSERTIONS.REFERENCE_ONLY;
    candidate.evidence_strength = 'none';
    candidate.ai_needed = false;
    candidate.decision_source = 'deterministic';
    if (candidate.confidence == null) candidate.confidence = 0.8;
  } else if (summary.hasUnresolvedStrongNarrative && relation !== SOURCE_RELATIONS.OPERATIONAL_MALICIOUS) {
    // Prose inside an authoritative section with no relation marker either way
    // ("the following domains were observed: …"). The section is evidence, not
    // proof: the model classifies it with the section context, deterministic
    // policy neither promotes nor silently discards it.
    candidate.source_assertion = SOURCE_ASSERTIONS.BODY_MENTION;
    candidate.evidence_strength = 'medium';
    candidate.policy_decision = 'ai_needed_authoritative_narrative';
    const decided = candidate.decision_source === 'ai' && candidate.assessment && candidate.assessment !== 'unknown';
    candidate.ai_needed = !decided;
    if (!candidate.decision_source) candidate.decision_source = 'pending';
    if (
      (candidate.assessment === 'malicious' || candidate.assessment === 'suspicious') &&
      relation === SOURCE_RELATIONS.PROVIDER_SERVICE
    ) {
      candidate.assessment = 'context_only';
      candidate.role = 'hosting_platform';
      candidate.match_state = 'context_only';
      candidate.policy_decision = 'demoted_provider_service';
      candidate.source_assertion = SOURCE_ASSERTIONS.PROVIDER_SERVICE;
      candidate.ai_needed = false;
    }
  } else if (proseForModel) {
    // A sample hash in prose with nothing decisive either way: the curated IOC
    // section does not settle it, the model assesses it.
    candidate.source_assertion = SOURCE_ASSERTIONS.BODY_MENTION;
    candidate.evidence_strength = 'weak';
    candidate.policy_decision = 'ai_needed_prose_sample_hash';
    const decided = candidate.decision_source === 'ai' && candidate.assessment && candidate.assessment !== 'unknown';
    candidate.ai_needed = !decided;
    if (!candidate.decision_source) candidate.decision_source = 'pending';
  } else if (hasAuthoritativeScope && relation !== SOURCE_RELATIONS.OPERATIONAL_MALICIOUS) {
    // Publisher already curated the operational indicator set. Narrative-only
    // mentions — including research / vendor / organisation names inside a C2
    // or IOC section — stay evidence/context and do not enter the review set.
    candidate.assessment = 'context_only';
    if (!candidate.role || candidate.role === 'unknown' || MALICIOUS_ROLES.has(String(candidate.role))) {
      candidate.role = 'reference';
    }
    candidate.match_state = 'context_only';
    candidate.policy_decision = summary.hasStrongZoneNarrative
      ? 'context_only_contextual_mention_in_indicator_section'
      : 'context_only_narrative_with_authoritative_scope';
    candidate.source_assertion = SOURCE_ASSERTIONS.BODY_MENTION;
    candidate.evidence_strength = 'weak';
    candidate.ai_needed = false;
    candidate.decision_source = 'deterministic';
    if (candidate.confidence == null) candidate.confidence = 0.7;
  } else {
    candidate.source_assertion = SOURCE_ASSERTIONS.BODY_MENTION;
    candidate.evidence_strength = summary.hasEndpoint || relation === SOURCE_RELATIONS.OPERATIONAL_MALICIOUS ? 'medium' : 'weak';
    candidate.policy_decision = 'pass';
    const decided = candidate.decision_source === 'ai' && candidate.assessment && candidate.assessment !== 'unknown';
    candidate.ai_needed = !decided;
    if (!candidate.decision_source) candidate.decision_source = 'pending';

    if (
      (candidate.assessment === 'malicious' || candidate.assessment === 'suspicious') &&
      relation !== SOURCE_RELATIONS.OPERATIONAL_MALICIOUS &&
      summary.tier === 'D' &&
      !summary.hasStrong &&
      !summary.hasBody
    ) {
      candidate.assessment = 'context_only';
      candidate.role = 'reference';
      candidate.match_state = 'context_only';
      candidate.policy_decision = 'demoted_weak_evidence';
      candidate.ai_needed = false;
    }
    if (
      (candidate.assessment === 'malicious' || candidate.assessment === 'suspicious') &&
      relation === SOURCE_RELATIONS.PROVIDER_SERVICE
    ) {
      candidate.assessment = 'context_only';
      candidate.role = 'hosting_platform';
      candidate.match_state = 'context_only';
      candidate.policy_decision = 'demoted_provider_service';
      candidate.source_assertion = SOURCE_ASSERTIONS.PROVIDER_SERVICE;
      candidate.ai_needed = false;
    }
  }

  if (!candidate.policy_decision) candidate.policy_decision = 'pass';
  if (candidate.assessment == null) candidate.assessment = 'unknown';
  if (candidate.role == null) candidate.role = 'unknown';
  applyMembershipDecision(candidate, { relation, summary, undecidedSampleHash: proseForModel, aiUpdate });
  enforceRoleTypeCompatibility(candidate);
  candidate.evidence_tier = summary.tier;
  candidate.evidence_summary = summary;
  return candidate;
}

function isMaliciousRole(role) {
  return MALICIOUS_ROLES.has(String(role || ''));
}

export { isMaliciousRole };

/**
 * High-confidence batch approval eligibility.
 * @param {object} candidate
 */
export function isEligibleForHighConfidenceMalicious(candidate) {
  if (String(candidate.assessment) !== 'malicious') return false;
  if (candidate.is_ioc === false) return false;
  if (!['ip', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256'].includes(String(candidate.candidate_type))) {
    return false;
  }
  if (NON_NETWORK_RESOLVED_TYPES.has(String(candidate.resolved_type || candidate.evidence?.resolved_type || ''))) return false;
  if (!validateCanonicalIocValue(candidate.candidate_type, candidate.normalized_value).ok) return false;
  const conf = Number(candidate.confidence);
  if (!Number.isFinite(conf) || conf < CONFIDENCE_POLICY.AUTO_APPROVE_SUGGEST) return false;

  const summary = candidate.evidence_summary || summarizeOccurrenceEvidence(candidate);
  if (summary.onlyNegative || summary.tier === 'D') return false;
  // Require Tier A/B or body+malicious with confidence
  if (!(summary.hasStrong || summary.tier === 'A' || summary.tier === 'B' || summary.hasBody)) {
    return false;
  }
  if (candidate.policy_decision && String(candidate.policy_decision).startsWith('ioc_excluded')) {
    return false;
  }
  if (candidate.policy_decision === 'demoted_weak_evidence' || candidate.policy_decision === 'context_only_negative_zone') {
    return false;
  }
  return true;
}

/**
 * Compact, JSON-safe evidence record persisted with each candidate row.
 * @param {object} c
 */
export function buildCandidateEvidenceRecord(c) {
  const occurrences = (Array.isArray(c.occurrences) ? c.occurrences : []).slice(0, 40).map((o) => ({
    block_id: o.block_id || null,
    page: o.page ?? null,
    zone: o.zone || o.section_kind || null,
    section_heading: o.section_heading || null,
    // Exact locators (evidence-first provenance).
    section_path: Array.isArray(o.section_path) ? o.section_path.slice(0, 8).map((p) => String(p).slice(0, 160)) : undefined,
    section_path_ids: Array.isArray(o.section_path_ids) ? o.section_path_ids.slice(0, 8) : undefined,
    section_authority: o.section_authority || undefined,
    char_start: Number.isInteger(o.char_start) ? o.char_start : undefined,
    char_end: Number.isInteger(o.char_end) ? o.char_end : undefined,
    table_index: Number.isInteger(o.table_index) ? o.table_index : undefined,
    table_column: Number.isInteger(o.table_column) ? o.table_column : undefined,
    form: o.form || 'standalone',
    port: o.port ?? null,
    table_row: o.table_row ?? null,
    surrounding_text: o.surrounding_text ? String(o.surrounding_text).slice(0, 200) : null,
    source_relation: o.source_relation || null,
    relation_marker: o.relation_marker || undefined,
    occurrence_kind: o.occurrence_kind || undefined,
    asserted: o.asserted === true ? true : undefined,
    // Structural inputs of the row reading (indicatorScope.structuralRowOf).
    // A Retry that reuses stored candidates re-annotates occurrences from
    // these; without them an IOC-table row reloads as prose and its explicit
    // assertion is lost. Only inputs the extractor actually computed are
    // written: a legacy record (none stored) must stay recognisable as legacy
    // after a Retry rewrites it, never gain a fabricated `false`.
    row_shape: typeof o.row_shape === 'boolean' ? o.row_shape : undefined,
    structural_row: typeof o.structural_row === 'boolean' ? o.structural_row : undefined,
    block_type: o.block_type || undefined,
    layout: o.layout || undefined,
    zone_reason: o.zone_reason || undefined,
    scope_opening_id: o.scope_opening_id || undefined,
    typing_reason: o.typing_reason || undefined,
    list_stance: o.list_stance || undefined,
    // Lead-in of a run of bare value-line paragraphs (tl-candidates-v48).
    value_line_lead_in: o.value_line_lead_in || undefined,
    // Name of the hunting-query / code list the value sits in (tl-candidates-v48).
    code_list_name: o.code_list_name || undefined,
    // Configuration key and lead-in of a malware configuration dump the value
    // sits in (tl-candidates-v73): promotion evidence, never membership.
    malware_config_key: o.malware_config_key || undefined,
    malware_config_lead_in: o.malware_config_lead_in ? String(o.malware_config_lead_in).slice(0, 300) : undefined,
    // A table row whose provider noun belongs to the operation (tl-candidates-v44).
    operator_owned_row: o.operator_owned_row === true ? true : undefined,
    // A value read from a table reference column (tool homepage / download link).
    reference_cell: o.reference_cell === true ? true : undefined,
    // A value read from a table row's prose (description) cell, not asserted.
    description_cell: o.description_cell === true ? true : undefined,
    // A host the sample sinkholes in the hosts file (tl-table-v12).
    hosts_file_entry: o.hosts_file_entry === true ? true : undefined,
    // A truncated copy of a table-listed URL (tl-candidates-v40).
    truncated_duplicate: o.truncated_duplicate === true ? true : undefined,
    // A table cell whose value carried a keyboard artifact (tl-candidates-v45).
    value_artifact: o.value_artifact || undefined
  }));
  const tableRows = (Array.isArray(c.table_rows) ? c.table_rows : []).slice(0, 20).map((r) => ({
    table_id: r.table_id || null,
    page: r.page ?? null,
    row_index: r.row_index ?? null,
    column_index: r.column_index ?? null,
    column_header: r.column_header ? String(r.column_header).slice(0, 80) : undefined,
    declared_type: r.declared_type || null,
    type_cell: r.type_cell ? String(r.type_cell).slice(0, 80) : null,
    indicator_cell: r.indicator_cell ? String(r.indicator_cell).slice(0, 300) : null,
    raw_value: r.raw_value ? String(r.raw_value).slice(0, 300) : null,
    description: r.description ? String(r.description).slice(0, 300) : null,
    explicit: r.explicit === true,
    declared_type_mismatch: r.declared_type_mismatch === true || undefined,
    related_values: Array.isArray(r.related_values) ? r.related_values.slice(0, 8) : undefined,
    cells: Array.isArray(r.cells)
      ? r.cells.slice(0, 8).map((cell) => ({
          column_index: cell?.column_index ?? null,
          header: cell?.header ? String(cell.header).slice(0, 80) : null,
          text: cell?.text ? String(cell.text).slice(0, 160) : null
        }))
      : undefined,
    observation: r.observation && typeof r.observation === 'object'
      ? { ...r.observation, dates: Array.isArray(r.observation.dates) ? r.observation.dates.slice(0, 6) : [] }
      : undefined
  }));
  const sourceObservation = aggregateSourceObservation(tableRows)
    || (c.source_observation && typeof c.source_observation === 'object' ? c.source_observation : null);
  return {
    source_assertion: c.source_assertion || null,
    evidence_strength: c.evidence_strength || null,
    evidence_tier: c.evidence_tier || null,
    policy_decision: c.policy_decision || null,
    decision_source: c.decision_source || null,
    // The membership decision: the contract JS, SQL and the frontend read.
    ...(c.membership_decision && typeof c.membership_decision === 'object'
      ? { membership_outcome: c.membership_decision.outcome, membership_decision: c.membership_decision }
      : {}),
    ai_needed: c.ai_needed === true,
    is_direct_source_observable: c.is_direct_source_observable !== false,
    is_parser_derived_metadata: c.is_parser_derived_metadata === true,
    derived_from: c.derived_from || null,
    resolved_type: c.resolved_type || c.candidate_type,
    typing_reason: c.typing_reason || null,
    artifact_kind: c.artifact_kind || null,
    // Hex value read as a non-file digest (build-id / certificate / vhash / key …).
    ...(c.digest_kind ? { digest_kind: c.digest_kind, digest_shape: c.digest_shape || null } : {}),
    ...(c.stance_conflict === true ? { stance_conflict: true } : {}),
    ...(c.publisher_disclaimer === true ? { publisher_disclaimer: true } : {}),
    // Immutable deterministic publisher anchor + the model's separate output
    // (evidenceIntegrity): the model never silently replaces publisher text.
    ...(c.publisher_evidence && typeof c.publisher_evidence === 'object'
      ? {
          publisher_evidence: {
            text: c.publisher_evidence.text ? String(c.publisher_evidence.text).slice(0, 500) : null,
            block_id: c.publisher_evidence.block_id || null
          }
        }
      : {}),
    ...(c.ai_classification && typeof c.ai_classification === 'object' ? { ai_classification: c.ai_classification } : {}),
    ...(c.ai_decision_status ? { ai_decision_status: c.ai_decision_status } : {}),
    ...(c.ai_evidence_rejected && typeof c.ai_evidence_rejected === 'object' ? { ai_evidence_rejected: c.ai_evidence_rejected } : {}),
    canonical_rejection: c.canonical_rejection || null,
    type_resolution: c.type_resolution && typeof c.type_resolution === 'object' ? c.type_resolution : null,
    occurrence_count: occurrences.length || c.occurrence_count || 0,
    zones: [...new Set(occurrences.map((o) => o.zone).filter(Boolean))],
    source_relation: c.source_relation || null,
    document_has_authoritative_scope: c.document_has_authoritative_scope === true,
    scope_engine: c.scope_engine || null,
    scope_engine_version: c.scope_engine_version || null,
    section_tree_version: c.section_tree_version || null,
    reserved_address: c.reserved_address === true || undefined,
    // Gate 0 provenance: survives a reused-row rewrite (Retry parity).
    incomplete_url_prefix: c.incomplete_url_prefix === true || undefined,
    // Publisher spelling of a table value resolved to its corroborated identity
    // (a glued YubiKey OTP removed, tl-candidates-v45).
    value_artifact_resolved_from: c.value_artifact_resolved_from ? String(c.value_artifact_resolved_from).slice(0, 300) : undefined,
    rfc_example: c.rfc_example === true || undefined,
    non_actionable_local: c.non_actionable_local === true || undefined,
    parsed: c.parsed && typeof c.parsed === 'object' ? c.parsed : {},
    ai_role_suggestion: c.ai_role_suggestion || null,
    // Analyst Context Only → IOC override (reviewService.promoteContextOnlyCandidate);
    // only present on promoted rows, carried by the extraction refresh.
    ...(c.promoted_from && typeof c.promoted_from === 'object' ? { promoted_from: c.promoted_from } : {}),
    // A delegated linked pack asserts this deferred body value (iocSources/linkedOverlay.js).
    ...(c.linked_assertion_over_deferral && typeof c.linked_assertion_over_deferral === 'object'
      ? { linked_assertion_over_deferral: c.linked_assertion_over_deferral }
      : {}),
    table_rows: tableRows,
    // Publisher observation dates of this value (its own table rows), distinct
    // from the report publication date and from TalonHound import time.
    ...(sourceObservation ? { source_observation: sourceObservation } : {}),
    occurrences
  };
}
