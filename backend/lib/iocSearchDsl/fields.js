// Whitelisted DSL fields and the operators each one accepts.
//
// This registry is the single source of truth for validation. The tokenizer/parser
// consult it; the query builder maps each (field, operator) pair to safe,
// parameterized SQL. Nothing outside this list is queryable.
//
// NOTE: `updated_at` is intentionally NOT a field. ioc_items has no truthful
// item-level updated_at column, so exposing it would require a fabricated mapping.
// It is excluded from the DSL, Advanced Search, Syntax Help, the API and export
// columns until a real column exists.
// `first_seen` maps to the analyst "First seen in source" = MIN(first_seen_in_feed)
// across feed memberships (fallback to ioc_items.first_seen_at for membership-less
// IOCs) — identical to the export column semantics, so filter and export agree.
// `last_changed` maps to MAX(COALESCE(last_changed_in_source, first_seen_in_feed)).
// `last_seen` maps to MAX(last_seen_in_feed), the canonical last source observation.
// `created_at` is the unambiguous item creation time.

export const TEXT_OPERATORS = Object.freeze([
  'contains',
  'equals',
  'not_equals',
  'starts_with',
  'ends_with',
  'not_contains'
]);

export const LIST_OPERATORS = Object.freeze(['in', 'not_in']);

export const ENUM_OPERATORS = Object.freeze(['equals', 'not_equals', 'in', 'not_in']);

export const DATE_OPERATORS = Object.freeze(['before', 'after', 'between']);

// Exact file-hash identity fields (md5/sha1/sha256) support equality only. `contains`
// and every other fuzzy operator are intentionally excluded — a hash lookup is an exact
// identity match, never a substring scan.
export const HASH_OPERATORS = Object.freeze(['equals']);

// Non-identity file-artifact attribute fields (imphash/tlsh/ssdeep) support equality only.
// These are NOT IOC identity types — they are structural/similarity attributes attached to
// a file artifact (file_artifact_non_identity_attrs) and never appear as ioc_items rows.
// Exact lookup only in v1; no `contains`/`similar`/`similar_to`.
export const ATTR_OPERATORS = Object.freeze(['equals']);

// kind drives value parsing/normalization:
//   text  - quoted string values, ILIKE/equality semantics
//   enum  - constrained (or free) token values, equality/membership semantics
//   date  - date/datetime literals, before/after/between semantics
//   hash  - exact file-hash identity (md5/sha1/sha256), equality only
//   attr  - non-identity file-artifact attribute (imphash/tlsh/ssdeep), equality only
export const FIELD_REGISTRY = Object.freeze({
  ioc: { kind: 'text', operators: TEXT_OPERATORS },
  tag: { kind: 'text', operators: [...TEXT_OPERATORS, ...LIST_OPERATORS] },
  // Matches list Source badge: canonical ioc_items.source_name and/or feed/manual display names.
  source: { kind: 'text', operators: [...TEXT_OPERATORS, ...LIST_OPERATORS] },
  // Analyst-confirmed Threat Actor only (ioc_threat_actors). Source-reported labels use
  // source_threat_actor — never folded into this field.
  threat_actor: { kind: 'text', operators: [...TEXT_OPERATORS, ...LIST_OPERATORS] },
  // Analyst-confirmed Malware Family only (ioc_malware_families). Source-reported labels
  // use source_malware_family — never folded into this field.
  malware_family: { kind: 'text', operators: [...TEXT_OPERATORS, ...LIST_OPERATORS] },
  // Source-reported Threat Actor attribution (ioc_source_attributions.entity_kind =
  // 'threat_actor', matched on source_label). Distinct from analyst threat_actor.
  source_threat_actor: { kind: 'text', operators: [...TEXT_OPERATORS, ...LIST_OPERATORS] },
  // Source-reported Malware Family attribution (ioc_source_attributions.entity_kind =
  // 'malware_family', matched on source_label). Distinct from analyst malware_family.
  source_malware_family: { kind: 'text', operators: [...TEXT_OPERATORS, ...LIST_OPERATORS] },
  // Proven Threat Library report association via threat_report_candidates.matched_ioc_id
  // for a report whose public_id (UUID) or numeric id equals the value. Not co-mention.
  report_id: { kind: 'text', operators: ['equals', 'not_equals', ...LIST_OPERATORS] },
  // Evidence-backed Threat Library entity name via threat_relationships (+ optional
  // threat_entity_aliases on equals/in). Never threat_report_entities co-mention alone.
  related_entity: { kind: 'text', operators: [...TEXT_OPERATORS, ...LIST_OPERATORS] },
  // IOC related via threat_relationships to some threat_entities row of this type
  // (same endpoint rules as related_entity). Not report co-mention.
  entity_type: {
    kind: 'enum',
    operators: ENUM_OPERATORS,
    allowedValues: [
      'threat_actor',
      'malware',
      'campaign',
      'tool',
      'vulnerability',
      'infrastructure',
      'organization',
      'attack_pattern'
    ]
  },
  classification: { kind: 'enum', operators: ENUM_OPERATORS },
  // True IOC identity types only. imphash/tlsh/ssdeep are intentionally NOT here: they are
  // non-identity file-artifact attributes (see the imphash/tlsh/ssdeep fields below), never
  // ioc_items observable_types, so `type equals "imphash"` is rejected rather than silently
  // returning zero matches.
  type: {
    kind: 'enum',
    operators: ENUM_OPERATORS,
    allowedValues: ['ip', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'email']
  },
  // Forensic / alias: any known exact hash on the linked file artifact (or raw type when unlinked).
  known_hash_type: {
    kind: 'enum',
    operators: ENUM_OPERATORS,
    allowedValues: ['md5', 'sha1', 'sha256']
  },
  // Exact file-hash identity search. Each field carries its own hashType which drives
  // both value validation (parser) and the backend resolver (queryBuilder.buildFileHash):
  // it matches a direct hash IOC in ioc_items AND any IOC linked to the file artifact
  // whose known hashes include this exact value, then canonicalizes to the primary
  // (SHA256) file-hash IOC. Adding domain/url/ip identity fields later is a matter of
  // registering another (kind, resolver) pair here — no new special-casing elsewhere.
  md5: { kind: 'hash', hashType: 'md5', operators: HASH_OPERATORS },
  sha1: { kind: 'hash', hashType: 'sha1', operators: HASH_OPERATORS },
  sha256: { kind: 'hash', hashType: 'sha256', operators: HASH_OPERATORS },
  // Non-identity file-artifact attribute search. Each field carries its own attrType which
  // drives value validation/normalization (parser) and the resolver (queryBuilder.buildNonIdentityAttr):
  // it matches file_artifact_non_identity_attrs by exact value, resolves the owning artifact
  // through merge tombstones, and returns that artifact's canonical file-hash IOC (SHA256).
  // Same registry mechanism as the hash fields — a new attribute is just another (kind, resolver) pair.
  imphash: { kind: 'attr', attrType: 'imphash', operators: ATTR_OPERATORS },
  tlsh: { kind: 'attr', attrType: 'tlsh', operators: ATTR_OPERATORS },
  ssdeep: { kind: 'attr', attrType: 'ssdeep', operators: ATTR_OPERATORS },
  status: {
    kind: 'enum',
    operators: ENUM_OPERATORS,
    allowedValues: ['active', 'expired', 'disabled', 'suppressed']
  },
  confidence: {
    kind: 'enum',
    operators: ENUM_OPERATORS,
    allowedValues: ['low', 'medium', 'high']
  },
  first_seen: { kind: 'date', operators: DATE_OPERATORS },
  last_seen: { kind: 'date', operators: DATE_OPERATORS },
  last_changed: { kind: 'date', operators: DATE_OPERATORS },
  created_at: { kind: 'date', operators: DATE_OPERATORS },
  // Exact dashboard population. equals only. The value is a structured token,
  // not a free-text tag, so it does not reuse the inherited-tag `tag` field.
  dashboard_evidence: { kind: 'text', operators: ['equals'] }
});

export const FIELD_NAMES = Object.freeze(Object.keys(FIELD_REGISTRY));

// A couple of user-friendly aliases normalized to canonical field names. Kept small
// and explicit; field names are otherwise matched case-insensitively.
const FIELD_ALIASES = Object.freeze({
  ioc_value: 'ioc',
  value: 'ioc',
  ioc_type: 'type',
  observable_type: 'type',
  observed_type: 'known_hash_type',
  threat_classification: 'classification',
  actor: 'threat_actor',
  malware: 'malware_family',
  // Platform first-import time. Same column the API/export/feed JSON already expose as
  // `imported_at` (ioc_items.created_at) — see iocListTimestamps.js. Canonical DSL name
  // stays `created_at`; the normalized query renders the canonical name.
  imported_at: 'created_at'
});

export function canonicalFieldName(raw) {
  const lower = String(raw || '').trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(FIELD_REGISTRY, lower)) return lower;
  if (Object.prototype.hasOwnProperty.call(FIELD_ALIASES, lower)) return FIELD_ALIASES[lower];
  return null;
}

export function getFieldSpec(canonicalName) {
  return FIELD_REGISTRY[canonicalName] || null;
}

export function operatorSupported(canonicalName, operator) {
  const spec = FIELD_REGISTRY[canonicalName];
  if (!spec) return false;
  return spec.operators.includes(operator);
}
