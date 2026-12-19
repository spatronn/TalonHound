/**
 * Deterministic parse of linked IOC source content into candidate identities.
 * Reuses Threat Library extractors; never runs AI; never executes content.
 * STIX JSON / STIX XML use structured semantic parsers (not free-text scans).
 */

import { extractCandidatesFromDocument } from '../candidateExtraction.js';
import { buildCandidateEvidenceRecord } from '../evidencePolicy.js';
import { isReportIndicatorMember } from '../indicatorMembership.js';
import { htmlToCanonicalDocument, plainTextToCanonicalDocument } from '../urlIngest.js';
import { guessTypeFromUrl } from './sourceType.js';
import {
  asciidocToCanonicalDocument,
  isPublisherReferenceCandidate,
  isReadmePublicationLink,
  readmePublicationLinks,
  isReadmePath,
  markdownToCanonicalDocument,
  selectCampaignScope
} from './campaignScope.js';
import { candidatesFromStixEvidence } from './stix/candidates.js';
import { toLinkedSourceCandidate } from './linkedCandidate.js';
import { parseCsvIocSource, parseNdjsonIocSource } from './structuredSources.js';
import { looksLikeStixJson, parseStixJsonSource } from './stix/json.js';
import { looksLikeStixXml, parseStixXmlSource } from './stix/xml.js';

/**
 * @param {string} contentType
 * @param {string} url
 * @param {string} [path]
 */
export function detectSourceFormat({ contentType, url, path }) {
  const ct = String(contentType || '').split(';')[0].trim().toLowerCase();
  const name = String(path || url || '').toLowerCase();
  if (ct === 'application/pdf' || name.endsWith('.pdf')) return 'pdf';
  if (ct === 'application/x-ndjson' || ct === 'application/jsonl' || name.endsWith('.ndjson') || name.endsWith('.jsonl')) {
    return 'ndjson';
  }
  if (
    ct === 'application/stix+json'
    || ct === 'application/vnd.oasis.stix+json'
    || (name.endsWith('.json') && /stix/i.test(name))
  ) return 'stix_json';
  if (ct === 'application/json' || name.endsWith('.json')) return 'json';
  if (
    ct.includes('stix+xml')
    || ct === 'application/xml'
    || ct === 'text/xml'
    || name.endsWith('.xml')
    || name.endsWith('.stix')
  ) {
    // Narrow to STIX XML when name/cues say so; plain XML still probed at parse time.
    if (/stix/i.test(name) || ct.includes('stix')) return 'stix_xml';
    return 'xml';
  }
  if (name.endsWith('.adoc') || name.endsWith('.asciidoc')) return 'asciidoc';
  if (ct === 'text/csv' || name.endsWith('.csv')) return 'csv';
  if (ct.includes('html') || name.endsWith('.html') || name.endsWith('.htm')) return 'html';
  if (name.endsWith('.md') || name.endsWith('.markdown')) return 'markdown';
  if (
    name.endsWith('.txt')
    || name.endsWith('.ioc')
    || name.endsWith('.sha256')
    || name.endsWith('.sha1')
    || name.endsWith('.md5')
    || ct.startsWith('text/')
  ) return 'txt';
  const fromUrl = guessTypeFromUrl(url);
  if (fromUrl !== 'unknown' && fromUrl !== 'github_dir' && fromUrl !== 'github_file') return fromUrl;
  return 'txt';
}

/**
 * Parse a loose JSON indicator list when a recognizable schema is present.
 * @param {string} text
 * @returns {string|null} plain text lines of observables, or null if unsupported
 */
export function jsonIndicatorsToText(text) {
  let data;
  try {
    data = JSON.parse(String(text || ''));
  } catch {
    return null;
  }

  // STIX bundles are never flattened through the loose walker.
  if (data && typeof data === 'object' && !Array.isArray(data)) {
    if (data.type === 'bundle' || Array.isArray(data.objects) || looksLikeStixJson(text)) {
      return null;
    }
  }

  const values = [];
  const push = (v) => {
    if (v == null) return;
    if (typeof v === 'string' || typeof v === 'number') {
      const s = String(v).trim();
      if (s) values.push(s);
    }
  };

  const walk = (node, depth = 0) => {
    if (depth > 6 || values.length > 50_000) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    if (!node || typeof node !== 'object') {
      push(node);
      return;
    }
    for (const key of ['indicators', 'iocs', 'observables', 'data', 'items', 'values']) {
      if (key in node) walk(node[key], depth + 1);
    }
    for (const key of ['value', 'indicator', 'ioc', 'observable', 'hash', 'ip', 'domain', 'url', 'sha256', 'md5', 'sha1']) {
      if (key in node) push(node[key]);
    }
  };

  walk(data);
  if (!values.length) return null;
  return values.join('\n');
}

/**
 * Build linked-source candidate objects from a canonical document extract.
 * @param {object} document
 * @param {{ sourcePublicId?: string, filePath?: string }} [meta]
 */
export function candidatesFromDocument(document, meta = {}) {
  const list = extractCandidatesFromDocument(document) || [];
  const out = [];
  for (const c of Array.isArray(list) ? list : []) {
    if (!c || c.is_ioc === false) continue;
    // A full report (a white paper PDF) is not an IOC pack: only the values its
    // own publisher-authoritative Indicator scope asserts become linked
    // candidates — the same deterministic membership as an original document.
    if (meta.reportIndicatorScope && !isReportIndicatorMember({ ...c, evidence: buildCandidateEvidenceRecord(c) })) continue;
    const type = String(c.candidate_type || '').toLowerCase();
    if (!type || type === 'cve' || type === 'attack_technique') continue;
    // Linked packs are treated as source-scoped authoritative lists (not original MODE A).
    out.push(
      toLinkedSourceCandidate(
        { ...c, occurrences: Array.isArray(c.evidence?.occurrences) ? c.evidence.occurrences : null, evidence: c.evidence },
        meta
      )
    );
  }
  return out;
}

/**
 * Reference instant for STIX `valid_until`: the report's publication date when
 * known. A pack linked to a report records what the publisher asserted then;
 * aging an IOC out later is the expiration engine's job, not a reason to drop
 * it from the report's inventory. Unknown publication date → now.
 * @param {{ publishedAt?: string|Date|null }} [reportScope]
 */
export function stixValidityReference(reportScope = {}) {
  const t = Date.parse(String(reportScope?.publishedAt || ''));
  return Number.isFinite(t) ? new Date(t) : new Date();
}

function typeBreakdownFromCandidates(candidates) {
  const typeBreakdown = {};
  for (const c of candidates) {
    const t = c.candidate_type;
    typeBreakdown[t] = (typeBreakdown[t] || 0) + 1;
  }
  return typeBreakdown;
}

function finishStixParse(parsed, meta, warnings = []) {
  if (!parsed.ok) {
    return {
      ok: false,
      code: parsed.code || 'parse_failed',
      format: parsed.format || 'stix_json',
      message: parsed.message || 'STIX parse failed',
      candidates: [],
      warnings,
      classification: parsed.summary?.classification || null,
      stix_diagnostics: parsed.summary?.diagnostics || []
    };
  }
  const candidates = candidatesFromStixEvidence(parsed.evidence, meta).filter(
    (c) => !isPublisherReferenceCandidate(c, meta.reportScope || {})
  );
  // Indicator candidates only count toward unique_count for inspect preview.
  const indicatorCandidates = candidates.filter((c) => c.assessment === 'malicious' && c.is_ioc !== false);
  return {
    ok: true,
    format: parsed.format,
    candidates: indicatorCandidates,
    raw_count: indicatorCandidates.length,
    unique_count: indicatorCandidates.length,
    type_breakdown: typeBreakdownFromCandidates(indicatorCandidates),
    warnings,
    classification: parsed.summary?.classification || null,
    stix_diagnostics: (parsed.summary?.diagnostics || []).slice(0, 40),
    stix_meta: {
      spec_version: parsed.spec_version || null,
      bundle_id: parsed.bundle_id || null,
      indicator_count: parsed.indicator_count ?? null,
      object_counts: parsed.object_counts || null
    },
    // Context-only / unsupported retained for diagnostics (not as Indicator candidates).
    context_candidates: candidates.filter((c) => c.assessment === 'context_only')
  };
}

/**
 * @param {{ body: string, buffer?: Buffer, contentType?: string, url?: string, path?: string, sourcePublicId?: string, pdfToDocument?: Function, reportScope?: object }} input
 */
export async function parseIocSourceContent(input) {
  let format = detectSourceFormat({
    contentType: input.contentType,
    url: input.url,
    path: input.path
  });
  const warnings = [];
  let document = null;
  const meta = {
    sourcePublicId: input.sourcePublicId,
    filePath: input.path,
    reportScope: input.reportScope || {}
  };

  // Content-sniff STIX even when the URL/extension said plain json/xml/txt.
  const bodyText = input.body || '';
  if ((format === 'json' || format === 'stix_json') && looksLikeStixJson(bodyText)) {
    format = 'stix_json';
  }
  if ((format === 'xml' || format === 'stix_xml' || format === 'txt') && looksLikeStixXml(bodyText)) {
    format = 'stix_xml';
  }

  if (format === 'stix_json') {
    return finishStixParse(parseStixJsonSource(bodyText, { now: stixValidityReference(meta.reportScope) }), meta, warnings);
  }
  if (format === 'stix_xml') {
    return finishStixParse(parseStixXmlSource(bodyText), meta, warnings);
  }

  // Tabular / record packs: values come from fields whose meaning is known,
  // never from a free-text scan of the file (structuredSources.js).
  if (format === 'csv' || format === 'ndjson') {
    const parsed = format === 'csv' ? parseCsvIocSource(bodyText, meta) : parseNdjsonIocSource(bodyText, meta);
    if (!parsed.ok) return { ...parsed, warnings: [...warnings, ...(parsed.warnings || [])] };
    const candidates = parsed.candidates.filter((c) => !isPublisherReferenceCandidate(c, meta.reportScope));
    return {
      ...parsed,
      candidates,
      raw_count: parsed.raw_count,
      unique_count: candidates.length,
      type_breakdown: typeBreakdownFromCandidates(candidates),
      warnings: [...warnings, ...(parsed.warnings || [])]
    };
  }

  if (format === 'pdf') {
    if (typeof input.pdfToDocument !== 'function') {
      return { ok: false, code: 'unsupported_format', format, message: 'PDF parsing unavailable', candidates: [], warnings };
    }
    try {
      // pdfIngest.pdfToCanonicalDocument returns { document, requiresOcr, … },
      // not the canonical document itself. Reading `.blocks` off the wrapper
      // made every linked PDF parse "ok" with zero candidates.
      const produced = await input.pdfToDocument(input.buffer || Buffer.from(input.body || '', 'utf8'), {
        sourceUrl: input.url || null,
        fileName: input.path || null
      });
      const pdf = Array.isArray(produced?.blocks) ? { document: produced } : produced || {};
      if (pdf.requiresOcr) {
        return { ok: false, code: 'pdf_requires_ocr', format, message: 'The PDF has no extractable text (OCR required)', candidates: [], warnings };
      }
      document = Array.isArray(pdf.document?.blocks) && pdf.document.blocks.length ? pdf.document : null;
    } catch (err) {
      return {
        ok: false,
        code: 'parse_failed',
        format,
        message: String(err?.message || 'PDF parse failed').slice(0, 240),
        candidates: [],
        warnings
      };
    }
  } else if (format === 'html') {
    document = htmlToCanonicalDocument(input.body || '', { url: input.url, finalUrl: input.url });
  } else if (format === 'asciidoc') {
    document = asciidocToCanonicalDocument(input.body || '', { title: input.path || 'IOC source', sourceUrl: input.url });
  } else if (format === 'markdown') {
    document = markdownToCanonicalDocument(input.body || '', { title: input.path || 'IOC source', sourceUrl: input.url });
  } else if (format === 'json') {
    if (looksLikeStixJson(bodyText)) {
      return finishStixParse(parseStixJsonSource(bodyText, { now: stixValidityReference(meta.reportScope) }), meta, warnings);
    }
    const asText = jsonIndicatorsToText(input.body || '');
    if (!asText) {
      return {
        ok: false,
        code: 'unsupported_json_schema',
        format,
        message: 'JSON did not match a supported indicator schema',
        candidates: [],
        warnings
      };
    }
    document = plainTextToCanonicalDocument(asText, { title: input.path || 'JSON IOC source', sourceUrl: input.url });
  } else if (format === 'xml') {
    // Non-STIX XML is not text-scanned for IOC shapes (avoids contextual FPs).
    return {
      ok: false,
      code: 'unsupported_format',
      format,
      message: 'XML is not a recognized STIX 1.x package',
      candidates: [],
      warnings
    };
  } else {
    // txt / csv / md-as-text fallback
    if (isReadmePath(input.path || input.url || '') && /\.md(?:$|\?)/i.test(String(input.path || input.url || ''))) {
      document = markdownToCanonicalDocument(input.body || '', { title: input.path || 'IOC source', sourceUrl: input.url });
      format = 'markdown';
    } else {
      document = plainTextToCanonicalDocument(input.body || '', {
        title: input.path || 'IOC source',
        sourceUrl: input.url
      });
    }
  }

  if (!document) {
    return { ok: false, code: 'parse_failed', format, message: 'No document produced', candidates: [], warnings };
  }

  // Campaign scope (tl-ioc-source-scope-v1): a folder README holds IOCs only
  // for the campaign that links / names this report. A README that cannot be
  // tied to the report contributes nothing.
  let scope = null;
  if (isReadmePath(input.path || input.url || '')) {
    const selected = selectCampaignScope(document, input.reportScope || {});
    scope = {
      status: selected.status,
      multi_campaign: selected.multi_campaign,
      section_heading: selected.section_heading,
      excluded_sections: selected.excluded_sections.slice(0, 20)
    };
    if (selected.status === 'unresolved' || !selected.document) {
      return {
        ok: false,
        code: 'campaign_scope_unresolved',
        format,
        message: 'The README is not tied to this report (no section links or names it)',
        candidates: [],
        warnings,
        scope
      };
    }
    document = selected.document;
  }

  // Markdown campaign READMEs (Elastic instructions style): only table rows
  // are IOC inventory. Prose/Reference paragraphs are for scope tying only.
  // AsciiDoc READMEs keep structured extraction (tables + listing blocks);
  // their paragraph path already preserves defanged URLs as values, not
  // link-macro text (see campaignScope.asciidocToCanonicalDocument).
  let extractDoc = document;
  if (format === 'markdown' && isReadmePath(input.path || input.url || '')) {
    const tableBlocks = (document.blocks || []).filter((b) => b?.type === 'table');
    if (!tableBlocks.length) {
      return {
        ok: true,
        format,
        candidates: [],
        raw_count: 0,
        unique_count: 0,
        type_breakdown: {},
        warnings: [...warnings, 'readme_scope_only_no_ioc_tables'],
        ...(scope ? { scope } : {})
      };
    }
    extractDoc = { ...document, blocks: tableBlocks };
  }

  const publicationLinks = isReadmePath(input.path || input.url || '') ? readmePublicationLinks(input.body) : new Set();
  const candidates = candidatesFromDocument(extractDoc, {
    sourcePublicId: input.sourcePublicId,
    filePath: input.path,
    reportIndicatorScope: format === 'pdf'
  }).filter((c) => !isPublisherReferenceCandidate(c, input.reportScope || {}) && !isReadmePublicationLink(c, publicationLinks));

  return {
    ok: true,
    format,
    candidates,
    raw_count: candidates.length,
    unique_count: candidates.length,
    type_breakdown: typeBreakdownFromCandidates(candidates),
    warnings,
    ...(scope ? { scope } : {})
  };
}

/**
 * Aggregate parse results and compute preview overlap stats.
 * @param {object[]} parseResults
 * @param {{ originalKeys?: Set<string>, otherLinkedKeys?: Set<string> }} [ctx]
 */
export function buildPreviewFromParses(parseResults, ctx = {}) {
  const byKey = new Map();
  let raw = 0;
  const warnings = [];
  const errors = [];
  const typeBreakdown = {};
  const classification = {
    indicator: 0,
    context_only: 0,
    excluded: 0,
    uncertain: 0,
    unsupported: 0
  };
  const stixDiagnostics = [];

  for (const r of parseResults || []) {
    if (!r.ok) {
      errors.push({ code: r.code, message: r.message, path: r.path || null });
      continue;
    }
    for (const w of r.warnings || []) warnings.push(w);
    if (r.classification && typeof r.classification === 'object') {
      for (const k of Object.keys(classification)) {
        classification[k] += Number(r.classification[k] || 0);
      }
    }
    for (const d of r.stix_diagnostics || []) {
      if (stixDiagnostics.length < 40) stixDiagnostics.push({ ...d, path: r.path || null });
    }
    for (const c of r.candidates || []) {
      raw += 1;
      const key = `${c.candidate_type}\0${c.normalized_value}`;
      if (!byKey.has(key)) byKey.set(key, c);
      typeBreakdown[c.candidate_type] = (typeBreakdown[c.candidate_type] || 0) + 1;
    }
  }

  const uniqueKeys = [...byKey.keys()];
  const originalKeys = ctx.originalKeys || new Set();
  const otherLinkedKeys = ctx.otherLinkedKeys || new Set();
  let overlapOriginal = 0;
  let overlapOther = 0;
  let newIdentities = 0;
  for (const key of uniqueKeys) {
    const inOrig = originalKeys.has(key);
    const inOther = otherLinkedKeys.has(key);
    if (inOrig) overlapOriginal += 1;
    if (inOther) overlapOther += 1;
    if (!inOrig && !inOther) newIdentities += 1;
  }

  return {
    estimated: false,
    raw_count: raw,
    unique_count: uniqueKeys.length,
    type_breakdown: typeBreakdown,
    overlap_with_original: overlapOriginal,
    overlap_with_other_linked_sources: overlapOther,
    new_identities: newIdentities,
    unsupported_or_contextual: errors.length,
    classification,
    stix_diagnostics: stixDiagnostics,
    warnings: warnings.slice(0, 40),
    errors: errors.slice(0, 40),
    inspected_at: new Date().toISOString()
  };
}
