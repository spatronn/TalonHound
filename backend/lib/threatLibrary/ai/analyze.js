/**
 * Chunked Threat Library AI analysis with merge + checkpoint hooks (semantic-v6).
 *
 * Work split:
 *  - deterministic layer (candidateExtraction / evidencePolicy) decides explicit
 *    IOC assertions, context-only references and non-IOC artifacts;
 *  - the model sees body text chunks (header/footer/navigation stripped), the
 *    resolved indicator list as compact context, and classifies only the
 *    `ai_needed` candidates whose occurrences fall in the chunk;
 *  - every provider call is timed; completed chunks are checkpointed and reused
 *    on retry; the final synthesis is optional and budget-bounded;
 *  - each chunk makes at most ONE follow-up call: a compact regeneration when
 *    the output hit the generation ceiling / item budget (workload failure),
 *    or a syntax repair when a naturally completed output is malformed.
 *    Competing payloads fail closed without a follow-up.
 */

import {
  buildSystemPrompt,
  buildRepairPrompt,
  buildChunkPrompt,
  buildSynthesisPrompt,
  formatCandidateEvidenceLine
} from './prompts.js';
import { processAiResponseText, validateAiAnalysis } from './schema.js';
import { callAiProvider, isGenerationLimitHit } from './client.js';
import { assertAiReady } from './settings.js';
import {
  AI_FAILURE_CODES,
  aiFailure,
  resolveAiTimeoutPolicy,
  resolveRecoveryReserveMs,
  resolveMinPrimaryCallMs,
  resolveMinRepairMs
} from './timeouts.js';
import {
  AI_OUTPUT_BOUNDS,
  THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION,
  buildProviderJsonSchema,
  candidateUpdatesMaxItemsForChunk,
  outputBudget
} from './contract.js';
import { capRawOutputSample } from './extract.js';
import { chunkCanonicalDocument, flattenCanonicalText, collectBlockIds } from '../canonicalDocument.js';
import { annotateDocumentZones } from '../documentZones.js';
import { buildReportTagSupport, mergeReportTags, namedEntityTagKeys } from '../reportIntelligence.js';

export const SYNTHESIS_CHUNK_KEY = 'synthesis';

/** Extra model calls a run may spend on candidates a completed chunk left unanswered. */
export const MAX_TARGETED_RETRIES = 3;

/** Zones that never reach the model as body text (pure layout / provenance noise). */
const NON_SEMANTIC_ZONES = new Set(['header_footer', 'navigation', 'source_metadata', 'vendor_about']);

/** Resolved-indicator context caps per chunk (keeps prompts bounded on large reports). */
const MAX_RESOLVED_EXPLICIT_PER_CHUNK = 80;
const MAX_RESOLVED_LOCAL_PER_CHUNK = 40;

/**
 * Blocks worth sending to the model: strip repeated header/footer, navigation,
 * printed source provenance and vendor boilerplate. Reference rows stay out of
 * the body text too — they reach the model as resolved context lines instead.
 * @param {object} document
 */
export function selectSemanticBlocks(document) {
  const annotated = document?.meta?.zones_annotated
    ? document
    : annotateDocumentZones(document, {
        sourceUrl: document?.meta?.source_url || null,
        sourceHost: document?.meta?.source_host || null
      });
  const kept = [];
  let dropped = 0;
  for (const b of annotated.blocks || []) {
    const zone = b.zone || 'report_body';
    if (NON_SEMANTIC_ZONES.has(zone)) {
      dropped += 1;
      continue;
    }
    if (zone === 'reference_section' && (b.type === 'list_item' || b.layout === 'observable_row')) {
      dropped += 1;
      continue;
    }
    if (!String(b.text || '').trim()) {
      dropped += 1;
      continue;
    }
    kept.push(b);
  }
  return { blocks: kept, dropped, total: (annotated.blocks || []).length };
}

/**
 * Build analysis chunks covering the semantic document.
 * max_input_chars = max chars per chunk request (not "truncate and discard").
 * @param {object} document
 * @param {{ maxInputChars?: number, maxChunks?: number }} [opts]
 */
export function buildAnalysisChunks(document, opts = {}) {
  const maxInputChars = Math.max(Number(opts.maxInputChars || 120000), 4000);
  const maxCharsPerChunk = Math.min(14_000, Math.max(4000, maxInputChars - 8000));
  const maxChunks = Math.min(Math.max(Number(opts.maxChunks || 24), 1), 40);
  const semantic = opts.semanticOnly === false ? { blocks: document.blocks || [] } : selectSemanticBlocks(document);
  const blockChunks = chunkCanonicalDocument(
    { ...document, blocks: semantic.blocks.length ? semantic.blocks : document.blocks || [] },
    { maxCharsPerChunk, maxChunks }
  );
  return blockChunks.map((blocks, index) => ({
    chunk_index: index,
    chunk_key: `chunk-${String(index + 1).padStart(3, '0')}`,
    blocks,
    block_ids: blocks.map((b) => b.id).filter(Boolean),
    chars: blocks.reduce((n, b) => n + String(b.text || '').length, 0)
  }));
}

function candidateBlockIds(c) {
  const ids = new Set();
  if (c.block_id) ids.add(c.block_id);
  for (const o of c.occurrences || []) if (o.block_id) ids.add(o.block_id);
  return ids;
}

/**
 * Candidates whose occurrences fall in this chunk (unknown placement → first chunk only).
 */
export function candidatesForChunk(candidates, chunk, isFirst) {
  const idSet = new Set(chunk.block_ids || []);
  return (candidates || []).filter((c) => {
    const ids = candidateBlockIds(c);
    if (!ids.size) return isFirst;
    for (const id of ids) if (idSet.has(id)) return true;
    return false;
  });
}

/**
 * Partition candidates into what the model must classify vs. resolved context.
 * @param {object[]} candidates
 */
export function partitionCandidatesForAi(candidates) {
  const toClassify = [];
  const explicit = [];
  const resolvedOther = [];
  for (const c of candidates || []) {
    if (c.is_ioc === false && c.candidate_type !== 'cve' && c.candidate_type !== 'attack_technique') continue;
    if (c.ai_needed) {
      toClassify.push(c);
    } else if (c.assessment === 'malicious' || c.source_assertion === 'explicit_ioc' || c.source_assertion === 'explicit_c2' || c.source_assertion === 'explicit_operational_infrastructure') {
      explicit.push(c);
    } else {
      resolvedOther.push(c);
    }
  }
  return { toClassify, explicit, resolvedOther };
}

const updateKey = (u) => `${u.candidate_type}\0${u.normalized_value}`;

/**
 * Candidates the model was asked about and has not answered yet.
 * @param {object[]} requested
 * @param {object[]} partials validated chunk results
 */
export function unansweredCandidates(requested, partials) {
  const answered = new Set(partials.flatMap((p) => (p?.candidate_updates || []).map(updateKey)));
  return (requested || []).filter((c) => !answered.has(updateKey(c)));
}

/**
 * Per-candidate AI coverage of a finished run.
 * @param {object[]} requested candidates sent for classification
 * @param {object[]} updates the updates the run ended with
 */
export function computeAiCoverage(requested, updates) {
  const answered = new Set((updates || []).map(updateKey));
  const open = (requested || []).filter((c) => !answered.has(updateKey(c)));
  return {
    requested: (requested || []).length,
    answered: (requested || []).length - open.length,
    unanswered: open.length,
    unanswered_keys: open.slice(0, 200).map((c) => ({ candidate_type: c.candidate_type, normalized_value: c.normalized_value }))
  };
}

/**
 * Assign stable request-scoped candidate IDs for prompting/joining.
 * @param {object[]} candidates
 */
export function withCandidateIds(candidates) {
  return (candidates || []).map((c, idx) => ({
    ...c,
    candidate_id: c.candidate_id || `cand-${String(idx + 1).padStart(3, '0')}`
  }));
}

function buildCandidateIdMap(candidates) {
  const map = new Map();
  for (const c of candidates || []) {
    if (c.candidate_id) {
      map.set(String(c.candidate_id), {
        candidate_type: c.candidate_type,
        normalized_value: c.normalized_value
      });
    }
  }
  return map;
}

/**
 * Build the user prompt for one chunk from the evidence model.
 * `refinableResolved` counts resolved indicators that may get an optional role
 * refinement (context-only / invalid ones never do).
 */
export function buildChunkRequest({ document, chunk, chunkIndex, chunkTotal, partition, sourceHost, budget, compactRecovery = false }) {
  const isFirst = chunkIndex === 0;
  const toClassify = candidatesForChunk(partition.toClassify, chunk, isFirst);
  const explicitAll = partition.explicit.slice(0, MAX_RESOLVED_EXPLICIT_PER_CHUNK);
  const localResolved = candidatesForChunk(partition.resolvedOther, chunk, false).slice(0, MAX_RESOLVED_LOCAL_PER_CHUNK);
  const resolved = [...explicitAll, ...localResolved];
  const blocksText = flattenCanonicalText(
    { title: document.title, language: document.language, blocks: chunk.blocks },
    { maxChars: 100_000 }
  );
  const user = buildChunkPrompt({
    documentTitle: document.title,
    language: document.language,
    chunkIndex,
    chunkTotal,
    blocksText,
    blockIds: chunk.block_ids,
    toClassify,
    resolved,
    sourceHost,
    budget: budget || outputBudget('chunk'),
    compactRecovery
  });
  const refinableResolved = resolved.filter((c) => c.assessment !== 'context_only' && c.assessment !== 'invalid').length;
  return { user, toClassify, resolved, refinableResolved, promptChars: user.length };
}

/** Prefer core threat entities when a long multi-chunk merge must truncate. */
const MERGED_ENTITY_TYPE_RANK = Object.freeze({
  threat_actor: 0,
  malware: 1,
  campaign: 2,
  tool: 3,
  vulnerability: 4,
  attack_pattern: 5,
  infrastructure: 6,
  organization: 7
});

/**
 * Rank and truncate merged entities so concatenating in-budget chunks cannot
 * fail Zod solely because unique names exceed entityMaxItemsMerged.
 * @param {object[]} entities
 * @param {number} limit
 */
export function capMergedEntities(entities, limit = AI_OUTPUT_BOUNDS.entityMaxItemsMerged) {
  const max = Math.max(0, Number(limit) || 0);
  const list = Array.isArray(entities) ? entities : [];
  if (list.length <= max) return list;
  return [...list]
    .sort((a, b) => {
      const ta = MERGED_ENTITY_TYPE_RANK[a?.entity_type] ?? 50;
      const tb = MERGED_ENTITY_TYPE_RANK[b?.entity_type] ?? 50;
      if (ta !== tb) return ta - tb;
      const ca = Number(a?.confidence);
      const cb = Number(b?.confidence);
      const confA = Number.isFinite(ca) ? ca : -1;
      const confB = Number.isFinite(cb) ? cb : -1;
      if (confA !== confB) return confB - confA;
      const ea = Array.isArray(a?.evidence_block_ids) ? a.evidence_block_ids.length : 0;
      const eb = Array.isArray(b?.evidence_block_ids) ? b.evidence_block_ids.length : 0;
      if (ea !== eb) return eb - ea;
      return String(a?.name || '').localeCompare(String(b?.name || ''));
    })
    .slice(0, max);
}

/**
 * @param {object[]} parts validated chunk results
 * @param {object} [ctx] reference context; `tagSupport` (buildReportTagSupport)
 *   drops report tags the report text does not support. Tags naming a merged
 *   actor / malware / campaign / tool entity are dropped too (they are entities).
 */
export function mergeAnalyses(parts, ctx = {}) {
  const merged = {
    summary: '',
    report_type: null,
    language: null,
    tlp: null,
    confidence: null,
    entities: [],
    candidate_updates: [],
    relationships: [],
    report_tags: []
  };

  const entityMap = new Map();
  const candidateMap = new Map();
  const relationshipKeys = new Set();
  const summaries = [];

  for (const part of parts) {
    if (!part) continue;
    if (part.summary) summaries.push(String(part.summary).trim());
    if (!merged.report_type && part.report_type) merged.report_type = part.report_type;
    if (!merged.language && part.language) merged.language = part.language;
    if (!merged.tlp && part.tlp) merged.tlp = part.tlp;
    if (part.confidence != null) {
      merged.confidence =
        merged.confidence == null ? part.confidence : Math.max(merged.confidence, part.confidence);
    }
    for (const e of part.entities || []) {
      const key = `${e.entity_type}\0${String(e.name || '').trim().toLowerCase()}`;
      if (!entityMap.has(key)) entityMap.set(key, e);
    }
    for (const u of part.candidate_updates || []) {
      const key = `${u.candidate_type}\0${u.normalized_value}`;
      const prev = candidateMap.get(key);
      if (!prev || (Number(u.confidence) || 0) >= (Number(prev.confidence) || 0)) {
        candidateMap.set(key, u);
      }
    }
    for (const r of part.relationships || []) {
      const key = [
        r.subject_kind,
        String(r.subject_ref || '').trim().toLowerCase(),
        String(r.relationship_type || '').trim().toLowerCase().replace(/[\s-]+/g, '_'),
        r.object_kind,
        String(r.object_ref || '').trim().toLowerCase()
      ].join('\0');
      if (relationshipKeys.has(key)) continue;
      relationshipKeys.add(key);
      merged.relationships.push(r);
    }
  }

  merged.entities = capMergedEntities([...entityMap.values()]);
  merged.candidate_updates = [...candidateMap.values()];
  if (merged.relationships.length > AI_OUTPUT_BOUNDS.relationshipMaxItemsMerged) {
    merged.relationships = merged.relationships.slice(0, AI_OUTPUT_BOUNDS.relationshipMaxItemsMerged);
  }
  merged.summary = summaries.filter(Boolean).join('\n\n').slice(0, AI_OUTPUT_BOUNDS.summaryMaxLengthMerged) || 'Analysis complete.';
  merged.report_tags = mergeReportTags(parts.map((p) => p?.report_tags), {
    support: ctx.tagSupport,
    entityNames: namedEntityTagKeys(merged.entities)
  }).tags;

  return validateAiAnalysis(merged, ctx);
}

/** Outcome of one chunk-level provider response (drives the follow-up decision). */
export const CHUNK_OUTCOMES = Object.freeze({
  OK: 'ok',
  GENERATION_LIMIT: 'generation_limit',
  BUDGET_EXCEEDED: 'budget_exceeded',
  AMBIGUOUS: 'ambiguous',
  MALFORMED: 'malformed'
});

/**
 * Reject a parsed response whose GENERATED item counts exceed the call's
 * budget (providers that ignore the grammar). Rejected, never truncated.
 * @param {object} processed processAiResponseText result
 * @param {{ maxEntities: number, maxRelationships: number }} budget
 */
export function checkOutputBudget(processed, budget) {
  if (!processed?.ok || !budget) return processed;
  const counts = processed.raw_counts || {
    entities: processed.value?.entities?.length || 0,
    relationships: processed.value?.relationships?.length || 0
  };
  const over = [];
  if (counts.entities > budget.maxEntities) {
    over.push({ path: 'entities', message: `${counts.entities} entities exceed the budget of ${budget.maxEntities}` });
  }
  if (counts.relationships > budget.maxRelationships) {
    over.push({
      path: 'relationships',
      message: `${counts.relationships} relationships exceed the budget of ${budget.maxRelationships}`
    });
  }
  if (!over.length) return processed;
  return {
    ok: false,
    code: AI_FAILURE_CODES.AI_OUTPUT_BUDGET_EXCEEDED,
    error: 'AI output exceeded the per-chunk entity/relationship budget',
    details: over,
    raw_counts: counts,
    schema_version: THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION
  };
}

/**
 * @param {object} processed
 * @param {object|null|undefined} timing provider timing (done_reason / eval_count / num_predict)
 */
export function classifyChunkOutcome(processed, timing) {
  if (processed?.ok) return CHUNK_OUTCOMES.OK;
  if (isGenerationLimitHit(timing)) return CHUNK_OUTCOMES.GENERATION_LIMIT;
  if (processed?.code === AI_FAILURE_CODES.AI_OUTPUT_BUDGET_EXCEEDED) return CHUNK_OUTCOMES.BUDGET_EXCEEDED;
  if (/multiple JSON (objects|payloads)/i.test(String(processed?.error || ''))) return CHUNK_OUTCOMES.AMBIGUOUS;
  return CHUNK_OUTCOMES.MALFORMED;
}

function annotateWorkloadFailure(processed, outcome, timing) {
  if (outcome !== CHUNK_OUTCOMES.GENERATION_LIMIT) return processed;
  const used = timing?.eval_count != null ? `${timing.eval_count}` : '?';
  const ceiling = timing?.num_predict != null ? `${timing.num_predict}` : '?';
  const reason = timing?.done_reason ? `, done_reason=${timing.done_reason}` : '';
  return {
    ...processed,
    code: AI_FAILURE_CODES.AI_GENERATION_LIMIT,
    error: `AI output reached the generation token ceiling (${used}/${ceiling} tokens) before the JSON was complete`,
    details: [
      { path: '(generation)', message: `eval_count=${used} num_predict=${ceiling}${reason}` },
      ...(processed.details || [])
    ]
  };
}

/** Bounded failed-output samples, labelled per call (primary / repair / recovery). */
function formatOutputSamples(samples) {
  if (samples.length <= 1) return capRawOutputSample(samples[0]?.text || '');
  const each = Math.floor(8000 / samples.length);
  return samples.map((x) => `[${x.label}]\n${capRawOutputSample(x.text, each)}`).join('\n');
}

function failChunk(code, message, extra = {}) {
  const err = aiFailure(code, message);
  err.details = extra.details || null;
  err.raw_sample = extra.raw_sample || null;
  err.rejected = extra.rejected || null;
  err.progress = extra.progress || null;
  err.schema_version = THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION;
  return err;
}

function timingEntry(kind, chunkKey, started, result, extra = {}) {
  const t = result?.timing || {};
  return {
    ...t,
    kind,
    chunk_key: chunkKey,
    ms: Date.now() - started,
    headers_ms: t.headers_ms ?? null,
    first_token_ms: t.first_token_ms ?? null,
    prompt_chars: t.prompt_chars ?? extra.prompt_chars ?? null,
    output_chars: t.output_chars ?? (result?.text ? result.text.length : null),
    thinking_chars: t.thinking_chars ?? null,
    ...extra
  };
}

/**
 * @param {object} settings
 * @param {{ document: object, candidates: object[] }} input
 * @param {object} [hooks]
 */
export async function analyzeThreatDocument(settings, input, hooks = {}) {
  assertAiReady(settings);
  const policy = hooks.policy || resolveAiTimeoutPolicy(settings);
  const analysisStartedAt = hooks.analysisStartedAt || Date.now();
  // total_analysis_timeout_ms bounds ACTIVE analysis time: time spent waiting
  // for TalonHound-managed AI capacity moves both deadlines forward. Capacity
  // waits have their own cumulative budget (capacity_wait_timeout_ms), so the
  // wall clock stays bounded by active ceiling + capacity budget.
  let deadlineAt = analysisStartedAt + policy.total_analysis_timeout_ms;
  const reserveMs = resolveRecoveryReserveMs(policy);
  const minPrimaryMs = resolveMinPrimaryCallMs(policy);
  const minRepairMs = resolveMinRepairMs(policy);
  let primaryDeadlineAt = deadlineAt - reserveMs;
  let capacityWaitMs = 0;
  const noteCapacityWait = (ms) => {
    const n = Number(ms) || 0;
    if (n <= 0) return;
    capacityWaitMs += n;
    deadlineAt += n;
    primaryDeadlineAt += n;
  };
  const rawCallProvider = hooks.callProvider || callAiProvider;
  /**
   * Every provider call of this analysis (chunk, repair, recovery, synthesis)
   * goes through the shared inference scheduler when one is supplied.
   */
  const callProvider = async (callSettings, messages, callHooks = {}) => {
    const { progressExtra, ...rest } = callHooks;
    try {
      const res = await rawCallProvider(callSettings, messages, {
        scheduler: hooks.scheduler,
        transport: hooks.transport,
        policy: hooks.policy,
        reportId: hooks.reportId ?? null,
        capacityWaitBudgetMs: Math.max(0, policy.capacity_wait_timeout_ms - capacityWaitMs),
        onCapacityWait: async (view) => {
          await hooks.onProgress?.({
            ...progressBase(),
            ...(progressExtra || {}),
            ai_capacity_waiting: true,
            ai_capacity_position: view.position,
            ai_capacity_active: view.holding,
            ai_capacity_wait_ms: capacityWaitMs + view.waited_ms
          });
        },
        onCapacityAcquired: async (info) => {
          await hooks.onProgress?.({
            ...progressBase(),
            ...(progressExtra || {}),
            ai_capacity_wait_ms: capacityWaitMs + (Number(info?.wait_ms) || 0)
          });
        },
        ...rest
      });
      noteCapacityWait(res?.timing?.slot_wait_ms);
      return res;
    } catch (err) {
      noteCapacityWait(err?.timing?.slot_wait_ms);
      throw err;
    }
  };
  const allCandidates = withCandidateIds(input.candidates || []);
  const knownBlockIds = collectBlockIds(input.document);
  const knownCandidateKeys = new Set(
    allCandidates.map((c) => `${c.candidate_type}\0${c.normalized_value}`)
  );
  const candidateIdMap = buildCandidateIdMap(allCandidates);
  const ctx = { knownBlockIds, knownCandidateKeys, candidateIdMap, tagSupport: buildReportTagSupport(input.document) };
  const partition = partitionCandidatesForAi(allCandidates);
  const sourceHost = input.document.meta?.source_host || input.sourceHost || null;

  const chunks = buildAnalysisChunks(input.document, {
    maxInputChars: settings.max_input_chars || 120000
  });
  if (!chunks.length) {
    throw failChunk(AI_FAILURE_CODES.INVALID_AI_RESPONSE, 'No document chunks available for analysis');
  }

  const system = buildSystemPrompt();
  const synthesisBudget = outputBudget('synthesis');
  const formatSchemaSynthesis = buildProviderJsonSchema({
    maxEntities: synthesisBudget.maxEntities,
    maxRelationships: synthesisBudget.maxRelationships
  });
  const partials = [];
  /**
   * Indexes of finished chunks. Progress counts these, never `partials`: a targeted
   * re-ask adds a second answer for a chunk that is already finished.
   */
  const completedChunks = new Set();
  /** @type {object[]} */
  const timings = [];
  let aiCalls = 0;
  let completedFromCache = 0;
  let completedNow = 0;
  let structuredChunksSkipped = 0;

  const progressBase = () => ({
    stage: 'analyzing',
    analysis_chunks_total: chunks.length,
    analysis_chunks_completed: completedChunks.size,
    ai_calls: aiCalls,
    ai_needed_candidates: partition.toClassify.length,
    resolved_candidates: partition.explicit.length + partition.resolvedOther.length,
    schema_version: THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION,
    timing: timings.slice(-24),
    ai_capacity_waiting: false,
    ai_capacity_wait_ms: capacityWaitMs,
    last_provider_activity_at: new Date().toISOString()
  });

  const deadlineError = () =>
    failChunk(AI_FAILURE_CODES.TOTAL_ANALYSIS_DEADLINE, undefined, {
      progress: {
        analysis_chunks_total: chunks.length,
        analysis_chunks_completed: completedChunks.size,
        analysis_chunks_remaining: chunks.length - completedChunks.size,
        ai_calls: aiCalls,
        timing: timings,
        elapsed_ms: Date.now() - analysisStartedAt,
        active_elapsed_ms: Date.now() - analysisStartedAt - capacityWaitMs,
        ai_capacity_wait_ms: capacityWaitMs,
        total_analysis_timeout_ms: policy.total_analysis_timeout_ms,
        recovery_reserve_ms: reserveMs
      }
    });

  /**
   * One chunk. `run.noCache` ignores a stored result (a retry), and a targeted run
   * asks only about `run.partition` and keeps its answer out of the checkpoint, which
   * must keep holding the full chunk.
   */
  const runChunk = async (i, run = {}) => {
    if (Date.now() > deadlineAt) throw deadlineError();
    if (hooks.shouldCancel && (await hooks.shouldCancel())) {
      throw failChunk(AI_FAILURE_CODES.JOB_CANCELLED);
    }

    const chunk = chunks[i];
    // A targeted re-ask is follow-up work on a finished chunk, not chunk i of n again.
    const position = run.targeted
      ? { current_chunk: chunk.chunk_key, follow_up: true }
      : { current_chunk: chunk.chunk_key, current_chunk_index: i + 1 };
    // Its failure must not replace the chunk's completed checkpoint either.
    const markFailed = run.targeted ? null : hooks.markChunkFailed;
    const cached = hooks.loadCompletedChunk && !run.noCache ? await hooks.loadCompletedChunk(chunk.chunk_key) : null;
    const cachedBlockIds = Array.isArray(cached?.block_ids) ? cached.block_ids : null;
    const sameBlocks =
      !cachedBlockIds || (cachedBlockIds.length === chunk.block_ids.length && cachedBlockIds.every((id, idx) => id === chunk.block_ids[idx]));
    if (cached?.ok && cached.value && cached.schema_version === THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION && sameBlocks) {
      partials.push(cached.value);
      completedChunks.add(i);
      completedFromCache += 1;
      await hooks.onProgress?.({
        ...progressBase(),
        current_chunk: chunk.chunk_key,
        resumed: true
      });
      return;
    }

    // A later chunk of plain tables with nothing to classify gives the model no
    // question to answer: the tables were read deterministically.
    if (hooks.partial && !run.targeted && !run.noCache && i > 0 && chunk.blocks?.length && chunk.blocks.every((b) => b.type === 'table')
        && !candidatesForChunk(partition.toClassify, chunk, false).length) {
      structuredChunksSkipped += 1;
      completedChunks.add(i);
      return;
    }

    await hooks.onProgress?.({
      ...progressBase(),
      ...position
    });

    const budget = outputBudget('chunk');
    const req = buildChunkRequest({
      document: input.document,
      chunk,
      chunkIndex: i,
      chunkTotal: chunks.length,
      partition: run.partition || partition,
      sourceHost,
      budget
    });
    const chunkCands = [...req.toClassify, ...req.resolved];
    const formatSchema = buildProviderJsonSchema({
      maxCandidateUpdates: candidateUpdatesMaxItemsForChunk(req.toClassify.length, req.refinableResolved),
      maxEntities: budget.maxEntities,
      maxRelationships: budget.maxRelationships
    });

    const remainingBeforeCall = deadlineAt - Date.now();
    if (remainingBeforeCall < reserveMs + minPrimaryMs) {
      throw deadlineError();
    }

    let result;
    const started = Date.now();
    try {
      aiCalls += 1;
      result = await callProvider(
        settings,
        { system, user: req.user },
        {
          analysisStartedAt,
          callDeadlineAt: primaryDeadlineAt,
          signal: hooks.signal,
          keepAlive: i < chunks.length - 1 ? '15m' : '5m',
          formatSchema,
          purpose: 'chunk',
          progressExtra: position,
          onActivity: async () => {
            await hooks.onProgress?.({
              ...progressBase(),
              ...position
            });
          }
        }
      );
    } catch (err) {
      timings.push(
        timingEntry('chunk', chunk.chunk_key, started, { timing: err?.timing }, {
          prompt_chars: req.promptChars,
          output_chars: err?.timing?.output_chars ?? 0,
          failed: err?.code || 'error',
          http_status: err?.http_status ?? null
        })
      );
      const providerProgress = {
        ...progressBase(),
        ...position,
        analysis_chunks_remaining: chunks.length - completedChunks.size,
        elapsed_ms: Date.now() - analysisStartedAt,
        active_elapsed_ms: Date.now() - analysisStartedAt - capacityWaitMs,
        ai_capacity_wait_ms: capacityWaitMs,
        total_analysis_timeout_ms: policy.total_analysis_timeout_ms,
        recovery_reserve_ms: reserveMs
      };
      if (err?.code === AI_FAILURE_CODES.TOTAL_ANALYSIS_DEADLINE) {
        const e = deadlineError();
        await markFailed?.(chunk, e.code, e.message, {
          schema_version: THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION,
          timing: timings.filter((t) => t.chunk_key === chunk.chunk_key)
        });
        throw e;
      }
      if (err && typeof err === 'object') {
        err.progress = err.progress || providerProgress;
        err.schema_version = err.schema_version || THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION;
        if (err.provider_error && !Array.isArray(err.details)) {
          err.details = [err.provider_error];
        }
      }
      await markFailed?.(chunk, err?.code || 'ai_failed', err?.message || 'chunk failed', {
        schema_version: THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION,
        validation_details: err?.details || [],
        timing: timings.filter((t) => t.chunk_key === chunk.chunk_key)
      });
      throw err;
    }
    timings.push(
      timingEntry('chunk', chunk.chunk_key, started, result, {
        prompt_chars: req.promptChars,
        to_classify: req.toClassify.length,
        resolved: req.resolved.length,
        block_count: chunk.block_ids.length
      })
    );
    const text = result.text;
    const primaryTiming = timings[timings.length - 1];

    const chunkCtx = {
      knownBlockIds: new Set(chunk.block_ids),
      knownCandidateKeys,
      candidateIdMap: buildCandidateIdMap(chunkCands)
    };

    const chunkProgress = (extra = {}) => ({
      ...progressBase(),
      ...position,
      ...extra
    });
    const failureProgress = () =>
      chunkProgress({
        analysis_chunks_remaining: chunks.length - completedChunks.size,
        elapsed_ms: Date.now() - analysisStartedAt,
        active_elapsed_ms: Date.now() - analysisStartedAt - capacityWaitMs,
        ai_capacity_wait_ms: capacityWaitMs,
        total_analysis_timeout_ms: policy.total_analysis_timeout_ms,
        recovery_reserve_ms: reserveMs
      });
    const samples = [{ label: 'primary', text }];

    /**
     * The single follow-up provider call a chunk may make (repair OR compact
     * recovery, never both, never repeated). Provider/deadline errors fail
     * the chunk closed with the diagnostics collected so far.
     */
    const followUpCall = async (kind, user, schema, activityFlag) => {
      const startedAt = Date.now();
      try {
        aiCalls += 1;
        const res = await callProvider(
          settings,
          { system, user },
          {
            analysisStartedAt,
            callDeadlineAt: deadlineAt,
            signal: hooks.signal,
            keepAlive: '5m',
            formatSchema: schema,
            purpose: kind,
            progressExtra: position,
            onActivity: async () => {
              await hooks.onProgress?.(chunkProgress({ [activityFlag]: true }));
            }
          }
        );
        timings.push(timingEntry(kind, chunk.chunk_key, startedAt, res, { prompt_chars: user.length }));
        samples.push({ label: kind, text: res.text });
        return res;
      } catch (err) {
        timings.push(
          timingEntry(kind, chunk.chunk_key, startedAt, { timing: err?.timing }, {
            prompt_chars: user.length,
            failed: err?.code || 'error',
            output_chars: err?.timing?.output_chars ?? 0,
            http_status: err?.http_status ?? null
          })
        );
        if (err?.code === AI_FAILURE_CODES.TOTAL_ANALYSIS_DEADLINE) {
          const e = deadlineError();
          await markFailed?.(chunk, e.code, e.message, {
            schema_version: THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION,
            raw_output_sample: formatOutputSamples(samples),
            timing: timings.filter((t) => t.chunk_key === chunk.chunk_key)
          });
          throw e;
        }
        if (err && typeof err === 'object') {
          err.progress = err.progress || failureProgress();
          err.schema_version = err.schema_version || THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION;
          if (err.provider_error && !Array.isArray(err.details)) {
            err.details = [err.provider_error];
          }
        }
        await markFailed?.(chunk, err?.code || 'ai_failed', err?.message || `${kind} failed`, {
          schema_version: THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION,
          validation_details: err?.details || [],
          raw_output_sample: formatOutputSamples(samples),
          timing: timings.filter((t) => t.chunk_key === chunk.chunk_key)
        });
        throw err;
      }
    };

    let processed = checkOutputBudget(processAiResponseText(text, chunkCtx), budget);
    let failureClass = classifyChunkOutcome(processed, result.timing);
    processed = annotateWorkloadFailure(processed, failureClass, result.timing);
    primaryTiming.outcome = failureClass;
    let repairAttempted = false;
    let recoveryAttempted = false;

    if (failureClass === CHUNK_OUTCOMES.GENERATION_LIMIT || failureClass === CHUNK_OUTCOMES.BUDGET_EXCEEDED) {
      // Workload failure: the remainder was never generated (or the model
      // over-produced), so a syntax repair could only invent it. Regenerate
      // the same chunk once with the smaller recovery budget instead.
      const remaining = deadlineAt - Date.now();
      if (remaining >= minPrimaryMs) {
        primaryTiming.decision = 'compact_recovery';
        recoveryAttempted = true;
        const recoveryBudget = outputBudget('recovery');
        const recoveryReq = buildChunkRequest({
          document: input.document,
          chunk,
          chunkIndex: i,
          chunkTotal: chunks.length,
          partition: run.partition || partition,
          sourceHost,
          budget: recoveryBudget,
          compactRecovery: true
        });
        const recoverySchema = buildProviderJsonSchema({
          maxCandidateUpdates: candidateUpdatesMaxItemsForChunk(recoveryReq.toClassify.length, recoveryReq.refinableResolved),
          maxEntities: recoveryBudget.maxEntities,
          maxRelationships: recoveryBudget.maxRelationships
        });
        const recovered = await followUpCall('recovery', recoveryReq.user, recoverySchema, 'recovering');
        processed = checkOutputBudget(processAiResponseText(recovered.text, chunkCtx), recoveryBudget);
        const recoveryClass = classifyChunkOutcome(processed, recovered.timing);
        processed = annotateWorkloadFailure(processed, recoveryClass, recovered.timing);
        timings[timings.length - 1].outcome = recoveryClass;
        timings[timings.length - 1].decision = recoveryClass === CHUNK_OUTCOMES.OK ? 'accept' : 'fail_closed';
      } else {
        primaryTiming.decision = 'fail_closed';
        processed.details = [
          ...(processed.details || []),
          { path: '(recovery)', message: 'Compact recovery skipped: insufficient remaining analysis budget' }
        ];
      }
    } else if (failureClass === CHUNK_OUTCOMES.MALFORMED) {
      // Naturally completed but malformed/schema-invalid → one bounded repair.
      // Repair may spend the protected reserve; it must not require lastCall*0.75.
      const remaining = deadlineAt - Date.now();
      if (remaining >= minRepairMs) {
        primaryTiming.decision = 'repair';
        repairAttempted = true;
        const repairUser = buildRepairPrompt({
          errors: processed.details || [{ message: processed.error }],
          previousOutputSample: processed.raw_sample || capRawOutputSample(text)
        });
        const repaired = await followUpCall('repair', repairUser, formatSchema, 'repairing');
        processed = checkOutputBudget(processAiResponseText(repaired.text, chunkCtx), budget);
        const repairClass = classifyChunkOutcome(processed, repaired.timing);
        processed = annotateWorkloadFailure(processed, repairClass, repaired.timing);
        timings[timings.length - 1].outcome = repairClass;
        timings[timings.length - 1].decision = repairClass === CHUNK_OUTCOMES.OK ? 'accept' : 'fail_closed';
      } else {
        primaryTiming.decision = 'fail_closed';
        processed.details = [
          ...(processed.details || []),
          { path: '(repair)', message: 'Repair skipped: insufficient remaining analysis budget' }
        ];
      }
    } else if (failureClass === CHUNK_OUTCOMES.AMBIGUOUS) {
      // Competing payloads: choosing one would accept an ambiguous answer.
      primaryTiming.decision = 'fail_closed';
    } else {
      primaryTiming.decision = 'accept';
    }

    if (!processed.ok) {
      const code = processed.code || AI_FAILURE_CODES.AI_VALIDATION;
      const err = failChunk(code, processed.error || 'Chunk validation failed', {
        details: processed.details,
        raw_sample: processed.raw_sample,
        rejected: processed.rejected,
        progress: failureProgress()
      });
      await markFailed?.(chunk, err.code, err.message, {
        schema_version: THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION,
        validation_details: processed.details || [],
        raw_output_sample: formatOutputSamples(samples),
        rejected_items: processed.rejected || [],
        timing: timings.filter((t) => t.chunk_key === chunk.chunk_key)
      });
      throw err;
    }

    partials.push(processed.value);
    if (!run.targeted) {
      completedNow += 1;
      completedChunks.add(i);
    }
    await (run.targeted ? null : hooks.saveChunkResult)?.(chunk, processed.value, {
      schema_version: THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION,
      rejected_items: processed.rejected || [],
      normalization_notes: processed.normalization_notes || [],
      timing: timings.filter((t) => t.chunk_key === chunk.chunk_key)
    });
    await hooks.onProgress?.({
      ...progressBase(),
      ...position,
      repair_attempted: repairAttempted,
      recovery_attempted: recoveryAttempted
    });
  };

  const tolerate = hooks.partial?.tolerate || null;
  const chunkFailures = new Map();
  let lastChunkError = null;
  let deadlineHit = false;
  const attemptChunk = async (i, run) => {
    try {
      await runChunk(i, run);
      return true;
    } catch (err) {
      if (!tolerate || err?.code === AI_FAILURE_CODES.JOB_CANCELLED || hooks.signal?.aborted || !tolerate(err)) throw err;
      lastChunkError = err;
      if (err?.code === AI_FAILURE_CODES.TOTAL_ANALYSIS_DEADLINE) deadlineHit = true;
      return false;
    }
  };
  const noteFailure = (i, err) => chunkFailures.set(i, { chunk_key: chunks[i].chunk_key, code: err?.code || 'ai_failed' });

  for (let i = 0; i < chunks.length; i += 1) {
    if (deadlineHit) {
      chunkFailures.set(i, { chunk_key: chunks[i].chunk_key, code: 'not_attempted' });
      continue;
    }
    if (!(await attemptChunk(i))) noteFailure(i, lastChunkError);
  }

  // Retry what failed, once, while there is budget left.
  const budgetFor = () => !deadlineHit && deadlineAt - Date.now() >= reserveMs + minPrimaryMs;
  if (tolerate) {
    for (const i of [...chunkFailures.keys()]) {
      if (!budgetFor()) break;
      if (await attemptChunk(i, { noCache: true })) chunkFailures.delete(i);
      else noteFailure(i, lastChunkError);
    }
  }

  // Ask again only about the candidates a completed chunk left unanswered.
  let targetedRetries = 0;
  if (tolerate && partials.length) {
    for (let i = 0; i < chunks.length && targetedRetries < MAX_TARGETED_RETRIES; i += 1) {
      if (chunkFailures.has(i) || !budgetFor()) continue;
      const open = unansweredCandidates(partition.toClassify, partials);
      const here = candidatesForChunk(open, chunks[i], i === 0);
      if (!here.length) continue;
      targetedRetries += 1;
      await attemptChunk(i, { noCache: true, targeted: true, partition: { toClassify: here, explicit: [], resolvedOther: [] } });
    }
  }
  if (!partials.length && lastChunkError) throw lastChunkError;

  let merged = mergeAnalyses(partials, ctx);
  if (!merged.ok) {
    throw failChunk(merged.code || AI_FAILURE_CODES.AI_VALIDATION, merged.error || 'Merged AI validation failed', {
      details: merged.details
    });
  }
  const chunkIntel = {
    report_tags: merged.value.report_tags || [],
    candidate_updates: merged.value.candidate_updates || []
  };

  function overlayChunkIntelligence(processed) {
    if (!processed?.ok || !processed.value) return processed;
    processed.value.report_tags = chunkIntel.report_tags;
    // Synthesis rewrites the narrative. A candidate a chunk answered and the synthesis
    // left out keeps its answer: dropping it would lose a decision without a trace.
    const said = new Set((processed.value.candidate_updates || []).map(updateKey));
    processed.value.candidate_updates = [
      ...(processed.value.candidate_updates || []),
      ...chunkIntel.candidate_updates.filter((u) => !said.has(updateKey(u)))
    ];
    return processed;
  }

  // Optional synthesis: only over validated partials, only with budget, never fatal.
  let synthesis = { attempted: false, used: false, skipped_reason: partials.length > 1 ? null : 'single_chunk' };
  if (partials.length > 1) {
    const cachedSynth = hooks.loadCompletedChunk ? await hooks.loadCompletedChunk(SYNTHESIS_CHUNK_KEY) : null;
    if (cachedSynth?.ok && cachedSynth.value && cachedSynth.schema_version === THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION) {
      const processed = validateAiAnalysis(cachedSynth.value, ctx);
      if (processed.ok) {
        merged = overlayChunkIntelligence(processed);
        synthesis = { attempted: false, used: true, skipped_reason: 'cached' };
      }
    }
    if (!synthesis.used) {
      const chunkMs = timings.filter((t) => t.kind === 'chunk' && !t.failed).map((t) => t.ms);
      const avgChunkMs = chunkMs.length ? chunkMs.reduce((a, b) => a + b, 0) / chunkMs.length : 0;
      const remaining = deadlineAt - Date.now();
      const needed = Math.max(60_000, avgChunkMs * 1.5);
      if (remaining <= needed) {
        synthesis = { attempted: false, used: false, skipped_reason: 'insufficient_budget' };
      } else if (hooks.shouldCancel && (await hooks.shouldCancel())) {
        throw failChunk(AI_FAILURE_CODES.JOB_CANCELLED);
      } else {
        const partialsText = partials
          .map((p, idx) =>
            `[synth-${idx + 1}] ${JSON.stringify({
              summary: p.summary,
              entities: (p.entities || []).map((e) => ({ type: e.entity_type, name: e.name })),
              candidate_updates: (p.candidate_updates || []).slice(0, 80),
              relationships: (p.relationships || []).slice(0, 40),
              report_tags: (p.report_tags || []).slice(0, 5)
            }).slice(0, 3500)}`
          )
          .join('\n');
        const user = buildSynthesisPrompt({ documentTitle: input.document.title, partialsText });
        const started = Date.now();
        synthesis.attempted = true;
        try {
          aiCalls += 1;
          const result = await callProvider(
            settings,
            { system, user },
            {
              analysisStartedAt,
              callDeadlineAt: deadlineAt,
              signal: hooks.signal,
              keepAlive: '5m',
              formatSchema: formatSchemaSynthesis,
              purpose: 'synthesis',
              progressExtra: { synthesizing: true },
              onActivity: async () => {
                await hooks.onProgress?.({ ...progressBase(), synthesizing: true });
              }
            }
          );
          timings.push(timingEntry('synthesis', SYNTHESIS_CHUNK_KEY, started, result, { prompt_chars: user.length }));
          const processed = processAiResponseText(result.text, ctx);
          if (processed.ok) {
            merged = overlayChunkIntelligence(processed);
            synthesis.used = true;
            await hooks.saveChunkResult?.(
              { chunk_index: chunks.length, chunk_key: SYNTHESIS_CHUNK_KEY, block_ids: [] },
              processed.value,
              { schema_version: THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION, rejected_items: processed.rejected || [] }
            );
          } else {
            synthesis.skipped_reason = 'invalid_output';
          }
        } catch (err) {
          timings.push(timingEntry('synthesis', SYNTHESIS_CHUNK_KEY, started, { timing: err?.timing }, { failed: err?.code || 'error' }));
          // Cancellation, shutdown and ownership loss stop the run; anything else
          // only skips the optional synthesis.
          if (err?.code === AI_FAILURE_CODES.JOB_CANCELLED || hooks.signal?.aborted) throw err;
          // Deadline or provider failure during optional synthesis → keep merged chunk result.
          synthesis.skipped_reason = err?.code || 'error';
        }
      }
    }
  }

  return {
    ...merged,
    meta: {
      chunks_total: chunks.length,
      chunks_completed: chunks.length - chunkFailures.size,
      chunk_failures: [...chunkFailures.values()],
      chunks_skipped_structured: structuredChunksSkipped,
      targeted_retries: targetedRetries,
      coverage: computeAiCoverage(partition.toClassify, merged.value?.candidate_updates || []),
      chunks_from_cache: completedFromCache,
      chunks_analyzed_now: completedNow,
      ai_calls: aiCalls,
      ai_needed_candidates: partition.toClassify.length,
      resolved_candidates: partition.explicit.length + partition.resolvedOther.length,
      prompt_chars_total: timings.reduce((n, t) => n + (Number(t.prompt_chars) || 0), 0),
      synthesis,
      timing: timings,
      elapsed_ms: Date.now() - analysisStartedAt,
      active_elapsed_ms: Date.now() - analysisStartedAt - capacityWaitMs,
      ai_capacity_wait_ms: capacityWaitMs,
      timeout_policy: { ...policy, recovery_reserve_ms: reserveMs },
      schema_version: THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION
    }
  };
}

export { callAiProvider } from './client.js';
export { maskAiSettingsForClient, assertAiReady } from './settings.js';
export { processAiResponseText, validateAiAnalysis } from './schema.js';
export { THREAT_LIBRARY_SEMANTIC_SCHEMA_VERSION } from './contract.js';
export { formatCandidateEvidenceLine };
