# Threat Library extraction: architecture audit conclusions

Audit of IOC extraction on main `7757c5d`, followed by this branch's P0 work. The question: why does TalonHound keep needing report-specific extraction fixes?

**Labels:**
- **[V]** verified in code, tests or the benchmark
- **[H]** hypothesis that is not yet measured on real reports
- **[R]** recommendation

## Verdict

**Moderately fragile.** The policy core is sound; the structural layer is brittle, and its failures were silent until now.

What is sound **[V]**:
- Deterministic-first design.
- The model can never add an Indicator (`extractionStages.mergeAiCandidateUpdates` ignores unknown identities) or downgrade an explicit one.
- One membership contract with JS/SQL/frontend parity (`indicatorMembership.js`, `indicatorMembership.parity.test.js`).
- An AI-free Refresh extraction.

## 1. The three principal weaknesses

1. **Flat, linear scope instead of a heading tree.** **[V]**
   - `documentZones.annotateDocumentZones` walks blocks with single slots: `currentZone`, `opening`, `suspended`, and (since `7757c5d`) `appendixAnchor`. Every scope fix adds another slot or predicate; zones went v2→v9 in about a month.
   - Two "is this an indicator row?" checks disagree. `documentZones.isIndicatorRowBlock` rejects `loader.exe <md5>` lines, which `indicatorScope.isIndicatorRowShape` accepts. That disagreement is the cause of 5 of the 10 known benchmark failures.
2. **Normalization drops the structure that scope needs.** **[V]**
   - `pdfLayout.linesToBlocks` emits `heading` blocks without a `level`, although it computes font and height. Every `Number.isInteger(level)` hierarchy rule is therefore HTML-only (2 known failures).
   - PDF "filename hash" lines merge into one paragraph that is read as narrative (3 known failures).
   - HTML bold labels are discarded and later re-guessed from text shape.
3. **A document-wide MODE switch makes Indicator membership depend entirely on scope, and the failure was silent.** **[V]**
   - `indicatorScope.discoverDocumentIndicatorScope` sets MODE A as soon as any block is authoritative. In MODE A, membership needs a publisher assertion that only scope can grant.
   - A scope miss therefore drops publisher IOCs out of Indicators, and before this branch no diagnostic noticed. The pre-existing `structuralCompleteness` only looks inside curated zones.

## 2. Structural parsing versus Qwen reasoning

**What Qwen does [V]** (`ai/analyze.js`, `ai/prompts.js`, model `qwen3.5:9b` per code comments, Ollama, JSON-schema grammar):
- Classifies `ai_needed` candidates.
- Extracts entities and relationships.
- Writes summaries and tags.

**What Qwen does not do [V]:** zones, tables, typing, MODE, or **any MODE A membership**. The parity case `mode_a_body_mention_malicious` is a non-member even when the model says malicious.

**Benchmark evidence [V]:**
- All 40 false negatives are "extracted but not a member" (0 not extracted, 0 wrong type).
- Every one comes from structure: scope or row recognition.
- None is a semantic judgement a model would get right where the rules got it wrong.

**[H]** About 50–60% of past fix commits were structural, about 20–25% lexical typing, about 10–15% semantic (where Qwen helps) and about 10% persistence or contracts. This comes from classifying 38 fix-commit subjects by hand, not from a benchmark.

## 3. Should Qwen usage change?

**[R] Change how Qwen is used; do not increase it overall.**
- Structural failures are fixed by structure, not by more model calls.
- Worth evaluating: a narrow, grounded verifier for ambiguous sections (unknown heading over indicator rows, a level-less PDF appendix). It would receive a small section packet and return a role plus a quoted source span.
- It may never create candidates or override hard gates.
- Decouple an AI failure from deterministic review: today a model failure fails the whole report (`pipeline.js`).
- Measure first: the benchmark (A) against a section-tree variant without Qwen (A2) against A2 plus the verifier (B), on labeled real reports.

## 4. What to implement first

Done on this branch:
- The benchmark with metamorphic layouts and a known-failure ratchet.
- Deterministic quality warnings.
- The refresh membership guard (`tl-refresh-guard-v2`: also protects global IOC link changes) with preview-bound acceptance.

**[R] Next, in order:**
1. Score 20–30 privately labeled real reports, and run the read-only quality scan on production with `--clean` to measure real false-warning rates.
2. Make the two indicator-row checks agree (5 known failures, one shared predicate). Coordinate with the owner of the scope work.
3. PDF heading rank: persist a level estimate from font height, bold and numbering (2 known failures).
4. Line-structure preservation for PDF value lists (3 known failures).

Each fix retires its entries in `knownFailures.js` and refreshes the baseline.

## 5. Detecting extraction anomalies automatically

`extractionQuality.assessExtractionQuality` (`tl-quality-v5`; v4 added the appendix/body-table checks, v5 the analyst-replay membership divergence check 9, see `threat-library.md`) **[V]** runs after every extraction and never reclassifies anything. It covers:
- Row-shaped IOC values right after an authoritative section but outside it.
- An appendix with zero or few hash Indicators.
- Authoritative sections without Indicators.
- Structural-completeness and table inconsistencies.
- Suspicious Indicators: example, legitimate-marker, publisher-domain, email-only, missing provenance.
- Indicators whose only authority is structural discovery: an IOC-shaped body table header, or an unlabelled observable list not governed by a publisher IOC heading (v3).

On the benchmark it flags all 10 failing cases and warns on none of the 33 correct ones. That figure is optimistic, because several rules were refined on these same synthetic failures (see `docs/threat-library-benchmark.md`).

Supporting tools:
- `scripts/threat-library-quality-scan.js` measures the same signal read-only over stored reports.
- The refresh guard turns parser regressions on stored reports into visible, blocked diffs instead of silent losses.

## 6. Minimal long-term changes to reduce report-specific fixes

**[R]**
1. **Section tree** instead of slot-based scope: each block gets a `section_path`, and scope comes from the nearest authoritative ancestor.
   - Inputs: HTML levels plus a PDF heading rank.
   - Run it in shadow mode against the benchmark and production previews before switching.
2. **One membership decision record** (`decideMembership()` with reason codes, persisted), so SQL and frontend read a decision instead of re-deriving it.
3. **A structural "needs review" state** for MODE A rows that look like publisher IOC rows but have no authoritative ancestor. Today these are silent drops; they would become visible review items without being promoted automatically.
4. **A benchmark gate on every extractor version bump.**

Avoid adding new heading keyword lists or per-publisher rules. Each failure class should land as a benchmark case first.

## 7. P1.1 follow-up: PDF structure (2026-10-16)

**[V]** The two PDF weaknesses in §1.2 are closed for the known failure classes, deterministically:
- **Heading rank.** pdf_v5 already persists an inferred level, but equal font sizes infer equal levels, so an appendix and its sub-headings read as siblings. Zones v11 treat equal *PDF-inferred* levels (and missing levels) as unknown hierarchy. An indicator-group sub-label then keeps the open appendix over a publisher IOC table, as it already did over rows. Equal levels on real HTML headings are document structure and still close the section.
- **Line structure.** `pdfLayout.inventoryPairLines` recognises a pure filename/hash inventory. pdf_v6 emits dense multi-pair lines as rows (one pair per line), and zones v11 re-type an already-merged pure inventory in place (same block id).

**[R] Qwen was not added.** Every known failure had its evidence in the blocks: equal-rank headings plus an IOC table, or exclusive filename/hash token pairs. A model would only have re-derived it, at a cost in latency, availability and determinism. The remaining ambiguity is pinned instead of guessed. With unknown rank, a sub-label naming no indicator group ("Plugins") after a C2 child closes scope. That is still the right candidate for the narrow, grounded verifier in §3, which would return a role plus a quoted span and never create candidates. Measure it on labeled real reports first.

**[R] Future ingestion improvement:** carry a font-weight / bold signal and a heading x-indent into the level estimate (`inferPdfHeadingLevel`), so bold-only hierarchies get distinct ranks at the source instead of relying on the unknown-hierarchy rules.

## 8. Six-report audit follow-up: inferred structure (2026-10-17)

**[V]** The 2026-10-16 batch audit of six real reports (65 independently labelled Indicators) found 3 FN and 13 FP on `tl-candidates-v28`, all with `quality=clean`. All four classes are deterministic and AI-independent. Each comes from the weakness in §1.3: structure inferred from value shape is granted publisher-assertion authority. `tl-candidates-v29` / `tl-table-v8` / `tl-type-resolver-v9` / `tl-quality-v6` close them generically:
- **Mixed indicator cells.** `parseIndicatorCell` accepted a whole-cell parse whose leading file path / file name had consumed the cell. `normalizeCandidateValue` parks the rest in `parsed.trailing_text`, so `C:\…\x.dll SHA256: <h>` and `x.dll (SHA-256 <h>)` lost their hash. Table cells are only read by the table pass, so nothing recovered them. Such a cell is now decomposed: the file identity stays a non-network value (context), each hash / network value of the remainder is a value of the cell, and multi-pair cells link each hash to the file identity before it (`cell_companions`). A prose remainder is not decomposed but is reported (`cell_residual`, `residual_observables`).
- **Benign rows.** A structural row inside an authoritative section short-circuited to an operational assertion before the benign-component reading ran. A row that calls its value a legitimate / benign component (same window and negation rules as prose: no malicious / abuse / side-load / loader cue) is now `relation_marker = benign`, not asserted, and stays traceable as Context Only (`context_only_benign_component`). Discovery and membership are separate: a recovered hash is not automatically an Indicator.
- **Attribute columns.** A column whose header was unrecognised became an indicator column once ≥50% of its cells parsed (`content` override), so certificate thumbprints became SHA-1 "malware samples". Certificate / fuzzy-hash attribute headers are now `attribute_column`: never indicator columns, with their cells kept on the sample's row as `attribute_kind`.
- **Dotted identifiers.** Inside a strong zone, any focused short line was an `indicatorRow`, and resolver rule 9 promoted even weak, undelegated suffixes (`hw.ncpu`). For weak suffixes the row must now lead with the value or a label. Strong / delegated suffixes are unchanged.

**[V] Quality v6** compares against evidence that does not depend on the membership decision. It flags hash / IPv4 tokens in authoritative IOC-table indicator cells that never became candidates, content-inferred hash columns beside a declared hash column, Indicator domains with undelegated suffixes, and Indicators whose own row text calls them legitimate. On the unpatched extraction it flags 4/4 failing golden cases and 0/2 exact ones. On the patched extraction it flags none of the six (all exact).

**[R] Remaining structural gaps, pinned rather than guessed:** an unquoted Windows path with spaces (`C:\Program Files\…`) is still truncated at the first space, and its hash is reported, not recovered. Descriptive `<p>` lines under a C2-named topic are still zoned `subgroup_label`. Only their typing changed.

## 9. Large-document section paths and explicit-row retention (2026-12-06)

**[V] Section-path memory.** `headingLevel()` assigns a block with no DOM level to one deeper than the heading stack. `looksHeadingLike` treats a short non-sentence line as a heading. Those synthetic headings were pushed and never popped, and every later block copied `section_path` at that depth. On a page of short labels the retained path arrays approach O(n²). Measured on the stored GreyNoise documents before the correction: 24,311 blocks retained about 534 MB for the section tree alone, and 83,839 blocks retained about 1.37 GB. Full extraction then aborted at the Node heap limit (2,348,810,240 bytes). `annotate.js` now pops trailing synthetic labels, or pops back to the authoritative parent for a subgroup, and recomputes the level as parent + 1 (`tl-section-tree-v23`). Ordinary short paragraphs remain eligible for the heading path. The heap limit was not raised.

**[V] Explicit table-row cap.** `MAX_TABLE_ROWS_PER_CANDIDATE` is 20 and kept the first rows. On report 36182 the four addresses `23.80.82.89`, `177.4.12.11`, `47.238.232.123`, and `54.179.200.122` each stored 20 non-explicit timeline rows (`explicit: false`). A later explicit IOC-table row was still recorded by `rememberAsserted`, then discarded by the cap, so `explicitTableCompleteness` reported `explicit_table_rows_dropped` / `not_materialized` even though the candidates existed. `pushTableRow` keeps the cap and, when it is full, replaces one non-explicit row with a later explicit row (`tl-candidates-v80`). An isolated re-read of both retained documents under that contract kept the candidate counts (4,980 and 688), gave each of those four addresses one explicit row, and cleared `explicit_tables.inconsistent`. Peak heap on that read was 250,319,064 bytes (36179) and 216,740,904 bytes (36182).

**[V] Worker death bound.** Heap exhaustion is SIGABRT and is not catchable in the extraction process. `MAX_OWNER_DEATH_REQUEUES` is 1. The first stale owner death re-queues the job. The next death fails it as `worker_interrupted` and does not queue it again. A live worker's heartbeat is not stolen. The stored canonical document stays on the report.

**[V] Publisher-access reports left failed.** Reports 35796, 35798, 35799, 35801, 35803, and 35807 time out on the normal fetch client. Reports 35924–35927 return HTTP 403 challenge pages. Report 36128 returns HTTP 202 with an empty body. No alternate official document was available, and those rows were not marked ready.

**[V] Production closeout of the two GreyNoise reports (2026-12-06).** `tl-candidates-v80` is the running extraction contract (merge `b0ce8cf`). A refresh preview of report 36182 reused the stored document (`document_rebuilt` false), kept 688 candidates, and removed no indicators. Refresh job 1814 completed without calling the model. `explicit_table_rows_dropped` was no longer present, and each of the four addresses above kept one explicit row. `47.238.232.123` had stayed Context Only because that explicit row was missing when it was first reviewed; the retained row says it sent the exploit, so that one candidate was promoted (IOC 4109259) with the table text as the audited corroboration. The report was then finalized through the application workflow at 2026-12-06T23:43:40.019Z (45 approved, all linked, no pending actionable indicator). Report 36179 was not re-extracted; its decision fingerprint was unchanged. The worker process was not OOM-killed and did not restart. The eleven publisher-access reports remained failed with the codes above.
