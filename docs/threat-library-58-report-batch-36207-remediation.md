# Threat Library: 58-report batch (36207–36272) review and remediation

Review date: 2026-12-14. Scope: the 58 `review_ready` reports imported 2026-12-07 – 2026-12-13
(DB ids 36207–36272; 30 CYFIRMA weeklies, 5 iZOOlogic weeklies, and Volexity, Huntress, Elastic,
ESET, ReversingLabs, Google, Check Point, Group-IB, SOCRadar, D3Lab, HivePro, Sygnia, Zscaler,
NVISO, Field Effect, Fortinet, StepSecurity research). All 58 were already imported; none was a
duplicate source identity. The 19 older `failed` imports are outside this batch.

Production was at `b0ce8cf` (`tl-candidates-v80`, `threat_library_html_v16`) at the start; it ends at
`ba54399` (backend and threat-library worker built from `3ca98dd`, `tl-candidates-v81`,
`threat_library_html_v17`; integration worker and scheduler built from `ba54399`).

## Method

- Read-only dumps of every target's `canonical_document` and candidates; an independent regex
  sweep (refanged) of all block text and table cells for hashes, IPs, URLs and defanged hosts
  that never became candidates.
- Indicator membership computed with the production `isReportIndicatorMember` /
  `isPendingActionableCandidate` over the stored rows (matched the review API counts exactly).
- Old vs new pipeline replay of all 58 retained HTML artifacts.
- Review decisions applied only through the MCP review / Create IOCs / finalize tools.

## Code defects (PR #137, #138, #139)

| # | Report | Defect | Fix |
|---|---|---|---|
| D1 | iZOOlogic 36248/36251/36263/36269 | IOC-table cell broke a SHA-256 / Tor v3 address with spaces | Join only to the declared digest length, or to a checksum-valid v3 onion label |
| D2 | StepSecurity 36268 | "the GitHub host alone is not malicious" demoted the path-specific payload URL | Host-scoped stance no longer clears a URL with a path |
| D3 | HivePro 36262 | One `<code>` per redirect URL; `/`-ending values glued 15 URLs into one | Per-boundary fragment test; host-led neighbours stay separate |
| D4 | iZOOlogic 36248 | Ransom-note "Personal ID" typed as MD5 | Identifier type labels type hex as a technical artifact |
| D5 | ReversingLabs 36270 | `(SHA-1 <hex>, MD5 <hex>)` description digests stayed Context Only | Whitespace separator after the algorithm label accepted |
| D6 | iZOOlogic 36248 (after D4) | Explicit-table completeness counted the re-typed Personal ID row as a dropped row (critical `explicit_table_rows_dropped` blocked finalize) | Type-label re-typings (`identifier_type_label`, `mutex_type_label`) are recorded as deliberate reclassifications (PR #138) |
| D7 | AlienVault OTX feed | The connector lowercased whole URLs, corrupting case-sensitive paths (all 2,472 OTX URL IOCs lowercase) | Lowercase only scheme and host; path/query/fragment kept; OTX tests added to CI (PR #139) |

D1–D5 shipped in PR #137 (`tl-candidates-v81`, `tl-table-v27`, `threat_library_html_v17`).
Replay of all 58 retained HTML artifacts: only the 7 intended reports change; no report has an
explicit-table inconsistency after #138.

## Analyst decisions (51 reports finalized before the fix)

- CYFIRMA YARA-rule string values (IPs/domains in `$ipN` / `$domainN` / `$c2_*`) are Context Only:
  they include Google, CloudFront, Cloudflare and Tor-exit infrastructure and carry no publisher
  role. YARA sample-hash strings that are Indicators were approved.
- Publisher-asserted operational values outside IOC sections were approved (ValleyRAT C2,
  ransom contact email, Volexity phishing senders and C2s, NemesIIS staging URL / FTP server).
- Linked IOC packs were inspected and extracted: Volexity (116), Huntress (62), ESET (20).
- Context Only corrections: advisory/issue URLs, a YARA `$worker_key`, URLs truncated at a space,
  a PTR-only `cling.com`, `watchtowr.com` (vendor), ESET's own blog link, five Cloudflare
  anycast IPs fronting TZRat panels.

## Data-quality observations

- **URL case variants (5):** the older records come from AlienVault OTX. Every other feed keeps
  URL path case (URLhaus 210,273 mixed-case URLs); OTX had 0 of 2,472. The Threat Library
  spellings (publisher case, e.g. `/get/J4I2BWp1pD/netsrv.exe`) are correct and are distinct
  identities. Fixed going forward in PR #139; the importer matches by exact value, so new OTX
  URLs join the case-correct records. Existing lowercase OTX records were not rewritten; they
  age out through feed expiry. (`ioc_observables` lowercases URLs on purpose as a lookup index.)
- **Hash aliases (6 pairs, CYFIRMA 36227/36229/36230):** the YARA rule lists MD5/SHA-1/SHA-256
  as "Malware Sample Hash artifacts" and the SHA-256 IOC already carried the MD5/SHA-1 as
  unverified enrichment observables. No verified hash set links them in `file_artifact_hashes`;
  of 258 new hash IOCs, none duplicates a verified hash of another artifact. Separate artifacts
  are correct under the evidence policy (not a defect); reconciling them needs a verified
  provider hash set through the file-artifact merge workflow.

## Remaining seven reports (after PR #137 deploy)

`refresh-extraction` dry run, then apply with the preview fingerprint, for 36248, 36251, 36262,
36263, 36268, 36269, 36270 only. Dry-run deltas matched the offline replay exactly; no reviewed
row or IOC link was affected.

| Report | Indicators | Recovered / corrected | Approved | Context Only |
|---|---|---|--:|--:|
| 36248 | 7 → 7 | +SHA-256; Personal ID MD5 → artifact (re-refreshed after #138) | 7 | 0 |
| 36251 | 2 → 3 | +SHA-256 | 2 | 1 (truncated SimpleX invite) |
| 36262 | 98 → 112 | 15 redirect URLs split, glued URL removed | 97 | 15 (14 abused ESP click trackers, spoofed vendor mailbox) |
| 36263 | 14 → 15 | +SHA-256 | 14 | 1 (truncated SimpleX invite) |
| 36268 | 14 → 15 | macOS payload URL | 15 | 4 (C2 token, API key, GitHub IP/host) |
| 36269 | 0 → 3 | +SHA-256, +2 Tor v3 portals | 3 | 0 |
| 36270 | 62 → 101 | +39 alternate digests; hub C2 URLs and installer URL approved | 108 | 4 (User-Agent client ids) |

## Final verified state (read-only, production)

- 58/58 reports `ready/ready` with `finalized_at`; finalized total 1,071 → 1,129.
- 923 approved rows (677 + 246), all linked to existing IOC records; 300 Context Only.
- 0 pending actionable rows (production membership code over all 5,308 candidates).
- 380 Threat Library IOCs created (251 + 129); 297 feed IOCs created concurrently (unrelated).
- 0 exact duplicate IOC records, 0 duplicate report identities, 0 finalize exceptions added,
  0 file-artifact merges; all 258 new hash IOCs linked to a file artifact.
- Manual source memberships (35) and source attributions (137,684) unchanged; the first 51
  reports, reports outside the batch and the 19 older failed imports were not modified.
- Tests: PR CI ran the DB integration suites on Postgres 16 with zero skips (Threat Library 186,
  platform 34, file identity 9, MCP 4, tags 15, malware families 20, dashboard 6, migration
  chain 5, backup 4, setup 5, IOC-type repair 1); unit glob 2,273 pass / 0 fail.

## CI follow-up: section-tree performance (PR #141)

After #139 merged, `main` CI failed on `sectionTree/syntheticLabelStack.test.js`: 85k synthetic
field labels took 181,205 ms (and 182,211 ms on this docs PR) against its 180,000 ms bound. It was
not a regression from #137–#139: the same machine timed `b0ce8cf` at 91.3 s and `ba54399` at
90.4 s; the CI runner is about twice as slow, so the test sat at its bound.

The CPU profile placed ~70% of the time in refang and the row-line predicates, re-run on the same
block text by every look-ahead. PR #141 memoizes those pure text predicates for the length of one
`annotateSectionTree` call (85k labels: ~0.9 s) and leaves the bound unchanged. Annotation output
is identical with and without the memo on every committed benchmark document (new metamorphic
test) and on the stored HTML of all 58 batch reports (19,490 blocks), so no extraction version
was bumped and no report needs a refresh.
