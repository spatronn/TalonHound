# Threat Library: 40-report batch (36273–36312) review and remediation

Review date: 2026-12-18. Scope: the 40 `review_ready` reports imported 2026-12-15 – 2026-12-18
(DB ids 36273–36312): 16 ESET, 8 iZOOlogic weeklies, 4 Huntress, 4 Hunt.io, 3 HivePro, 3 Securelist,
2 Unit 42, Group-IB, ThreatDown. 11 of the 16 ESET reports re-import articles the library already held
under their former welivesecurity.com addresses (see "Duplicate ESET articles"); the Securelist `/tr/`
ValleyRAT URL has no English twin in the library. The 18 older `failed` imports are outside the batch
and were not touched.

Production was at `d606b61` (`tl-candidates-v81`) at the start and ends at merge commit `c3b227a`
(PR #142: `tl-candidates-v82`, `tl-type-resolver-v33`, `tl-table-v28`, `tl-section-tree-v24`,
`tl-ioc-source-scope-v10`, `tl-quality-v19`), then `88f69bd` (PR #144, #145:
`tl-ioc-source-scope-v11`); backend and threat-library-worker share one image.

## Method

- Read-only dumps of every target's `canonical_document` and candidates; an independent regex sweep
  (refanged) of block text and table cells for values that never became candidates.
- Indicator membership computed with the production SQL predicates (matched the review API).
- Live publisher pages re-fetched where a value looked wrong (ESET MythicRatatoskr, MATCHBOIL,
  iZOOlogic Dec 11–18).
- Old (`d606b61`) vs new corpus replay of all 1,170 stored reports.
- Review, Create IOCs, linked-pack and finalize actions only through the MCP tools; refreshes only
  through `threat-library-report-maintenance.js refresh-extraction` (dry run, then fingerprint-bound
  acceptance).

All 40 reports were analysed with the AI provider unreachable (`ECONNREFUSED 192.168.1.4:11434`):
no summaries, entities, ATT&CK mappings or tags existed for them. Classification was deterministic
plus analyst review. All 37 live reports were re-analysed on 2026-12-19: seven for the duplicate
reconciliation (see "Duplicate ESET articles"), then the other 30 (see "AI rerun of the remaining 30").

## Code defects (PR #142)

| # | Report | Defect | Fix |
|---|---|---|---|
| A | ESET MythicRatatoskr 36278 | `https://[201:b479:…:2838]` (IPv6-literal URL authority) gave no candidate: `URL_RE` stopped at `]`, `trimUrlBoundary` stripped it | IPv6 literal authority kept (tl-type-resolver-v33) |
| B | Securelist ValleyRAT 36282 | `HKCU\Console\0\<32 hex>` registry key name was an MD5 Indicator | registry-path component → technical artifact |
| C | iZOOlogic 36288 | ransom-note "Case ID" row was an MD5 Indicator | `case` identifier type label |
| D | Huntress 36291, ThreatDown 36302 | clean side-load carriers ("Clean, signed vendor binary (loader host)", "Legitimate software abused through DLL side-loading") asserted | side-load carrier phrasing is no malice cue; trojanized / modified rows stay asserted |
| E | ThreatDown 36302 | defanged C2 / leak-site hosts in a `Filename` column typed as file names | a defanged DNS name under a file label is a domain (tl-table-v28) |
| F | iZOOlogic 36307 | SHA256 row broken 32/32 → two false MD5 Indicators | halves join when the page's other digest cells prove the layout break |
| G | HivePro 36295, 36308 | IOC-widget count line ("136 indicators · 10 types") ended IOC scope | count line is a caption (tl-section-tree-v24) |
| H | ESET MATCHBOIL 36299 | repo-root IOC pack: README cites the article on welivesecurity.com, report imported from eset.com/blog | same long slug + same title corroborates (tl-ioc-source-scope-v10) |
| I | iZOOlogic 36294 | finalize blocked by two dropped `<input>` regions holding `https://izoologic.com/thank-you` | a form field holding only the publisher's own URLs is chrome (copy buttons excluded) |

Corpus replay: Indicator sets change only in 36282, 36288, 36291, 36295, 36302, 36307, 36308.
Finalized 35756 keeps its Indicators; a stale `analyst_state_membership_divergence` code clears (E).
Tests: `test:threat-library` 2,289 pass / 0 fail locally; PR CI (release, backend incl. Postgres
suites, frontend, compose, docker smoke) green on `e690ea3`; benchmark scorecard 0 regressions.

## Refresh (7 reports)

Dry-run deltas matched the offline replay exactly. 36282, 36288, 36291, 36302, 36307 were applied
with `--accept-membership-changes` and the preview fingerprint (each lost assertion is a corrected
false positive); 36295 and 36308 applied without acceptance. No reviewed row or IOC link changed.

36278 was refreshed after PR #144 / #145 were deployed: one candidate added (the configured C2 URL with
an IPv6-literal host), none removed. The earlier dry run had listed the 24 linked-pack MD5/SHA-256 rows
as removed; that was a reporting error only.

## Second pass (PR #145)

| Defect | Fix |
|---|---|
| ESET pack READMEs' "the blog post is available … at <url>" became a linked IOC | publication pointer is a reference (scope v11); a URL used elsewhere or defanged is kept |
| Promotion refused URLs whose exact payload / stager / operator-site role the publisher states | promotable with corroboration; provider and negative policies still refuse. 5 of 21,072 production url/domain rows change |
| A publisher that moves its blog creates second live reports | the stored address redirecting to exactly the fetched one is identity proof (`movedArticle.js`); `reconcile --verify-moved` for existing pairs |

Promoted with corroboration: `auroraex.info/media/android.apk`, `auroraex.info/media/ios.ipa` (36297),
`databox9714.com/ue/c/RTwQc3Cv` (36302), `github.com/anjsdgasdf/WordPress` (36305), the MythicRatatoskr
C2 URL (36278). Still refused or left as context in 36302: two download-only URLs on the approved host and
a decoy `favicon.ico` check.

## Duplicate ESET articles

Every former address redirects to the new one and the new page names itself canonical. The older report
holds the AI entities and tags (the batch was analysed with the AI provider offline), so the older
report is the primary wherever nothing is lost.

| Batch and older report | State |
|---|---|
| 36273 ← 35782, 36303 ← 31387, 36312 ← 34393 | batch report superseded into the older one; no IOC link exists only on the batch report |
| 36274 → 35781, 36299 → 30323, 36300 → 2810, 36304 → 30312, 36305 → 30310, 36306 → 34390, 36310 → 34386 (batch report is primary) | older report superseded into the batch report, which holds decisions the older one lacks (36304: 12 e-mail IOCs). Done after the batch reports got an AI analysis, so tags and entities stay visible; no IOC link exists only on an older report |
| 36278 ← 31380 | both live; reconciliation refuses. 31380 approved SHA-1 `8ceb5f8b…f1629d68…`, which the publisher has since corrected to `…f1429d68…` (approved in 36278) |

The seven reruns used `threat-library-report-maintenance.js rerun-ai --reopen --reason …` (PR #147, deployed
`84d3e6e`). No review decision or IOC link changed; one assessment did (36299, approved SHA-1, unknown →
malicious). 36305 lost its AI capacity lease once and completed on the automatic retry. For 36310 the older
report's approval of the shared Cloudflare address 104.21.91.170 yields to Context Only; its IOC record stays.

For 31387 the /20 hosting range was set to Context Only, the decision already made on 36303.

## AI rerun of the remaining 30

Same `rerun-ai` command, provider at `192.168.1.3:11434`. All 30 have a summary and are finalized again.

- 27 completed on the first attempt. 36309 lost its AI capacity lease and completed on a second run.
- 36287 and 36289 hit the 30-minute total analysis ceiling. The provider serves one request at a time
  (`max_concurrent_ai_requests` 1), so two reports running side by side spend part of their own budget waiting
  for each other. They were resumed one at a time with the new `retry` command (PR #149, deployed `b67ba0c`),
  which keeps completed AI chunks. The ceiling was not changed. Run large reports one at a time.
- No candidate row was added or removed and the decision and IOC-link totals are unchanged. In the 28 reports
  compared row by row, 17 approved rows went from unknown to malicious (36276: 2, 36278: 3, 36284: 1, 36288: 8,
  36291: 1, 36297: 1, 36307: 1) and four Context Only-assessed rows of 36275 now match IOCs that OTX had imported.
  36287 and 36289 were checked by totals and by reading their reviewed rows, not against the earlier snapshot.

## Analyst decisions

- Context Only: Sogou's official back-end endpoint (36274); shared services in detection rows
  (OpenRouter, Telegram Bot API, 36277); public Yggdrasil peers embedded in the malware (36278);
  victim / breach-list hosts (36280, 36287, 36294, 36308); Cloudflare and Google Firebase front-end
  IPs (36297, 36306, 36310); backdoor launch passwords (36301); a /20 hosting range (36303); a
  publisher row marked "context only" and a breached vendor update host that still serves genuine
  updates (36307); README back-links to the article in ESET packs (8 rows).
- Approved beyond the IOC tables: publisher-asserted C2 / payload values in narrative or malware
  configs (MATCHWOK C2, Yggdrasil C&C, Rekoobe connect-back IPs, on-chain payload URL, GhostBroker
  WebSocket C2, ClickFix delivery domain), and iZOOlogic per-story `Indicator | Type | Context`
  tables that sit outside the IOC heading.
- Linked packs: 12 ESET packs inspected and extracted (MATCHBOIL after fix H); multi-campaign
  folders correctly deselected their unattributable hash lists.

## Final verified state (read-only, production)

- 40/40 reports `ready/ready` with `finalized_at`; 37 live, 3 superseded; 7 older reports
  superseded into batch reports.
- 1,287 approved rows → 1,284 IOC records (574 created, 710 reused); 60 Context Only; 0 ignored;
  0 pending actionable; 0 approved rows without an IOC link; 0 orphan links; 0 value mismatches.
- 0 duplicate IOC records among new IOCs or against existing ones. 1,162 other new IOCs in the
  window are concurrent feed imports (URLhaus, MalwareBazaar, ThreatFox, USOM, CERT.PL, PhishTank).
- Outside the batch one candidate changed (31387, above). Measured after the first pass: non-target
  report and candidate fingerprints identical to the start; finalize exceptions (7),
  manual memberships (35), source attributions (150,090), Published Feed items (2,871,248)
  unchanged.
- Second pass audit: 5 promotions, 5 IOC creations, 1 Context Only, 3 supersessions, 1 refresh, 1 finalize.
- Third pass audit: 7 reopen, 7 AI analyses completed (1 failed attempt), 7 finalize, 7 supersessions.
- Fourth pass (AI rerun), verified 2026-12-24: 40/40 finalized, 37 live reports with a summary, 2,723 candidate rows,
  1,287 approved rows → 1,284 IOC records, 0 value mismatches, 0 active jobs.
- First pass audit: 40 finalize, 40 Create IOCs, 49 approve and 28 Context Only events (MCP), 12 pack approvals,
  7 refresh completions carrying the guard decision, reason and fingerprint.

## IOC suppressions (2026-12-24, analyst decision)

Suppressed from the UI (global, no expiry, reversible; the records and their history stay):

- IOC 3744399, SHA-1 `8ceb5f8bcdf4995b7164996f1629d682613bb17b`: ESET typo, this hash only. Its row on 31380 is now
  Context Only. The corrected `…f1429d68…` (IOC 3696644) stays active.
- IOCs 4001437 `redcap.shepherd.org`, 4001438 `redcap.bmhcc.org`, 4001436 `redcapwap.archildrens.org`: victim
  hospital hosts named in 36289, imported from an OTX pulse as high-confidence indicators.

## Open items

- 36278 and 31380 (same ESET article) stay separate. After the SHA-1 clean-up the reconcile dry run still reports
  63 rows that are Context Only on 31380 but undecided on 36278, an IOC match that exists only on 31380, and a linked
  GitHub pack whose content differs between the two reports. No acceptance option covers the last two.
- Not extracted by design: hashes present only in link `href`s (Gorbag VirusTotal link,
  MATCHBOIL sample `B0393048…`), unbracketed `ipv6:port` forms.
