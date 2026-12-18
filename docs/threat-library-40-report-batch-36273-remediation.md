# Threat Library: 40-report batch (36273–36312) review and remediation

Review date: 2026-12-18. Scope: the 40 `review_ready` reports imported 2026-12-15 – 2026-12-18
(DB ids 36273–36312): 16 ESET, 8 iZOOlogic weeklies, 4 Huntress, 4 Hunt.io, 3 HivePro, 3 Securelist,
2 Unit 42, Group-IB, ThreatDown. No report was a duplicate source identity (the Securelist `/tr/`
ValleyRAT URL has no English twin in the library). The 18 older `failed` imports are outside the batch
and were not touched.

Production was at `d606b61` (`tl-candidates-v81`) at the start and ends at merge commit `c3b227a`
(PR #142: `tl-candidates-v82`, `tl-type-resolver-v33`, `tl-table-v28`, `tl-section-tree-v24`,
`tl-ioc-source-scope-v10`, `tl-quality-v19`); backend and threat-library-worker share one image.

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
no summaries, entities, ATT&CK mappings or tags exist for them. Classification was deterministic
plus analyst review.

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

**36278 was not refreshed:** its dry run would have deleted the 24 MD5/SHA-256 rows extracted from
the approved ESET linked pack. The only gain (the config C2 URL) duplicates the approved IPv6 C2.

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
- Promote refused (`promote_insufficient_evidence`): AuroraEx APK/IPA download paths (domain
  approved), Webworm GitHub stager repository, ThreatDown ClickFix curl URLs.

## Final verified state (read-only, production)

- 40/40 reports `ready/ready` with `finalized_at`; finalized total 1,129 → 1,169.
- 1,282 approved rows → 1,279 IOC records (569 created, 710 reused); 60 Context Only; 0 ignored;
  0 pending actionable; 0 approved rows without an IOC link; 0 orphan links; 0 value mismatches.
- 0 duplicate IOC records among new IOCs or against existing ones. 1,162 other new IOCs in the
  window are concurrent feed imports (URLhaus, MalwareBazaar, ThreatFox, USOM, CERT.PL, PhishTank).
- Non-target report and candidate fingerprints identical to the start; finalize exceptions (7),
  manual memberships (35), source attributions (150,090), Published Feed items (2,871,248)
  unchanged.
- Audit: 40 finalize, 40 Create IOCs, 49 approve and 28 Context Only events (MCP), 12 pack approvals,
  7 refresh completions carrying the guard decision, reason and fingerprint.

## Open items

- AI provider offline: entity, relationship, ATT&CK and summary coverage is absent for all 40.
- Refresh deletes linked-pack rows of a report whose pack was already extracted (36278).
- ESET pack READMEs' back-links to the article become `linked_source_ioc` URL candidates.
- Narrative payload / stager URLs are blocked from promotion even with explicit publisher wording.
- Not extracted by design: hashes present only in link `href`s (Gorbag VirusTotal link,
  MATCHBOIL sample `B0393048…`), unbracketed `ipv6:port` forms.
