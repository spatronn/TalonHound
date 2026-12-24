# Threat Library: 39-report batch (36313–36360) review and remediation

Review date: 2026-12-24. Scope: the 39 `review_ready` reports frozen by id on 2026-12-23 23:49 UTC
(DB ids between 36313 and 36360; 36314, 36316, 36318–36320, 36326, 36331, 36332 and 36359 are not in the batch).
The 21 older `failed` imports were left alone.

Production went from `b67ba0c` to `2fcb360` (PR #151: `tl-candidates-v83`, `tl-type-resolver-v34`, `tl-table-v29`)
then to `6bb2c7c` (PR #152: `tl-ioc-source-structured-v3`)
and to `ce4db68` (PR #154: promotion evidence, `tl-vuln-grounding-v2`, `tl-publisher-entity-v2`). Backend and threat-library-worker share one image.
No migrations.

## Method

- Stored documents and candidates compared with an independent sweep of each report's text and tables.
- 37 of 39 live publisher pages re-fetched. The two Huntress pages (36334, 36335) answered 403, so those were checked
  only against the stored copy.
- Old vs new corpus replay over 1,209 stored reports. Membership changes in 36321, 36334, 36335 and 36343 only.
- Review, promotion, linked packs, Create IOCs and finalize through the MCP tools; seven refreshes through
  `threat-library-report-maintenance.js refresh-extraction` (dry run, then apply; results equal to the replay).

## Code defects

| Report | Defect | Fix |
|---|---|---|
| 36335 | an email address in the same table overwrote the domain's own row | the domain's structural row wins |
| 36335 | certificate thumbprint read as a SHA-1 sample | thumbprint label types it as a certificate |
| 36343 | names sharing one stated suffix (`… (all [.]surge[.]sh)`) lost, and a false `all.surge.sh` | names are joined to the suffix |
| 36334 | defanged `qurl[.]sh` typed as a file | a defanged host in its own row stays a domain |
| 36323 | URLs in a sentence-filled "Type" column lost | kept as row context |
| 36315 | URL swallowed the `)` and operator of a shell group | URL ends at the group |
| 36321 | percent-encoded `hxxps%3A%2F%2F` not refanged | refanged |
| 36353 | "the plain string <host>" read as an artifact | read as a host |
| 36347, 36351 | HivePro CSV packs with an `Indicator (defanged)` header rejected as unsupported (PR #152) | header qualifier ignored; `ipv4:port` types and `[:]` read |

## Result per report

"Created" and "Existing" say whether the approved row made a new IOC record or linked to one already held.

| Report | Publisher | Approved | Created | Existing | Context Only | Notes |
|---|---|---|---|---|---|---|
| 36313 | Trend Micro | 0 | 0 | 0 | 0 | no network or file indicators in the source (phone numbers only) |
| 36315 | Elastic | 390 | 363 | 27 | 3 | refreshed: one lure URL now ends correctly; three Elastic sinkhole values are Context Only; Elastic DGA list extracted (370 domains); IBM list dismissed, not this report's package |
| 36317 | Securelist | 20 | 0 | 20 | 3 | configured MeshCentral C2 URL promoted |
| 36321 | Unit 42 | 45 | 23 | 22 | 6 | refreshed: half-refanged redirect URL replaced by its correct form |
| 36322 | HivePro | 107 | 2 | 105 | 0 |  |
| 36323 | Check Point | 21 | 0 | 21 | 1 | refreshed: two C2 endpoint URLs recovered from the Type column, then promoted |
| 36324 | Check Point | 46 | 11 | 35 | 0 |  |
| 36325 | HivePro | 13 | 13 | 0 | 0 |  |
| 36327 | Check Point | 6 | 4 | 2 | 0 |  |
| 36328 | Check Point | 42 | 28 | 14 | 0 |  |
| 36329 | Check Point | 75 | 68 | 7 | 9 | the clean side-load host obs-browser-page.exe is not a candidate (known gap) |
| 36330 | Check Point | 9 | 4 | 5 | 0 |  |
| 36333 | StepSecurity | 5 | 3 | 2 | 0 | 131.162.125.176 promoted after PR #154 |
| 36334 | Huntress | 3 | 1 | 2 | 1 | refreshed: +qurl.sh |
| 36335 | Huntress | 23 | 9 | 14 | 1 | refreshed: +2 domains, certificate thumbprint no longer a file hash |
| 36336 | DFIR Report | 10 | 1 | 9 | 10 | 10 Wasabi storage addresses Context Only |
| 36337 | StepSecurity | 25 | 4 | 21 | 2 |  |
| 36338 | D3Lab | 3 | 3 | 0 | 0 |  |
| 36339 | Microsoft | 23 | 0 | 23 | 1 | zz9977b/c.php stays Context Only: Microsoft did not confirm it |
| 36340 | Fortinet | 9 | 2 | 7 | 0 |  |
| 36341 | StepSecurity | 0 | 0 | 0 | 2 | no malicious infrastructure; two hosts Context Only |
| 36342 | StepSecurity | 2 | 1 | 1 | 0 |  |
| 36343 | StepSecurity | 52 | 25 | 27 | 0 | refreshed: +33 surge.sh hosts, false all.surge.sh removed |
| 36344 | ReversingLabs | 1 | 1 | 0 | 0 |  |
| 36345 | Cofense | 8 | 8 | 0 | 11 | 11 shared CDN / shortener addresses Context Only |
| 36346 | StepSecurity | 13 | 4 | 9 | 0 |  |
| 36347 | HivePro | 10 | 4 | 6 | 0 | CSV pack was unsupported; extracted after PR #152 |
| 36348 | HivePro | 6 | 6 | 0 | 0 | CSV pack extracted |
| 36349 | StepSecurity | 0 | 0 | 0 | 2 | no malicious infrastructure; two values Context Only |
| 36350 | HivePro | 4 | 1 | 3 | 0 |  |
| 36351 | HivePro | 12 | 12 | 0 | 0 | CSV pack was unsupported; extracted after PR #152 |
| 36352 | Securelist | 0 | 0 | 0 | 2 | no publisher-asserted infrastructure; two values Context Only |
| 36353 | StepSecurity | 25 | 13 | 12 | 9 | refreshed; Apiiro list extracted; failproxy.space promoted after PR #154 |
| 36354 | HivePro | 1 | 0 | 1 | 0 |  |
| 36355 | Microsoft | 24 | 0 | 24 | 0 |  |
| 36356 | Recorded Future | 4 | 0 | 4 | 0 | 207.148.122.97 stays Context Only: promotion refused |
| 36357 | Zscaler | 2 | 0 | 2 | 0 |  |
| 36358 | CrowdStrike | 2 | 0 | 2 | 0 |  |
| 36360 | HivePro | 20 | 0 | 20 | 0 |  |
| **Total** | | 1061 | 614 | 447 | 63 | |

## Promotion decisions

Promoted first: 36317 MeshCentral agent URL, 36323 two `cac.aspx` C2 URLs.

Promoted after PR #154, each with the publisher's evidence as corroboration: 36333 131.162.125.176 and 36353
failproxy.space ("Block <value>" advice), 36315 linktrust1611.com and cdnbox7258.com payload URLs (the command downloads
the file and runs it). All four values already had an IOC record, so no record was created.

Still refused and not forced, because the publisher mentions them only in narrative: 36315 vclreg.exe download URL,
36324 crystaldiskmark.org and stellarcloudhub1, 36356 207.148.122.97. Similar values in 36315, 36324 and 36334 stay
Context Only without a separate attempt.

## Final verified state (read-only, production, 2026-12-24 01:16 UTC)

- 39/39 reports `ready/ready` with `finalized_at`, none superseded.
- 1,061 approved rows -> 1,061 IOC records (614 created, 447 reused); 63 Context Only; 0 ignored; 0 pending actionable;
  0 approved rows without an IOC link; 0 orphan links; 0 value mismatches.
- One duplicate IOC value, not from this batch: `https://185.161.251.58/navy.7z` (36324) is IOC 170720 and also an expired
  ThreatFox record, 1728118, from 2026-03-09.
- Six linked packs: five extracted, one dismissed with a reason.
- Outside the batch: 1,233 reports and 75,459 candidates have the same fingerprints as at the start. Finalize exceptions (7),
  Published Feed definitions (6), watchlist entries (14) and suppressions (18) are unchanged.
- 32 new feed memberships in the window up to 00:22 UTC come from two scheduled feed imports; none is a batch IOC.
- Both containers run revision `ce4db68`; `/readyz` 200. Rollback tags `rollback-b67ba0c`, `rollback-2fcb360` and
  `rollback-6bb2c7c`.
- Refreshing 36339, 36353 and 36357 unlinked the wrong threat actors "Field Effect" and "CyberStrikeAI" and the
  placeholder `CVE-2026-XXXXX`; indicators and finalize times did not change.

## Open items

- 36329: the SHA-256 of the clean side-load host obs-browser-page.exe is not a candidate.
- 36327: the FTP location is kept as a host only. 36315: a second lure URL is split by a `cmd` variable.
- Placeholder CVE entities remain on older reports outside this batch; a refresh of such a report removes them.
- The certificate thumbprint of 36335 still exists as IOC 4181950, imported by a feed on 2026-12-09. No report links to it.
