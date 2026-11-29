# Dashboard V1

Overview is the default authenticated landing page at `/overview`. IOC List stays at `/ioc`. The page and the MCP tool `get_intelligence_summary` call the same metric service (`backend/lib/dashboard`).

Access is the existing authenticated session. Readonly users can read the dashboard and cannot write. There is no new TLP filter: report visibility matches the rest of TalonHound. That is an access decision, not a dissemination control. The dashboard does not send intelligence to an external service.

## Windows

Windows are half-open: `[start, end)`. Presets `24h`, `7d`, `30d`, and `90d` are rolling durations snapped to a one-minute boundary so a refresh burst shares a cache entry. Custom ranges and the catch-up checkpoint stay exact. A custom range is at most 365 days. Calendar dates are interpreted in the requested IANA timezone; the end date is included through the following local midnight.

The previous period is the immediately preceding interval of the same length. If that interval starts before the known history floor, the comparison is `unsupported` and is not shown as zero.

IOC metrics use TalonHound recording time. The Imported/Published selector changes report-tag and named-threat clocks only.

`finalized_at` is the latest finalization. Reopening a report and finalizing it again replaces that timestamp. The earlier finalization is not retained.

## Counting units

| Metric | Unit | Clock | Notes |
| --- | --- | --- | --- |
| Reports imported | reports | `threat_reports.created_at` | Excludes deleted and superseded reports |
| Reports finalized | reports | latest `finalized_at` | Same exclusions |
| Publication lag | days | import minus `published_at` | Median. Missing dates are counted separately and are not zero |
| New canonical IOCs | canonical identities | earliest member `created_at` | File hash aliases of one artifact are one identity |
| New source observations | identity/source associations | earliest membership `created_at` | Not a unique-IOC count |
| Additional-source observations | associations classified `additional` | same | A later different source. Not proof the sources are independent |
| Corroborated canonical IOCs | identities | association time | Distinct identities with at least one `additional` association in the window |
| Ambiguous associations | associations | same | Simultaneous first sources, or a source that is not strictly after identity creation. Excluded from additional |
| Report tags | reports | selected report clock | Effective tag row. Provenance is a side assertion |
| IOC tags | canonical identities | first direct `ioc_tags.created_at` | Inherited report tags are not in this ranking |
| Named threats | reports | selected report clock | AI-extracted mentions. Not confirmed attribution |

A percentage is omitted when the previous value is zero (labelled New) or below the sample floor.

Single-source means exactly one contributing source. Source-dominated means more than one source and one source accounts for at least 75 percent.

## Facts

`dashboard_canonical_identities`, `dashboard_identity_members`, `dashboard_source_associations`, `dashboard_ioc_tag_first`, and `dashboard_ioc_tag_source_first` are derived. `dashboard_rebuild_keys(text[])` rebuilds them from IOC rows, file-artifact links, memberships, and direct tags. Triggers only enqueue invalidations. A worker tick takes `talonhound:dashboard-aggregation`, advances the backfill, and applies a bounded invalidation batch. Until `backfill_complete` is true for contract `dashboard-v1`, IOC metrics are returned as unavailable rather than as a partial number.

Derived rows can be truncated and rebuilt. They are not intelligence records.

## Drill-down

Identity and first-tag counts open IOC Search with `dashboard_evidence equals "<metric|start|end>"` or `ioc_tag_first|<tag>|start|end`. The predicate joins the same fact rows. Association counts open `/overview/evidence`, which lists associations and states that the count is not a unique-IOC count. Report counts open Threat Library with exact `imported_from`/`imported_to`, `published_from`/`published_to`, or `finalized_from`/`finalized_to`, plus `tag`, `publisher`, or `entity` when that is what was counted. Boundaries are the absolute instants the dashboard resolved.

## Provenance

`threat_report_tag_assertions` stores `ai`, `analyst`, or `unknown` beside the effective `(report_id, tag_id)` row. Historical rows are `unknown`. An AI refresh adds an `ai` assertion and does not delete an `analyst` assertion. Removing the tag removes every assertion. Removing one assertion keeps the effective tag while another assertion remains.

## Catch-up

`Mark caught up` stores the displayed window end in `localStorage` under `talonhound:catchup:<origin>:<user id>`. Loading the page does not move it. A missing, invalid, or future value is not treated as reviewed.

## Rollback

The migrator is forward-only. To retire the feature, drop the dashboard triggers, drop the dashboard fact tables and `dashboard_analytics_state`, and drop `threat_report_tag_assertions`. Do not drop `threat_report_tags`. Drop the concurrent indexes from migration 060 if they are no longer wanted.
