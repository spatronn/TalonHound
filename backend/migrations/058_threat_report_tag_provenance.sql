-- 058_threat_report_tag_provenance.sql
--
-- Report-tag assignment provenance. The effective association stays
-- threat_report_tags (report_id, tag_id): IOC inheritance, search and the
-- existing API keep that uniqueness. Assertions record who asserted the tag.
--
-- Historical rows are backfilled as 'unknown'. Provenance is not guessed.
-- A later AI or analyst assertion is added beside unknown; unknown is kept.

CREATE TABLE IF NOT EXISTS public.threat_report_tag_assertions (
    report_id bigint NOT NULL REFERENCES public.threat_reports(id) ON DELETE CASCADE,
    tag_id bigint NOT NULL REFERENCES public.tags(id) ON DELETE CASCADE,
    provenance text NOT NULL CHECK (provenance = ANY (ARRAY['ai'::text, 'analyst'::text, 'unknown'::text])),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (report_id, tag_id, provenance)
);

CREATE INDEX IF NOT EXISTS idx_threat_report_tag_assertions_tag
    ON public.threat_report_tag_assertions (tag_id, provenance);

COMMENT ON TABLE public.threat_report_tag_assertions IS
    'Who asserted a Threat Library report tag. Effective presence remains threat_report_tags. unknown = legacy, not inferred.';

INSERT INTO public.threat_report_tag_assertions (report_id, tag_id, provenance, created_at)
SELECT rt.report_id, rt.tag_id, 'unknown', rt.created_at
FROM public.threat_report_tags rt
ON CONFLICT (report_id, tag_id, provenance) DO NOTHING;
