-- talonhound-migration: concurrent-indexes
-- Dashboard identity lookup compares lower(observable) for an arbitrary type.
-- Partial hash indexes do not match that parameterized predicate, so each key
-- was a partition scan. These indexes make the lookup an index probe.

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_file_hash_type_lower_obs
    ON public.ioc_file_hash (observable_type, lower(observable));

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_domain_type_lower_obs
    ON public.ioc_domain (observable_type, lower(observable));

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_url_type_lower_obs
    ON public.ioc_url (observable_type, lower(observable));

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_ip_type_lower_obs
    ON public.ioc_ip (observable_type, lower(observable));

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_ipv6_type_lower_obs
    ON public.ioc_ipv6 (observable_type, lower(observable));

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_items_other_type_lower_obs
    ON public.ioc_items_other (observable_type, lower(observable));
