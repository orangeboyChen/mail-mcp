-- Run in the shared PostgreSQL database after the sidecar initializes it.
-- Use a separately owned sidecar schema/role in production and qualify the
-- table name here when it is outside public. Grant only this view to QQ Mail.
CREATE OR REPLACE VIEW public.qqmail_oauth_grants AS
SELECT id, subject, issuer, resource, expires_at
FROM public.token_families
WHERE NOT revoked;
