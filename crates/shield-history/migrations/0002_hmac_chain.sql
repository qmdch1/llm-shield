-- Schema v2: keyed (HMAC-SHA256) audit chains.
--
-- * `block_history` and `admin_access_log` get their own chains
--   (seq / prev_hash / hash). Rows written before this migration keep
--   NULL chain columns and are reported as "legacy, unchained" by verify;
--   retention removes them by timestamp as before.
-- * Events written before this migration were chained with unkeyed
--   SHA-256. Their last seq is recorded as `legacy_chain_seq`; on the
--   first start with a chain key the writer seals that legacy head with
--   the key (`legacy_chain_seal`, trust-on-first-use) and continues the
--   chain with HMAC. Verify checks legacy rows with SHA-256 up to the
--   sealed head and HMAC after it, so legacy rows can no longer be
--   rewritten without breaking the seal.

ALTER TABLE block_history ADD COLUMN seq BIGINT;
ALTER TABLE block_history ADD COLUMN prev_hash TEXT;
ALTER TABLE block_history ADD COLUMN hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_block_history_seq ON block_history (seq);

ALTER TABLE admin_access_log ADD COLUMN seq BIGINT;
ALTER TABLE admin_access_log ADD COLUMN prev_hash TEXT;
ALTER TABLE admin_access_log ADD COLUMN hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_access_seq ON admin_access_log (seq);

INSERT INTO meta (key, value)
SELECT 'legacy_chain_seq', CAST(m AS TEXT) FROM (SELECT MAX(seq) AS m FROM events) t
WHERE m IS NOT NULL;
