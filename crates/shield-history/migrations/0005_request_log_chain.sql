-- Schema v5: the access records (`request_log`) get a keyed chain.
--
-- * `seq` / `hash`: position in the `request_log` chain and its HMAC
--   (`aux_chain_hash`, like `block_history` / `admin_access_log`). The
--   previous row's hash is not stored again: verification walks the rows
--   in `seq` order and feeds each hash into the next one.
-- * Rows written before this migration keep NULL chain columns: they
--   cannot be proven afterwards and are reported as "legacy, unchained"
--   by verify; retention removes them by timestamp as before. Their number
--   and newest timestamp are recorded as `request_log_legacy`
--   (`<rows>:<max ts>`); on the first start the writer signs that record
--   with the chain key (`request_log_legacy_seal`, trust on first use), so
--   an unchained row that appears later (inserted outside the writer) is
--   reported instead of being counted as legacy.

ALTER TABLE request_log ADD COLUMN seq BIGINT;
ALTER TABLE request_log ADD COLUMN hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_request_log_seq ON request_log (seq);

INSERT INTO meta (key, value)
SELECT 'request_log_legacy', CAST(n AS TEXT) || ':' || CAST(m AS TEXT)
FROM (SELECT COUNT(*) AS n, MAX(ts) AS m FROM request_log) t
WHERE n > 0
