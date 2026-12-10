-- Schema v4: the address an admin API request came from (the TCP peer).
--
-- An access record names who, when, from where and what. Rows written
-- before this migration keep NULL: their chain content, and so their hash,
-- is unchanged (the address is part of the hashed content only when the
-- row has one). A release that predates this migration cannot verify rows
-- that carry an address.

ALTER TABLE admin_access_log ADD COLUMN client_ip TEXT
