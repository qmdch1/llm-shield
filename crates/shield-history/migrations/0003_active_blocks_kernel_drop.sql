-- Schema v3: kernel-drop eligibility of active blocks (auto_block.kernel_drop).
--
-- `kernel_drop` = 1 when the block may be dropped in the kernel (a manual
-- IP block, or an automatic all-scope IP block from attack evidence whose
-- client address was the TCP peer), 0 when not. Restore re-adds eligible
-- blocks to the nft sets after a restart.
--
-- `active_blocks` is the mutable current-state table and is not part of any
-- hash chain; the chained audit trail is `block_history`, whose rows and
-- hashes do not change. Rows written before this migration keep NULL
-- ("unknown"): restore then falls back to the block_history actor (manual
-- blocks keep kernel drop, automatic ones do not), as before.

ALTER TABLE active_blocks ADD COLUMN kernel_drop BIGINT
