//! Block-state replication between Shield instances (`cluster` section of
//! the configuration): blocks, releases and the violations that lead to an
//! automatic block are sent to the peers, so a client blocked on one
//! instance is blocked on all of them.
#![forbid(unsafe_code)]
