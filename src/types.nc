mod types

import nc_reflex

// Core data types and linear transaction lease for ncp-db.
//
// `TxLease` is a compile-time `linear struct`: every opened transaction MUST
// be consumed by either `ncp_db_tx_commit` or `ncp_db_tx_rollback`. Dropping an
// open transaction or reusing a moved handle is rejected statically by `nc check`.

// Compile-time Validated Types (Nomancry v4.1+) for CLI/network boundaries.
pub type ListenPort = i64 where self >= 0 && self <= 65535
pub type NonNegCount = i64 where self >= 0

pub fn parse_listen_port(raw: str) -> res[ListenPort, str] {
    return ListenPort.parse(untrusted(raw))
}

pub fn parse_non_neg_count(raw: str) -> res[NonNegCount, str] {
    return NonNegCount.parse(untrusted(raw))
}

pub linear struct TxLease {
    payload: str,
}

pub struct WalFrame {
    seq: i64,
    ts_ms: i64,
    op: str,
    tenant: str,
    key: str,
    value: str,
    ttl_ms: i64,
    prev_hex: str,
    leaf_hex: str,
    end_pos: i64,
}

pub struct WalDecodeResult {
    ok: bool,
    frame: WalFrame,
}

pub struct DbStats {
    seq: i64,
    live_keys: i64,
    wal_frames: i64,
    tables_count: i64,
    indexes_count: i64,
    index_hits: i64,
    vectors_count: i64,
    merkle_root: str,
    torn_tail_repaired: bool,
}


pub struct VerifyResult {
    ok: bool,
    checked_frames: i64,
    merkle_root: str,
    err: str,
}

pub struct QueryResult {
    ok: bool,
    status: i64,
    body_json: str,
    err: str,
}

pub struct NcpDb {
    dir: str,
    wal_path: str,
    snap_path: str,
    base_seq: i64,
    base_root: str,
    seq: i64,
    last_leaf: str,
    leaves_nl: str,
    keys_nl: str,
    entries: map[str, str],
    expiries: map[str, i64],
    history_nl: str,
    vectors: map[str, str],
    vec_ids_nl: str,
    tables_nl: str,
    indexes_nl: str,
    sec_index: map[str, str],
    index_hits: i64,
    torn_tail: bool,
    wal_valid_len: i64,
    next_tx_id: i64,
    key_filter: BloomFilter,
    keys_vec: vec[str],
    vec_ids_vec: vec[str],
    vec_f64_cache: map[str, vec[f64]],
    table_set: map[str, bool],
    index_set: map[str, bool],
}
