mod wal_codec

import types
import merkle

// Pure length-prefixed WAL & Snapshot encoder/decoder for ncp-db.
// Declares ZERO capabilities (uses []) — safe for fuzzing and formal proofs.
//
// WAL frame layout (newline-safe and pipe-safe via byte lengths):
//   F|<seq>|<ts_ms>|<op>|<tlen>|<tenant>|<klen>|<key>|<vlen>|<value>|<ttl_ms>|<prev_hex>|<leaf_hex>\n

pub fn wal_payload_body(
    seq: i64,
    ts_ms: i64,
    op: str,
    tenant: str,
    key: str,
    value: str,
    ttl_ms: i64,
    prev_hex: str
) -> str {
    let mut out: str = "F|"
    out = str_concat(out, i64_to_str(seq))
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(ts_ms))
    out = str_concat(out, "|")
    out = str_concat(out, op)
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(str_len(tenant)))
    out = str_concat(out, "|")
    out = str_concat(out, tenant)
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(str_len(key)))
    out = str_concat(out, "|")
    out = str_concat(out, key)
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(str_len(value)))
    out = str_concat(out, "|")
    out = str_concat(out, value)
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(ttl_ms))
    out = str_concat(out, "|")
    out = str_concat(out, prev_hex)
    return out
}

pub fn wal_compute_leaf(body: str) -> str {
    return ncp_db_merkle_leaf(body)
}

pub fn wal_encode_frame(
    seq: i64,
    ts_ms: i64,
    op: str,
    tenant: str,
    key: str,
    value: str,
    ttl_ms: i64,
    prev_hex: str
) -> str {
    let body: str = wal_payload_body(seq, ts_ms, op, tenant, key, value, ttl_ms, prev_hex)
    let leaf: str = wal_compute_leaf(body)
    return str_concat(str_concat(body, "|"), str_concat(leaf, "\n"))
}

pub fn empty_wal_frame() -> WalFrame {
    return WalFrame {
        seq: 0,
        ts_ms: 0,
        op: "",
        tenant: "",
        key: "",
        value: "",
        ttl_ms: 0,
        prev_hex: "",
        leaf_hex: "",
        end_pos: 0,
    }
}

pub fn wal_decode_frame(buf: str, start: i64) -> WalDecodeResult {
    let total: i64 = str_len(buf)
    if start < 0 || start + 2 >= total {
        return WalDecodeResult { ok: false, frame: empty_wal_frame() }
    }
    if !str_eq(str_slice(buf, start, start + 2), "F|") {
        return WalDecodeResult { ok: false, frame: empty_wal_frame() }
    }
    let p_seq: i64 = find_char(buf, "|", start + 2)
    if p_seq < 0 { return WalDecodeResult { ok: false, frame: empty_wal_frame() } }
    let seq: i64 = parse_i64(str_slice(buf, start + 2, p_seq))

    let p_ts: i64 = find_char(buf, "|", p_seq + 1)
    if p_ts < 0 { return WalDecodeResult { ok: false, frame: empty_wal_frame() } }
    let ts_ms: i64 = parse_i64(str_slice(buf, p_seq + 1, p_ts))

    let p_op: i64 = find_char(buf, "|", p_ts + 1)
    if p_op < 0 { return WalDecodeResult { ok: false, frame: empty_wal_frame() } }
    let op: str = str_slice(buf, p_ts + 1, p_op)

    let p_tlen: i64 = find_char(buf, "|", p_op + 1)
    if p_tlen < 0 { return WalDecodeResult { ok: false, frame: empty_wal_frame() } }
    let tlen: i64 = parse_i64(str_slice(buf, p_op + 1, p_tlen))
    let t_start: i64 = p_tlen + 1
    let t_end: i64 = t_start + tlen
    if tlen < 0 || t_end >= total || !str_eq(str_slice(buf, t_end, t_end + 1), "|") {
        return WalDecodeResult { ok: false, frame: empty_wal_frame() }
    }
    let tenant: str = str_slice(buf, t_start, t_end)

    let p_klen: i64 = find_char(buf, "|", t_end + 1)
    if p_klen < 0 { return WalDecodeResult { ok: false, frame: empty_wal_frame() } }
    let klen: i64 = parse_i64(str_slice(buf, t_end + 1, p_klen))
    let k_start: i64 = p_klen + 1
    let k_end: i64 = k_start + klen
    if klen < 0 || k_end >= total || !str_eq(str_slice(buf, k_end, k_end + 1), "|") {
        return WalDecodeResult { ok: false, frame: empty_wal_frame() }
    }
    let key: str = str_slice(buf, k_start, k_end)

    let p_vlen: i64 = find_char(buf, "|", k_end + 1)
    if p_vlen < 0 { return WalDecodeResult { ok: false, frame: empty_wal_frame() } }
    let vlen: i64 = parse_i64(str_slice(buf, k_end + 1, p_vlen))
    let v_start: i64 = p_vlen + 1
    let v_end: i64 = v_start + vlen
    if vlen < 0 || v_end >= total || !str_eq(str_slice(buf, v_end, v_end + 1), "|") {
        return WalDecodeResult { ok: false, frame: empty_wal_frame() }
    }
    let value: str = str_slice(buf, v_start, v_end)

    let p_ttl: i64 = find_char(buf, "|", v_end + 1)
    if p_ttl < 0 { return WalDecodeResult { ok: false, frame: empty_wal_frame() } }
    let ttl_ms: i64 = parse_i64(str_slice(buf, v_end + 1, p_ttl))

    let p_prev: i64 = find_char(buf, "|", p_ttl + 1)
    if p_prev < 0 { return WalDecodeResult { ok: false, frame: empty_wal_frame() } }
    let prev_hex: str = str_slice(buf, p_ttl + 1, p_prev)

    let p_nl: i64 = find_char(buf, "\n", p_prev + 1)
    if p_nl < 0 { return WalDecodeResult { ok: false, frame: empty_wal_frame() } }
    let leaf_hex: str = str_slice(buf, p_prev + 1, p_nl)

    let expected_body: str = wal_payload_body(seq, ts_ms, op, tenant, key, value, ttl_ms, prev_hex)
    let expected_leaf: str = wal_compute_leaf(expected_body)
    if !ct_eq(leaf_hex, expected_leaf) {
        return WalDecodeResult { ok: false, frame: empty_wal_frame() }
    }

    return WalDecodeResult {
        ok: true,
        frame: WalFrame {
            seq: seq,
            ts_ms: ts_ms,
            op: op,
            tenant: tenant,
            key: key,
            value: value,
            ttl_ms: ttl_ms,
            prev_hex: prev_hex,
            leaf_hex: leaf_hex,
            end_pos: p_nl + 1,
        },
    }
}

// --- Snapshot Codec ---------------------------------------------------------

pub fn snap_encode_header(seq: i64, root_hex: str, count: i64) -> str {
    let mut s: str = "STR1SNAP|"
    s = str_concat(s, i64_to_str(seq))
    s = str_concat(s, "|")
    s = str_concat(s, root_hex)
    s = str_concat(s, "|")
    s = str_concat(s, i64_to_str(count))
    return str_concat(s, "\n")
}

pub fn snap_encode_entry(kind: str, key: str, value: str, expiry_ms: i64) -> str {
    let mut s: str = str_concat(kind, "|")
    s = str_concat(s, i64_to_str(str_len(key)))
    s = str_concat(s, "|")
    s = str_concat(s, key)
    s = str_concat(s, "|")
    s = str_concat(s, i64_to_str(str_len(value)))
    s = str_concat(s, "|")
    s = str_concat(s, value)
    s = str_concat(s, "|")
    s = str_concat(s, i64_to_str(expiry_ms))
    return str_concat(s, "\n")
}
