mod engine

import types
import merkle
import wal_codec
import vector
import crypto_at_rest
import reflex_filter

// Strata Core Storage Engine (Phase 2):
//   - Crash-safe append-only WAL (wal.strata) + BLAKE2b-256 Merkle chain
//   - Atomic single-fsync group-commit for linear transactions (`TxLease`)
//   - Atomic snapshot compaction (snapshot.strata via fs_write_atomic)
//   - Secondary indexes (`CREATE INDEX` / `DROP INDEX`) with O(1) equality lookup
//   - MVCC time-travel queries (`AS OF <seq>` + full key history)
//   - Multi-model: KV + TTL, JSON Tables (`=`, `!=`, `>`, `<`, `>=`, `<=`), Dense Vectors
//   - Deterministic JSON backup export (`EXPORT`)
//   - Multi-tenant namespace isolation
//
// Scoped strictly to FS.Read, FS.Write, Clock — ZERO network capabilities.

pub fn strata_scoped_key(tenant: str, key: str) -> str {
    let mut t: str = str_trim(tenant)
    if str_len(t) == 0 {
        t = "default"
    }
    return str_concat(str_concat(t, "::"), key)
}

pub fn strata_empty_db(dir: str) -> StrataDb {
    let empty_entries: map[str, str] = map[str, str]()
    let empty_expiries: map[str, i64] = map[str, i64]()
    let empty_vectors: map[str, str] = map[str, str]()
    let empty_sec_idx: map[str, str] = map[str, str]()
    return StrataDb {
        dir: dir,
        wal_path: str_concat(dir, "/wal.strata"),
        snap_path: str_concat(dir, "/snapshot.strata"),
        base_seq: 0,
        base_root: strata_zero_hash(),
        seq: 0,
        last_leaf: strata_zero_hash(),
        leaves_nl: "",
        keys_nl: "",
        entries: empty_entries,
        expiries: empty_expiries,
        history_nl: "",
        vectors: empty_vectors,
        vec_ids_nl: "",
        tables_nl: "",
        indexes_nl: "",
        sec_index: empty_sec_idx,
        index_hits: 0,
        torn_tail: false,
        wal_valid_len: 0,
        next_tx_id: 1,
        key_filter: reflex_filter_new(4096),
        keys_vec: vec[str](),
        vec_ids_vec: vec[str](),
        vec_f64_cache: map[str, vec[f64]](),
        table_set: map[str, bool](),
        index_set: map[str, bool](),
    }
}

fn vec_str_remove(xs: vec[str], target: str) -> vec[str] {
    let mut out: vec[str] = vec[str]()
    let mut i: i64 = 0
    while i < xs.len() {
        if !str_eq(xs[i], target) {
            out.push(xs[i])
        }
        i = i + 1
    }
    return out
}

fn vec_str_add_unique(xs_in: vec[str], target: str) -> vec[str] {
    let mut i: i64 = 0
    while i < xs_in.len() {
        if str_eq(xs_in[i], target) {
            return xs_in
        }
        i = i + 1
    }
    let mut xs: vec[str] = xs_in
    xs.push(target)
    return xs
}

pub fn history_encode(seq: i64, op: str, full_key: str, value: str) -> str {
    let mut s: str = i64_to_str(seq)
    s = str_concat(s, "|")
    s = str_concat(s, op)
    s = str_concat(s, "|")
    s = str_concat(s, i64_to_str(str_len(full_key)))
    s = str_concat(s, "|")
    s = str_concat(s, full_key)
    s = str_concat(s, "|")
    s = str_concat(s, i64_to_str(str_len(value)))
    s = str_concat(s, "|")
    s = str_concat(s, value)
    return s
}

// --- Secondary Index Helpers ------------------------------------------------

pub fn idx_spec_name(table: str, field: str) -> str {
    return str_concat(str_concat(table, "."), field)
}

pub fn idx_bucket_key(tenant: str, table: str, field: str, fval: str) -> str {
    let mut k: str = strata_scoped_key(tenant, "idx:")
    k = str_concat(k, table)
    k = str_concat(k, ":")
    k = str_concat(k, field)
    k = str_concat(k, "=")
    return str_concat(k, fval)
}

pub fn extract_json_field_as_str(doc: str, field: str) -> str {
    let f_str: str = json_get_str(doc, field).unwrap_or("__STRATA_MISS__")
    if !str_eq(f_str, "__STRATA_MISS__") {
        return f_str
    }
    let f_i64: i64 = json_get_i64(doc, field).unwrap_or(-9223372036854775807)
    if f_i64 != -9223372036854775807 {
        return i64_to_str(f_i64)
    }
    return "__STRATA_MISS__"
}

pub fn split_tenant_from_full_key(full_key: str) -> str {
    let p: i64 = find_char(full_key, ":", 0)
    if p <= 0 {
        return "default"
    }
    return str_slice(full_key, 0, p)
}

pub fn split_local_from_full_key(full_key: str) -> str {
    let p: i64 = find_char(full_key, ":", 0)
    if p < 0 || p + 2 > str_len(full_key) {
        return full_key
    }
    return str_slice(full_key, p + 2, str_len(full_key))
}

pub fn sec_index_put_row(db_in: StrataDb, tenant: str, full_key: str, doc: str) -> StrataDb {
    let mut db: StrataDb = db_in
    if str_len(db.indexes_nl) == 0 {
        return db
    }
    let local_key: str = split_local_from_full_key(full_key)
    if !str_starts_with(local_key, "tbl:") {
        return db
    }
    let after_tbl: str = str_slice(local_key, 4, str_len(local_key))
    let sep: i64 = find_char(after_tbl, ":", 0)
    if sep <= 0 {
        return db
    }
    let tbl: str = str_slice(after_tbl, 0, sep)
    let row_id: str = str_slice(after_tbl, sep + 1, str_len(after_tbl))
    let prefix: str = str_concat(tbl, ".")
    let scoped_prefix: str = strata_scoped_key(tenant, prefix)
    let plen: i64 = str_len(scoped_prefix)

    let total_idx: i64 = nl_count(db.indexes_nl)
    let mut i: i64 = 0
    while i < total_idx {
        let spec: str = nl_at(db.indexes_nl, i)
        if str_starts_with(spec, scoped_prefix) {
            let field: str = str_slice(spec, plen, str_len(spec))
            let val: str = extract_json_field_as_str(doc, field)
            if !str_eq(val, "__STRATA_MISS__") {
                let bk: str = idx_bucket_key(tenant, tbl, field, val)
                let mut sm: map[str, str] = db.sec_index
                let cur: str = sm.get(bk).unwrap_or("")
                sm.set(bk, nl_add_unique(cur, row_id))
                db.sec_index = sm
            }
        }
        i = i + 1
    }
    return db
}

pub fn sec_index_remove_row(db_in: StrataDb, tenant: str, full_key: str, old_doc: str) -> StrataDb {
    let mut db: StrataDb = db_in
    if str_len(db.indexes_nl) == 0 {
        return db
    }
    let local_key: str = split_local_from_full_key(full_key)
    if !str_starts_with(local_key, "tbl:") {
        return db
    }
    let after_tbl: str = str_slice(local_key, 4, str_len(local_key))
    let sep: i64 = find_char(after_tbl, ":", 0)
    if sep <= 0 {
        return db
    }
    let tbl: str = str_slice(after_tbl, 0, sep)
    let row_id: str = str_slice(after_tbl, sep + 1, str_len(after_tbl))
    let prefix: str = str_concat(tbl, ".")
    let scoped_prefix: str = strata_scoped_key(tenant, prefix)
    let plen: i64 = str_len(scoped_prefix)

    let total_idx: i64 = nl_count(db.indexes_nl)
    let mut i: i64 = 0
    while i < total_idx {
        let spec: str = nl_at(db.indexes_nl, i)
        if str_starts_with(spec, scoped_prefix) {
            let field: str = str_slice(spec, plen, str_len(spec))
            let val: str = extract_json_field_as_str(old_doc, field)
            if !str_eq(val, "__STRATA_MISS__") {
                let bk: str = idx_bucket_key(tenant, tbl, field, val)
                let mut sm: map[str, str] = db.sec_index
                let cur: str = sm.get(bk).unwrap_or("")
                let next: str = nl_remove(cur, row_id)
                if str_len(next) == 0 {
                    let _rm_b: opt[str] = sm.remove(bk)
                } else {
                    sm.set(bk, next)
                }
                db.sec_index = sm
            }
        }
        i = i + 1
    }
    return db
}

pub fn rebuild_index_for_field(db_in: StrataDb, tenant: str, tbl: str, field: str) -> StrataDb {
    let mut db: StrataDb = db_in
    let row_prefix: str = str_concat(str_concat("tbl:", tbl), ":")
    let scope_prefix: str = strata_scoped_key(tenant, row_prefix)
    let prefix_len: i64 = str_len(scope_prefix)
    let total: i64 = db.keys_vec.len()
    let mut i: i64 = 0
    while i < total {
        let fk: str = db.keys_vec[i]
        if str_starts_with(fk, scope_prefix) {
            let row_id: str = str_slice(fk, prefix_len, str_len(fk))
            let doc: str = db.entries.get(fk).unwrap_or("{}")
            let val: str = extract_json_field_as_str(doc, field)
            if !str_eq(val, "__STRATA_MISS__") {
                let bk: str = idx_bucket_key(tenant, tbl, field, val)
                let mut sm: map[str, str] = db.sec_index
                let cur: str = sm.get(bk).unwrap_or("")
                sm.set(bk, nl_add_unique(cur, row_id))
                db.sec_index = sm
            }
        }
        i = i + 1
    }
    return db
}

pub fn rebuild_all_indexes(db_in: StrataDb) -> StrataDb {
    let mut db: StrataDb = db_in
    let total_idx: i64 = nl_count(db.indexes_nl)
    let mut i: i64 = 0
    while i < total_idx {
        let spec: str = nl_at(db.indexes_nl, i)
        let tenant: str = split_tenant_from_full_key(spec)
        let local: str = split_local_from_full_key(spec)
        let dot: i64 = find_char(local, ".", 0)
        if dot > 0 {
            let tbl: str = str_slice(local, 0, dot)
            let field: str = str_slice(local, dot + 1, str_len(local))
            db = rebuild_index_for_field(db, tenant, tbl, field)
        }
        i = i + 1
    }
    return db
}

pub fn apply_frame_in_mem(db_in: StrataDb, frame: WalFrame) -> StrataDb {
    let mut db: StrataDb = db_in
    let full_key: str = strata_scoped_key(frame.tenant, frame.key)
    if str_eq(frame.op, "PUT") {
        let old_opt: opt[str] = db.entries.get(full_key)
        match old_opt {
            Some(old_val) => {
                db = sec_index_remove_row(db, frame.tenant, full_key, old_val)
            }
            None => {}
        }
        let is_new_key: bool = !db.entries.has(full_key)
        let mut m: map[str, str] = db.entries
        m.set(full_key, frame.value)
        db.entries = m
        if is_new_key {
            db.keys_nl = nl_append(db.keys_nl, full_key)
            let mut kv: vec[str] = db.keys_vec
            kv.push(full_key)
            db.keys_vec = kv
            db.key_filter = reflex_filter_insert(db.key_filter, full_key)
        }
        let mut ex: map[str, i64] = db.expiries
        if frame.ttl_ms > 0 {
            ex.set(full_key, frame.ts_ms + frame.ttl_ms)
        } else {
            ex.set(full_key, 0)
        }
        db.expiries = ex
        db.history_nl = nl_append(db.history_nl, history_encode(frame.seq, "PUT", full_key, frame.value))
        db = sec_index_put_row(db, frame.tenant, full_key, frame.value)
    }
    if str_eq(frame.op, "DEL") {
        let old_opt: opt[str] = db.entries.get(full_key)
        match old_opt {
            Some(old_val) => {
                db = sec_index_remove_row(db, frame.tenant, full_key, old_val)
            }
            None => {}
        }
        let mut m: map[str, str] = db.entries
        let _rm: opt[str] = m.remove(full_key)
        db.entries = m
        db.keys_nl = nl_remove(db.keys_nl, full_key)
        db.keys_vec = vec_str_remove(db.keys_vec, full_key)
        let mut ex: map[str, i64] = db.expiries
        let _rm_ex: opt[i64] = ex.remove(full_key)
        db.expiries = ex
        db.history_nl = nl_append(db.history_nl, history_encode(frame.seq, "DEL", full_key, ""))
    }
    if str_eq(frame.op, "TBL") {
        db.tables_nl = nl_add_unique(db.tables_nl, full_key)
        let mut ts: map[str, bool] = db.table_set
        ts.set(full_key, true)
        db.table_set = ts
    }
    if str_eq(frame.op, "IDX") {
        db.indexes_nl = nl_add_unique(db.indexes_nl, full_key)
        let mut ix: map[str, bool] = db.index_set
        ix.set(full_key, true)
        db.index_set = ix
        let dot: i64 = find_char(frame.key, ".", 0)
        if dot > 0 {
            let tbl: str = str_slice(frame.key, 0, dot)
            let field: str = str_slice(frame.key, dot + 1, str_len(frame.key))
            db = rebuild_index_for_field(db, frame.tenant, tbl, field)
        }
    }
    if str_eq(frame.op, "TDROP") {
        db.tables_nl = nl_remove(db.tables_nl, full_key)
        let mut ts: map[str, bool] = db.table_set
        let _rm_t: opt[bool] = ts.remove(full_key)
        db.table_set = ts
        let row_prefix: str = strata_scoped_key(frame.tenant, str_concat(str_concat("tbl:", frame.key), ":"))
        let total_k: i64 = db.keys_vec.len()
        let mut kept_keys: str = ""
        let mut kept_kv: vec[str] = vec[str]()
        let mut ki: i64 = 0
        while ki < total_k {
            let fk: str = db.keys_vec[ki]
            if str_starts_with(fk, row_prefix) {
                let old_opt: opt[str] = db.entries.get(fk)
                match old_opt {
                    Some(old_val) => {
                        db = sec_index_remove_row(db, frame.tenant, fk, old_val)
                    }
                    None => {}
                }
                let mut m: map[str, str] = db.entries
                let _rm: opt[str] = m.remove(fk)
                db.entries = m
                let mut ex: map[str, i64] = db.expiries
                let _rm_ex: opt[i64] = ex.remove(fk)
                db.expiries = ex
            } else {
                kept_keys = nl_append(kept_keys, fk)
                kept_kv.push(fk)
            }
            ki = ki + 1
        }
        db.keys_nl = kept_keys
        db.keys_vec = kept_kv
        let idx_prefix: str = strata_scoped_key(frame.tenant, str_concat(frame.key, "."))
        let total_i: i64 = nl_count(db.indexes_nl)
        let mut kept_idx: str = ""
        let mut ix: map[str, bool] = db.index_set
        let mut ii: i64 = 0
        while ii < total_i {
            let spec: str = nl_at(db.indexes_nl, ii)
            if !str_starts_with(spec, idx_prefix) {
                kept_idx = nl_append(kept_idx, spec)
            } else {
                let _rm_i: opt[bool] = ix.remove(spec)
            }
            ii = ii + 1
        }
        db.indexes_nl = kept_idx
        db.index_set = ix
        return db
    }
    if str_eq(frame.op, "IDROP") {
        db.indexes_nl = nl_remove(db.indexes_nl, full_key)
        let mut ix: map[str, bool] = db.index_set
        let _rm_i: opt[bool] = ix.remove(full_key)
        db.index_set = ix
    }
    if str_eq(frame.op, "VEC") {
        let is_new_vec: bool = !db.vectors.has(full_key)
        let mut vm: map[str, str] = db.vectors
        vm.set(full_key, frame.value)
        db.vectors = vm
        let mut vc: map[str, vec[f64]] = db.vec_f64_cache
        vc.set(full_key, vec_parse_f64_list(vec_unpack_csv(frame.value)))
        db.vec_f64_cache = vc
        if is_new_vec {
            db.vec_ids_nl = nl_append(db.vec_ids_nl, full_key)
            let mut vv: vec[str] = db.vec_ids_vec
            vv.push(full_key)
            db.vec_ids_vec = vv
        }
    }
    if str_eq(frame.op, "VDEL") {
        let mut vm: map[str, str] = db.vectors
        let _rm: opt[str] = vm.remove(full_key)
        db.vectors = vm
        let mut vc: map[str, vec[f64]] = db.vec_f64_cache
        let _rm_vc: opt[vec[f64]] = vc.remove(full_key)
        db.vec_f64_cache = vc
        db.vec_ids_nl = nl_remove(db.vec_ids_nl, full_key)
        db.vec_ids_vec = vec_str_remove(db.vec_ids_vec, full_key)
    }
    db.seq = frame.seq
    db.last_leaf = frame.leaf_hex
    db.leaves_nl = nl_append(db.leaves_nl, frame.leaf_hex)
    return db
}

pub fn load_snapshot_buf(db_in: StrataDb, buf: str) -> res[StrataDb, str] {
    let mut db: StrataDb = db_in
    let total: i64 = str_len(buf)
    if total == 0 {
        return Ok(db)
    }
    let first_nl: i64 = find_char(buf, "\n", 0)
    if first_nl < 0 {
        return Err("corrupt snapshot header")
    }
    let hdr: str = str_slice(buf, 0, first_nl)
    if !str_eq(field_at(hdr, "|", 0), "STR1SNAP") {
        return Err("invalid snapshot magic")
    }
    let snap_seq: i64 = parse_i64(field_at(hdr, "|", 1))
    let snap_root: str = field_at(hdr, "|", 2)
    db.base_seq = snap_seq
    db.base_root = snap_root
    db.seq = snap_seq
    db.last_leaf = snap_root

    let mut pos: i64 = first_nl + 1
    while pos < total {
        let p_kind: i64 = find_char(buf, "|", pos)
        if p_kind < 0 { return Err("corrupt snapshot entry kind") }
        let kind: str = str_slice(buf, pos, p_kind)

        let p_klen: i64 = find_char(buf, "|", p_kind + 1)
        if p_klen < 0 { return Err("corrupt snapshot key len") }
        let klen: i64 = parse_i64(str_slice(buf, p_kind + 1, p_klen))
        let k_start: i64 = p_klen + 1
        let k_end: i64 = k_start + klen
        if klen < 0 || k_end >= total { return Err("corrupt snapshot key slice") }
        let key: str = str_slice(buf, k_start, k_end)

        let p_vlen: i64 = find_char(buf, "|", k_end + 1)
        if p_vlen < 0 { return Err("corrupt snapshot val len") }
        let vlen: i64 = parse_i64(str_slice(buf, k_end + 1, p_vlen))
        let v_start: i64 = p_vlen + 1
        let v_end: i64 = v_start + vlen
        if vlen < 0 || v_end >= total { return Err("corrupt snapshot val slice") }
        let val: str = str_slice(buf, v_start, v_end)

        let p_nl: i64 = find_char(buf, "\n", v_end + 1)
        if p_nl < 0 { return Err("corrupt snapshot expiry") }
        let exp_ms: i64 = parse_i64(str_slice(buf, v_end + 1, p_nl))

        if str_eq(kind, "KV") {
            let is_new_snap: bool = !db.entries.has(key)
            let mut m: map[str, str] = db.entries
            m.set(key, val)
            db.entries = m
            if is_new_snap {
                db.keys_nl = nl_append(db.keys_nl, key)
                let mut kv: vec[str] = db.keys_vec
                kv.push(key)
                db.keys_vec = kv
                db.key_filter = reflex_filter_insert(db.key_filter, key)
            }
            let mut ex: map[str, i64] = db.expiries
            ex.set(key, exp_ms)
            db.expiries = ex
            db.history_nl = nl_append(db.history_nl, history_encode(snap_seq, "PUT", key, val))
        }
        if str_eq(kind, "TBL") {
            db.tables_nl = nl_add_unique(db.tables_nl, key)
            let mut ts: map[str, bool] = db.table_set
            ts.set(key, true)
            db.table_set = ts
        }
        if str_eq(kind, "IDX") {
            db.indexes_nl = nl_add_unique(db.indexes_nl, key)
            let mut ix: map[str, bool] = db.index_set
            ix.set(key, true)
            db.index_set = ix
        }
        if str_eq(kind, "VEC") {
            let mut vm: map[str, str] = db.vectors
            vm.set(key, val)
            db.vectors = vm
            let mut vc: map[str, vec[f64]] = db.vec_f64_cache
            vc.set(key, vec_parse_f64_list(vec_unpack_csv(val)))
            db.vec_f64_cache = vc
            db.vec_ids_nl = nl_add_unique(db.vec_ids_nl, key)
            db.vec_ids_vec = vec_str_add_unique(db.vec_ids_vec, key)
        }
        pos = p_nl + 1
    }
    db = rebuild_all_indexes(db)
    return Ok(db)
}

pub fn strata_open(dir: str) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    if str_len(dir) == 0 || str_contains(dir, "..") {
        return Err("invalid database directory")
    }
    if !fs_exists(dir) {
        let mk: res[i64, str] = fs_mkdir(dir)
        match mk {
            Ok(_) => {}
            Err(e) => return Err(str_concat("mkdir failed: ", e)),
        }
    }
    let mut db: StrataDb = strata_empty_db(dir)

    if fs_exists(db.snap_path) {
        let sraw: res[str, str] = fs_read(db.snap_path)
        match sraw {
            Ok(sbuf) => {
                let loaded: res[StrataDb, str] = load_snapshot_buf(db, sbuf)
                match loaded {
                    Ok(next_db) => { db = next_db }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(str_concat("snapshot read failed: ", e)),
        }
    }

    if fs_exists(db.wal_path) {
        let wraw: res[str, str] = fs_read(db.wal_path)
        match wraw {
            Ok(wbuf) => {
                let wlen: i64 = str_len(wbuf)
                let mut pos: i64 = 0
                let mut stop: bool = false
                while pos < wlen && !stop {
                    let dec: WalDecodeResult = wal_decode_frame(wbuf, pos)
                    if !dec.ok {
                        let next_nl: i64 = find_char(wbuf, "\n", pos)
                        if next_nl >= 0 && next_nl + 1 < wlen {
                            return Err("WAL integrity error: tampered mid-log frame")
                        }
                        db.torn_tail = true
                        db.wal_valid_len = pos
                        stop = true
                    } else {
                        let f: WalFrame = dec.frame
                        if f.seq != db.seq + 1 {
                            return Err("WAL integrity error: non-monotonic sequence")
                        }
                        if !ct_eq(f.prev_hex, db.last_leaf) {
                            return Err("WAL integrity error: broken BLAKE2b hash chain")
                        }
                        db = apply_frame_in_mem(db, f)
                        pos = f.end_pos
                        db.wal_valid_len = pos
                    }
                }
            }
            Err(e) => return Err(str_concat("WAL read failed: ", e)),
        }
    }

    return Ok(db)
}

pub fn repair_torn_tail_if_needed(db_in: StrataDb) -> res[StrataDb, str]
    uses [FS.Read, FS.Write]
{
    let mut db: StrataDb = db_in
    if !db.torn_tail {
        return Ok(db)
    }
    let wraw: res[str, str] = fs_read(db.wal_path)
    match wraw {
        Ok(wbuf) => {
            let clean: str = str_slice(wbuf, 0, db.wal_valid_len)
            let wr: res[i64, str] = fs_write_atomic(db.wal_path, clean)
            match wr {
                Ok(_) => {
                    db.torn_tail = false
                    return Ok(db)
                }
                Err(e) => return Err(str_concat("failed to repair torn WAL tail: ", e)),
            }
        }
        Err(e) => return Err(e),
    }
    return Ok(db)
}

pub fn append_op(
    db_in: StrataDb,
    op: str,
    tenant: str,
    key: str,
    value: str,
    ttl_ms: i64
) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    let mut db: StrataDb = db_in
    let mut t: str = str_trim(tenant)
    if str_len(t) == 0 { t = "default" }
    if !is_safe_ident(t) {
        return Err("invalid tenant identifier")
    }
    if str_len(key) == 0 {
        return Err("empty key")
    }

    let rep: res[StrataDb, str] = repair_torn_tail_if_needed(db)
    match rep {
        Ok(clean_db) => { db = clean_db }
        Err(e) => return Err(e),
    }

    let next_seq: i64 = db.seq + 1
    let now_ms: i64 = clock_now_ms()
    let encoded: str = wal_encode_frame(next_seq, now_ms, op, t, key, value, ttl_ms, db.last_leaf)
    let wr: res[i64, str] = fs_append(db.wal_path, encoded)
    match wr {
        Ok(_) => {}
        Err(e) => return Err(str_concat("WAL append failed: ", e)),
    }

    let dec: WalDecodeResult = wal_decode_frame(encoded, 0)
    if !dec.ok {
        return Err("internal codec error")
    }
    db = apply_frame_in_mem(db, dec.frame)
    db.wal_valid_len = db.wal_valid_len + str_len(encoded)
    return Ok(db)
}

// --- KV + TTL API -----------------------------------------------------------

pub fn strata_put(db: StrataDb, tenant: str, key: str, value: str, ttl_ms: i64) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    return append_op(db, "PUT", tenant, key, value, ttl_ms)
}

pub fn strata_del(db: StrataDb, tenant: str, key: str) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    return append_op(db, "DEL", tenant, key, "", 0)
}

pub fn strata_get(db: StrataDb, tenant: str, key: str) -> opt[str]
    uses [Clock]
{
    let full_key: str = strata_scoped_key(tenant, key)
    if !reflex_filter_should_probe_disk(db.key_filter, full_key) {
        return None
    }
    let exp_opt: opt[i64] = db.expiries.get(full_key)
    let exp_ms: i64 = exp_opt.unwrap_or(0)
    if exp_ms > 0 && clock_now_ms() >= exp_ms {
        return None
    }
    return db.entries.get(full_key)
}

pub fn strata_scan_paged_json(db: StrataDb, tenant: str, prefix: str, limit: i64, offset: i64) -> str
    uses [Clock]
{
    let scope_prefix: str = strata_scoped_key(tenant, prefix)
    let scope_base: str = strata_scoped_key(tenant, "")
    let base_len: i64 = str_len(scope_base)
    let now_ms: i64 = clock_now_ms()
    let total: i64 = db.keys_vec.len()
    let mut out: str = "["
    let mut seen: i64 = 0
    let mut emitted: i64 = 0
    let mut i: i64 = 0
    while i < total {
        if limit > 0 && emitted >= limit {
            i = total
        } else {
            let fk: str = db.keys_vec[i]
            if str_starts_with(fk, scope_prefix) {
                let exp_ms: i64 = db.expiries.get(fk).unwrap_or(0)
                if exp_ms == 0 || now_ms < exp_ms {
                    if seen >= offset {
                        let short_k: str = str_slice(fk, base_len, str_len(fk))
                        let val: str = db.entries.get(fk).unwrap_or("")
                        if emitted > 0 {
                            out = str_concat(out, ",")
                        }
                        let mut item: str = "{\"key\":"
                        item = str_concat(item, json_quote(short_k))
                        item = str_concat(item, ",\"value\":")
                        item = str_concat(item, json_quote(val))
                        item = str_concat(item, "}")
                        out = str_concat(out, item)
                        emitted = emitted + 1
                    }
                    seen = seen + 1
                }
            }
            i = i + 1
        }
    }
    return str_concat(out, "]")
}


// --- MVCC Time-Travel Queries -----------------------------------------------

pub fn strata_get_as_of(db: StrataDb, tenant: str, key: str, target_seq: i64) -> opt[str] {
    let full_key: str = strata_scoped_key(tenant, key)
    let n: i64 = nl_count(db.history_nl)
    let mut found: bool = false
    let mut latest_val: str = ""
    let mut i: i64 = 0
    while i < n {
        let line: str = nl_at(db.history_nl, i)
        let p1: i64 = find_char(line, "|", 0)
        if p1 > 0 {
            let seq: i64 = parse_i64(str_slice(line, 0, p1))
            if seq <= target_seq {
                let p2: i64 = find_char(line, "|", p1 + 1)
                let op: str = str_slice(line, p1 + 1, p2)
                let p3: i64 = find_char(line, "|", p2 + 1)
                let klen: i64 = parse_i64(str_slice(line, p2 + 1, p3))
                let fk: str = str_slice(line, p3 + 1, p3 + 1 + klen)
                if str_eq(fk, full_key) {
                    if str_eq(op, "PUT") {
                        let vlen_start: i64 = p3 + 1 + klen + 1
                        let p4: i64 = find_char(line, "|", vlen_start)
                        let vlen: i64 = parse_i64(str_slice(line, vlen_start, p4))
                        latest_val = str_slice(line, p4 + 1, p4 + 1 + vlen)
                        found = true
                    } else {
                        found = false
                        latest_val = ""
                    }
                }
            }
        }
        i = i + 1
    }
    if !found {
        return None
    }
    return Some(latest_val)
}

pub fn strata_history_json(db: StrataDb, tenant: str, key: str) -> str {
    let full_key: str = strata_scoped_key(tenant, key)
    let n: i64 = nl_count(db.history_nl)
    let mut out: str = "["
    let mut emitted: i64 = 0
    let mut i: i64 = 0
    while i < n {
        let line: str = nl_at(db.history_nl, i)
        let p1: i64 = find_char(line, "|", 0)
        if p1 > 0 {
            let seq: i64 = parse_i64(str_slice(line, 0, p1))
            let p2: i64 = find_char(line, "|", p1 + 1)
            let op: str = str_slice(line, p1 + 1, p2)
            let p3: i64 = find_char(line, "|", p2 + 1)
            let klen: i64 = parse_i64(str_slice(line, p2 + 1, p3))
            let fk: str = str_slice(line, p3 + 1, p3 + 1 + klen)
            if str_eq(fk, full_key) {
                let vlen_start: i64 = p3 + 1 + klen + 1
                let p4: i64 = find_char(line, "|", vlen_start)
                let vlen: i64 = parse_i64(str_slice(line, vlen_start, p4))
                let val: str = str_slice(line, p4 + 1, p4 + 1 + vlen)
                if emitted > 0 {
                    out = str_concat(out, ",")
                }
                let mut obj: str = "{\"seq\":"
                obj = str_concat(obj, i64_to_str(seq))
                obj = str_concat(obj, ",\"op\":")
                obj = str_concat(obj, json_quote(op))
                obj = str_concat(obj, ",\"value\":")
                obj = str_concat(obj, json_quote(val))
                obj = str_concat(obj, "}")
                out = str_concat(out, obj)
                emitted = emitted + 1
            }
        }
        i = i + 1
    }
    return str_concat(out, "]")
}

// --- JSON Document Tables & Secondary Indexes -------------------------------

pub fn table_row_key(table: str, id: str) -> str {
    return str_concat(str_concat("tbl:", table), str_concat(":", id))
}

pub fn strata_create_table(db: StrataDb, tenant: str, table: str) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    if !is_safe_ident(table) {
        return Err("invalid table name")
    }
    return append_op(db, "TBL", tenant, table, "{}", 0)
}

pub fn strata_create_index(db: StrataDb, tenant: str, table: str, field: str) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    if !is_safe_ident(table) || !is_safe_ident(field) {
        return Err("invalid table or field name")
    }
    let full_tbl: str = strata_scoped_key(tenant, table)
    if !nl_contains(db.tables_nl, full_tbl) {
        return Err(str_concat("table does not exist: ", table))
    }
    let spec: str = idx_spec_name(table, field)
    return append_op(db, "IDX", tenant, spec, "eq", 0)
}

pub fn strata_drop_index(db: StrataDb, tenant: str, table: str, field: str) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    let spec: str = idx_spec_name(table, field)
    return append_op(db, "IDROP", tenant, spec, "", 0)
}

pub fn strata_list_indexes_json(db: StrataDb, tenant: str) -> str {
    let scope_base: str = strata_scoped_key(tenant, "")
    let blen: i64 = str_len(scope_base)
    let total: i64 = nl_count(db.indexes_nl)
    let mut out: str = "["
    let mut emitted: i64 = 0
    let mut i: i64 = 0
    while i < total {
        let spec: str = nl_at(db.indexes_nl, i)
        if str_starts_with(spec, scope_base) {
            let short_spec: str = str_slice(spec, blen, str_len(spec))
            if emitted > 0 { out = str_concat(out, ",") }
            out = str_concat(out, json_quote(short_spec))
            emitted = emitted + 1
        }
        i = i + 1
    }
    return str_concat(out, "]")
}

pub fn strata_table_insert(db: StrataDb, tenant: str, table: str, id: str, json_doc: str) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    if !is_safe_ident(table) || !is_safe_ident(id) {
        return Err("invalid table or row id")
    }
    if !json_is_valid(json_doc) {
        return Err("row value must be valid JSON")
    }
    let full_tbl: str = strata_scoped_key(tenant, table)
    if !nl_contains(db.tables_nl, full_tbl) {
        return Err(str_concat("table does not exist: ", table))
    }
    return strata_put(db, tenant, table_row_key(table, id), json_doc, 0)
}

pub fn strata_table_delete(db: StrataDb, tenant: str, table: str, id: str) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    return strata_del(db, tenant, table_row_key(table, id))
}

pub fn doc_matches_where(doc: str, where_field: str, where_op: str, where_val: str) -> bool {
    if str_len(where_field) == 0 {
        return true
    }
    let f_str: str = json_get_str(doc, where_field).unwrap_or("__STRATA_MISS__")
    if !str_eq(f_str, "__STRATA_MISS__") {
        if str_eq(where_op, "=") { return str_eq(f_str, where_val) }
        if str_eq(where_op, "!=") { return !str_eq(f_str, where_val) }
        return false
    }
    let f_i64: i64 = json_get_i64(doc, where_field).unwrap_or(-9223372036854775807)
    if f_i64 == -9223372036854775807 {
        return false
    }
    let target: i64 = parse_i64(where_val)
    if str_eq(where_op, "=") { return f_i64 == target }
    if str_eq(where_op, "!=") { return f_i64 != target }
    if str_eq(where_op, ">") { return f_i64 > target }
    if str_eq(where_op, "<") { return f_i64 < target }
    if str_eq(where_op, ">=") { return f_i64 >= target }
    if str_eq(where_op, "<=") { return f_i64 <= target }
    return false
}

pub struct SelectOutcome {
    db: StrataDb,
    rows_json: str,
    used_index: bool,
    count: i64,
}

pub fn strata_table_select_op(
    db_in: StrataDb,
    tenant: str,
    table: str,
    where_field: str,
    where_op: str,
    where_val: str,
    limit: i64,
    offset: i64
) -> SelectOutcome
    uses [Clock]
{
    let mut db: StrataDb = db_in
    let now_ms: i64 = clock_now_ms()
    let mut out: str = "["
    let mut seen: i64 = 0
    let mut emitted: i64 = 0

    // Fast path: use O(1) secondary index when `WHERE field = val` matches an active index.
    let spec: str = strata_scoped_key(tenant, idx_spec_name(table, where_field))
    if str_len(where_field) > 0 && str_eq(where_op, "=") && db.index_set.has(spec) {
        let bk: str = idx_bucket_key(tenant, table, where_field, where_val)
        let bucket: str = db.sec_index.get(bk).unwrap_or("")
        let bn: i64 = nl_count(bucket)
        db.index_hits = db.index_hits + 1
        let mut bi: i64 = 0
        while bi < bn {
            if limit > 0 && emitted >= limit {
                bi = bn
            } else {
                let row_id: str = nl_at(bucket, bi)
                let fk: str = strata_scoped_key(tenant, table_row_key(table, row_id))
                let exp_ms: i64 = db.expiries.get(fk).unwrap_or(0)
                if exp_ms == 0 || now_ms < exp_ms {
                    let doc: str = db.entries.get(fk).unwrap_or("{}")
                    if seen >= offset {
                        if emitted > 0 { out = str_concat(out, ",") }
                        let mut item: str = "{\"id\":"
                        item = str_concat(item, json_quote(row_id))
                        item = str_concat(item, ",\"doc\":")
                        item = str_concat(item, doc)
                        item = str_concat(item, "}")
                        out = str_concat(out, item)
                        emitted = emitted + 1
                    }
                    seen = seen + 1
                }
                bi = bi + 1
            }
        }
        return SelectOutcome {
            db: db,
            rows_json: str_concat(out, "]"),
            used_index: true,
            count: seen,
        }
    }

    // Full table scan fallback (supports range comparisons `>`, `<`, `>=`, `<=`, `!=`).
    let row_prefix: str = str_concat(str_concat("tbl:", table), ":")
    let scope_prefix: str = strata_scoped_key(tenant, row_prefix)
    let prefix_len: i64 = str_len(scope_prefix)
    let total: i64 = db.keys_vec.len()
    let mut i: i64 = 0
    while i < total {
        let fk: str = db.keys_vec[i]
        if str_starts_with(fk, scope_prefix) {
            let exp_ms: i64 = db.expiries.get(fk).unwrap_or(0)
            if exp_ms == 0 || now_ms < exp_ms {
                let doc: str = db.entries.get(fk).unwrap_or("{}")
                if doc_matches_where(doc, where_field, where_op, where_val) {
                    if (limit <= 0 || emitted < limit) && seen >= offset {
                        let row_id: str = str_slice(fk, prefix_len, str_len(fk))
                        if emitted > 0 { out = str_concat(out, ",") }
                        let mut item: str = "{\"id\":"
                        item = str_concat(item, json_quote(row_id))
                        item = str_concat(item, ",\"doc\":")
                        item = str_concat(item, doc)
                        item = str_concat(item, "}")
                        out = str_concat(out, item)
                        emitted = emitted + 1
                    }
                    seen = seen + 1
                }
            }
        }
        i = i + 1
    }
    return SelectOutcome {
        db: db,
        rows_json: str_concat(out, "]"),
        used_index: false,
        count: seen,
    }
}


// --- Dense Vector Index (AI-Native) -----------------------------------------

pub fn strata_vec_put(
    db: StrataDb,
    tenant: str,
    id: str,
    vec_csv: str,
    meta_json: str
) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    if !is_safe_ident(id) {
        return Err("invalid vector id")
    }
    if csv_count(vec_csv) == 0 {
        return Err("empty vector")
    }
    let mut meta: str = str_trim(meta_json)
    if str_len(meta) == 0 {
        meta = "{}"
    }
    let packed: str = vec_pack_record(vec_csv, meta)
    return append_op(db, "VEC", tenant, id, packed, 0)
}

pub fn strata_vec_search_filtered_json(
    db: StrataDb,
    tenant: str,
    query_csv: str,
    top_k: i64,
    filter_field: str,
    filter_val: str
) -> str {
    let scope_base: str = strata_scoped_key(tenant, "")
    let base_len: i64 = str_len(scope_base)
    let total: i64 = db.vec_ids_vec.len()
    let mut scoped_ids: vec[str] = vec[str]()
    let mut scoped_vecs: map[str, str] = map[str, str]()
    let mut scoped_cache: map[str, vec[f64]] = map[str, vec[f64]]()
    let mut i: i64 = 0
    while i < total {
        let fk: str = db.vec_ids_vec[i]
        if str_starts_with(fk, scope_base) {
            let short_id: str = str_slice(fk, base_len, str_len(fk))
            scoped_ids.push(short_id)
            scoped_vecs.set(short_id, db.vectors.get(fk).unwrap_or(""))
            if db.vec_f64_cache.has(fk) {
                scoped_cache.set(short_id, db.vec_f64_cache.get(fk).unwrap_or(vec[f64]()))
            }
        }
        i = i + 1
    }
    return vec_search_top_k_cached_json(query_csv, scoped_ids, scoped_cache, scoped_vecs, top_k, filter_field, filter_val)
}

pub fn strata_vec_search_json(db: StrataDb, tenant: str, query_csv: str, top_k: i64) -> str {
    return strata_vec_search_filtered_json(db, tenant, query_csv, top_k, "", "")
}

// --- Compile-Time Linear ACID Transactions (Atomic Group-Commit) ------------

pub fn strata_tx_begin(tenant: str) -> TxLease {
    let mut t: str = str_trim(tenant)
    if str_len(t) == 0 { t = "default" }
    return TxLease { payload: str_concat("TX|", t) }
}

pub fn strata_tx_put(tx: TxLease, key: str, value: str, ttl_ms: i64) -> TxLease {
    let cur: str = tx.payload
    let mut line: str = "PUT|"
    line = str_concat(line, i64_to_str(str_len(key)))
    line = str_concat(line, "|")
    line = str_concat(line, key)
    line = str_concat(line, "|")
    line = str_concat(line, i64_to_str(str_len(value)))
    line = str_concat(line, "|")
    line = str_concat(line, value)
    line = str_concat(line, "|")
    line = str_concat(line, i64_to_str(ttl_ms))
    return TxLease { payload: nl_append(cur, line) }
}

pub fn strata_tx_del(tx: TxLease, key: str) -> TxLease {
    let cur: str = tx.payload
    let mut line: str = "DEL|"
    line = str_concat(line, i64_to_str(str_len(key)))
    line = str_concat(line, "|")
    line = str_concat(line, key)
    line = str_concat(line, "|0||0")
    return TxLease { payload: nl_append(cur, line) }
}

pub fn strata_tx_rollback(tx: TxLease) -> bool {
    let discarded: str = tx.payload
    return str_starts_with(discarded, "TX|")
}

// Encodes all operations in the transaction into ONE concatenated WAL buffer
// and flushes them in a single atomic `fs_append` call (single-fsync group commit).
pub fn strata_tx_commit(db_in: StrataDb, tx: TxLease) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    let mut db: StrataDb = db_in
    let raw: str = tx.payload
    let lines: i64 = nl_count(raw)
    if lines == 0 {
        return Err("empty transaction payload")
    }
    let hdr: str = nl_at(raw, 0)
    if !str_starts_with(hdr, "TX|") {
        return Err("invalid transaction header")
    }
    let tenant: str = str_slice(hdr, 3, str_len(hdr))
    if !is_safe_ident(tenant) {
        return Err("invalid tenant identifier")
    }
    if lines == 1 {
        return Ok(db)
    }

    let rep: res[StrataDb, str] = repair_torn_tail_if_needed(db)
    match rep {
        Ok(clean_db) => { db = clean_db }
        Err(e) => return Err(e),
    }

    let now_ms: i64 = clock_now_ms()
    let mut cur_seq: i64 = db.seq
    let mut cur_prev: str = db.last_leaf
    let mut batch_buf: str = ""
    let mut i: i64 = 1
    while i < lines {
        let line: str = nl_at(raw, i)
        let p_op: i64 = find_char(line, "|", 0)
        let op: str = str_slice(line, 0, p_op)
        let p_klen: i64 = find_char(line, "|", p_op + 1)
        let klen: i64 = parse_i64(str_slice(line, p_op + 1, p_klen))
        let k_start: i64 = p_klen + 1
        let k_end: i64 = k_start + klen
        let key: str = str_slice(line, k_start, k_end)
        let p_vlen: i64 = find_char(line, "|", k_end + 1)
        let vlen: i64 = parse_i64(str_slice(line, k_end + 1, p_vlen))
        let v_start: i64 = p_vlen + 1
        let v_end: i64 = v_start + vlen
        let val: str = str_slice(line, v_start, v_end)
        let ttl_ms: i64 = parse_i64(str_slice(line, v_end + 1, str_len(line)))

        cur_seq = cur_seq + 1
        let frame_str: str = wal_encode_frame(cur_seq, now_ms, op, tenant, key, val, ttl_ms, cur_prev)
        let dec: WalDecodeResult = wal_decode_frame(frame_str, 0)
        if !dec.ok {
            return Err("internal batch codec error")
        }
        cur_prev = dec.frame.leaf_hex
        batch_buf = str_concat(batch_buf, frame_str)
        i = i + 1
    }

    let wr: res[i64, str] = fs_append(db.wal_path, batch_buf)
    match wr {
        Ok(_) => {}
        Err(e) => return Err(str_concat("atomic batch WAL append failed: ", e)),
    }

    // Apply all verified frames in memory after durable write succeeds.
    let total_len: i64 = str_len(batch_buf)
    let mut pos: i64 = 0
    while pos < total_len {
        let dec: WalDecodeResult = wal_decode_frame(batch_buf, pos)
        if !dec.ok {
            return Err("internal batch replay error")
        }
        db = apply_frame_in_mem(db, dec.frame)
        pos = dec.frame.end_pos
    }
    db.wal_valid_len = db.wal_valid_len + total_len
    return Ok(db)
}

// --- Merkle Verification, Export & Atomic Compaction ------------------------

pub fn strata_merkle_root_of(db: StrataDb) -> str {
    if str_len(db.leaves_nl) == 0 {
        return db.base_root
    }
    return strata_merkle_root(db.leaves_nl)
}

pub fn strata_proof_for_seq(db: StrataDb, seq: i64) -> str {
    let idx: i64 = seq - db.base_seq - 1
    return strata_merkle_proof(db.leaves_nl, idx)
}

pub fn strata_export_json(db: StrataDb, tenant: str) -> str
    uses [Clock]
{
    let items: str = strata_scan_paged_json(db, tenant, "", 0, 0)
    let idxs: str = strata_list_indexes_json(db, tenant)
    let st: DbStats = strata_stats(db)
    let mut j: str = "{\"ok\":true,\"tenant\":"
    j = str_concat(j, json_quote(tenant))
    j = str_concat(j, ",\"seq\":")
    j = str_concat(j, i64_to_str(st.seq))
    j = str_concat(j, ",\"merkle_root\":")
    j = str_concat(j, json_quote(st.merkle_root))
    j = str_concat(j, ",\"indexes\":")
    j = str_concat(j, idxs)
    j = str_concat(j, ",\"entries\":")
    j = str_concat(j, items)
    j = str_concat(j, "}")
    return j
}

pub fn strata_verify_on_disk(db: StrataDb) -> VerifyResult
    uses [FS.Read]
{
    if !fs_exists(db.wal_path) {
        return VerifyResult {
            ok: true,
            checked_frames: 0,
            merkle_root: db.base_root,
            err: "",
        }
    }
    let wraw: res[str, str] = fs_read(db.wal_path)
    match wraw {
        Ok(wbuf) => {
            let wlen: i64 = str_len(wbuf)
            let mut pos: i64 = 0
            let mut expected_seq: i64 = db.base_seq + 1
            let mut prev: str = db.base_root
            let mut leaves: str = ""
            let mut checked: i64 = 0
            while pos < wlen {
                let dec: WalDecodeResult = wal_decode_frame(wbuf, pos)
                if !dec.ok {
                    return VerifyResult {
                        ok: false,
                        checked_frames: checked,
                        merkle_root: strata_zero_hash(),
                        err: "tampered or corrupted WAL frame detected",
                    }
                }
                let f: WalFrame = dec.frame
                if f.seq != expected_seq {
                    return VerifyResult {
                        ok: false,
                        checked_frames: checked,
                        merkle_root: strata_zero_hash(),
                        err: "sequence gap detected in WAL",
                    }
                }
                if !ct_eq(f.prev_hex, prev) {
                    return VerifyResult {
                        ok: false,
                        checked_frames: checked,
                        merkle_root: strata_zero_hash(),
                        err: "broken BLAKE2b hash chain in WAL",
                    }
                }
                prev = f.leaf_hex
                leaves = nl_append(leaves, f.leaf_hex)
                expected_seq = expected_seq + 1
                checked = checked + 1
                pos = f.end_pos
            }
            let root: str = strata_merkle_root(leaves)
            return VerifyResult {
                ok: true,
                checked_frames: checked,
                merkle_root: root,
                err: "",
            }
        }
        Err(e) => {
            return VerifyResult {
                ok: false,
                checked_frames: 0,
                merkle_root: strata_zero_hash(),
                err: e,
            }
        }
    }
    return VerifyResult { ok: false, checked_frames: 0, merkle_root: strata_zero_hash(), err: "unreachable" }
}

pub fn strata_compact(db_in: StrataDb) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    let mut db: StrataDb = db_in
    let now_ms: i64 = clock_now_ms()
    let root: str = strata_merkle_root_of(db)
    let mut body: str = ""
    let mut count: i64 = 0

    let kn: i64 = nl_count(db.keys_nl)
    let mut i: i64 = 0
    while i < kn {
        let fk: str = nl_at(db.keys_nl, i)
        let exp_ms: i64 = db.expiries.get(fk).unwrap_or(0)
        if exp_ms == 0 || now_ms < exp_ms {
            let val: str = db.entries.get(fk).unwrap_or("")
            body = str_concat(body, snap_encode_entry("KV", fk, val, exp_ms))
            count = count + 1
        }
        i = i + 1
    }

    let tn: i64 = nl_count(db.tables_nl)
    let mut ti: i64 = 0
    while ti < tn {
        let ft: str = nl_at(db.tables_nl, ti)
        body = str_concat(body, snap_encode_entry("TBL", ft, "{}", 0))
        count = count + 1
        ti = ti + 1
    }

    let idn: i64 = nl_count(db.indexes_nl)
    let mut ii: i64 = 0
    while ii < idn {
        let fi: str = nl_at(db.indexes_nl, ii)
        body = str_concat(body, snap_encode_entry("IDX", fi, "eq", 0))
        count = count + 1
        ii = ii + 1
    }

    let vn: i64 = nl_count(db.vec_ids_nl)
    let mut vi: i64 = 0
    while vi < vn {
        let fv: str = nl_at(db.vec_ids_nl, vi)
        let packed: str = db.vectors.get(fv).unwrap_or("")
        body = str_concat(body, snap_encode_entry("VEC", fv, packed, 0))
        count = count + 1
        vi = vi + 1
    }

    let full_snap: str = str_concat(snap_encode_header(db.seq, root, count), body)
    let wr_snap: res[i64, str] = fs_write_atomic(db.snap_path, full_snap)
    match wr_snap {
        Ok(_) => {}
        Err(e) => return Err(str_concat("snapshot atomic write failed: ", e)),
    }

    let wr_wal: res[i64, str] = fs_write_atomic(db.wal_path, "")
    match wr_wal {
        Ok(_) => {}
        Err(e) => return Err(str_concat("WAL atomic reset failed: ", e)),
    }

    db.base_seq = db.seq
    db.base_root = root
    db.last_leaf = root
    db.leaves_nl = ""
    db.torn_tail = false
    db.wal_valid_len = 0
    return Ok(db)
}

pub fn strata_stats(db: StrataDb) -> DbStats {
    return DbStats {
        seq: db.seq,
        live_keys: nl_count(db.keys_nl),
        wal_frames: nl_count(db.leaves_nl),
        tables_count: nl_count(db.tables_nl),
        indexes_count: nl_count(db.indexes_nl),
        index_hits: db.index_hits,
        vectors_count: nl_count(db.vec_ids_nl),
        merkle_root: strata_merkle_root_of(db),
        torn_tail_repaired: db.torn_tail,
    }
}


pub fn strata_batch_put_bench(db_in: StrataDb, tenant: str, count: i64) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    let mut db: StrataDb = db_in
    let rep: res[StrataDb, str] = repair_torn_tail_if_needed(db)
    match rep {
        Ok(clean_db) => { db = clean_db }
        Err(e) => return Err(e),
    }
    let now_ms: i64 = clock_now_ms()
    let mut cur_seq: i64 = db.seq
    let mut cur_prev: str = db.last_leaf
    let mut batch_buf: str = ""
    let mut i: i64 = 0
    while i < count {
        let k: str = str_concat("bench:k:", i64_to_str(i))
        let v: str = str_concat("{\"i\":", str_concat(i64_to_str(i), ",\"engine\":\"strata\"}"))
        cur_seq = cur_seq + 1
        let frame_str: str = wal_encode_frame(cur_seq, now_ms, "PUT", tenant, k, v, 0, cur_prev)
        let dec: WalDecodeResult = wal_decode_frame(frame_str, 0)
        if !dec.ok {
            return Err("internal batch codec error")
        }
        cur_prev = dec.frame.leaf_hex
        batch_buf = str_concat(batch_buf, frame_str)
        i = i + 1
    }
    let wr: res[i64, str] = fs_append(db.wal_path, batch_buf)
    match wr {
        Ok(_) => {}
        Err(e) => return Err(str_concat("atomic batch WAL append failed: ", e)),
    }
    let total_len: i64 = str_len(batch_buf)
    let mut pos: i64 = 0
    while pos < total_len {
        let dec: WalDecodeResult = wal_decode_frame(batch_buf, pos)
        if !dec.ok {
            return Err("internal batch replay error")
        }
        db = apply_frame_in_mem(db, dec.frame)
        pos = dec.frame.end_pos
    }
    db.wal_valid_len = db.wal_valid_len + total_len
    return Ok(db)
}

// ============================================================================
// Phase 3: Incremental WAL Replication, Verified Apply, TTL GC & Backup Import
// ============================================================================

pub struct GcResult {
    db: StrataDb,
    evicted: i64,
    err: str,
}

pub struct ApplyWalResult {
    ok: bool,
    db: StrataDb,
    applied: i64,
    err: str,
}

pub struct ImportResult {
    ok: bool,
    db: StrataDb,
    imported: i64,
    err: str,
}

pub fn strata_export_seal(tenant: str, seq: i64, merkle_root: str, items_json: str) -> str {
    let mut payload: str = "STR1EXP|"
    payload = str_concat(payload, tenant)
    payload = str_concat(payload, "|")
    payload = str_concat(payload, i64_to_str(seq))
    payload = str_concat(payload, "|")
    payload = str_concat(payload, merkle_root)
    payload = str_concat(payload, "|")
    payload = str_concat(payload, items_json)
    return strata_blake2b_hex(payload)
}

pub fn strata_replicate_since_json(db: StrataDb, since_seq: i64) -> str
    uses [FS.Read]
{
    let mut out_raw: str = ""
    let mut count: i64 = 0
    let mut last_seq: i64 = db.base_seq
    if fs_exists(db.wal_path) {
        let wraw: res[str, str] = fs_read(db.wal_path)
        match wraw {
            Ok(wbuf) => {
                let wlen: i64 = str_len(wbuf)
                let mut pos: i64 = 0
                let mut ok_loop: bool = true
                while pos < wlen && ok_loop {
                    let dec: WalDecodeResult = wal_decode_frame(wbuf, pos)
                    if !dec.ok {
                        ok_loop = false
                    } else {
                        let f: WalFrame = dec.frame
                        if f.seq > since_seq {
                            let chunk: str = str_slice(wbuf, pos, f.end_pos)
                            out_raw = str_concat(out_raw, chunk)
                            count = count + 1
                        }
                        last_seq = f.seq
                        pos = f.end_pos
                    }
                }
            }
            Err(_) => {}
        }
    }
    let root: str = strata_merkle_root_of(db)
    let mut j: str = "{\"ok\":true,\"since_seq\":"
    j = str_concat(j, i64_to_str(since_seq))
    j = str_concat(j, ",\"next_seq\":")
    j = str_concat(j, i64_to_str(last_seq))
    j = str_concat(j, ",\"frame_count\":")
    j = str_concat(j, i64_to_str(count))
    j = str_concat(j, ",\"merkle_root\":")
    j = str_concat(j, json_quote(root))
    j = str_concat(j, ",\"frames_raw\":")
    j = str_concat(j, json_quote(out_raw))
    j = str_concat(j, "}")
    return j
}

pub fn strata_replicate_raw_since(db: StrataDb, since_seq: i64) -> str
    uses [FS.Read]
{
    let mut out_raw: str = ""
    if fs_exists(db.wal_path) {
        let wraw: res[str, str] = fs_read(db.wal_path)
        match wraw {
            Ok(wbuf) => {
                let wlen: i64 = str_len(wbuf)
                let mut pos: i64 = 0
                let mut ok_loop: bool = true
                while pos < wlen && ok_loop {
                    let dec: WalDecodeResult = wal_decode_frame(wbuf, pos)
                    if !dec.ok {
                        ok_loop = false
                    } else {
                        let f: WalFrame = dec.frame
                        if f.seq > since_seq {
                            out_raw = str_concat(out_raw, str_slice(wbuf, pos, f.end_pos))
                        }
                        pos = f.end_pos
                    }
                }
            }
            Err(_) => {}
        }
    }
    return out_raw
}

// Verifies every incoming replication frame's BLAKE2b-256 leaf digest, monotonic
// sequence, and prev_hex chain BEFORE appending atomically to disk.
pub fn strata_apply_wal_chunk(db_in: StrataDb, wal_chunk: str) -> ApplyWalResult
    uses [FS.Read, FS.Write]
{
    let mut db: StrataDb = db_in
    let clen: i64 = str_len(wal_chunk)
    if clen == 0 {
        return ApplyWalResult { ok: true, db: db, applied: 0, err: "" }
    }

    let rep: res[StrataDb, str] = repair_torn_tail_if_needed(db)
    match rep {
        Ok(clean_db) => { db = clean_db }
        Err(e) => return ApplyWalResult { ok: false, db: db, applied: 0, err: e },
    }

    let mut pos: i64 = 0
    let mut cur_seq: i64 = db.seq
    let mut cur_prev: str = db.last_leaf
    let mut verified_count: i64 = 0
    while pos < clen {
        let dec: WalDecodeResult = wal_decode_frame(wal_chunk, pos)
        if !dec.ok {
            return ApplyWalResult { ok: false, db: db, applied: 0, err: "invalid or tampered replication frame" }
        }
        let f: WalFrame = dec.frame
        if f.seq != cur_seq + 1 {
            return ApplyWalResult { ok: false, db: db, applied: 0, err: "replication sequence mismatch" }
        }
        if !ct_eq(f.prev_hex, cur_prev) {
            return ApplyWalResult { ok: false, db: db, applied: 0, err: "replication hash-chain mismatch" }
        }
        cur_seq = f.seq
        cur_prev = f.leaf_hex
        verified_count = verified_count + 1
        pos = f.end_pos
    }

    let wr: res[i64, str] = fs_append(db.wal_path, wal_chunk)
    match wr {
        Ok(_) => {}
        Err(e) => return ApplyWalResult { ok: false, db: db, applied: 0, err: str_concat("WAL append failed: ", e) },
    }

    let mut ap_pos: i64 = 0
    while ap_pos < clen {
        let dec: WalDecodeResult = wal_decode_frame(wal_chunk, ap_pos)
        if dec.ok {
            db = apply_frame_in_mem(db, dec.frame)
            ap_pos = dec.frame.end_pos
        } else {
            ap_pos = clen
        }
    }
    db.wal_valid_len = db.wal_valid_len + clen
    return ApplyWalResult { ok: true, db: db, applied: verified_count, err: "" }
}

// Actively sweeps expired TTL keys and writes durable DEL tombstones in ONE fsync.
pub fn strata_gc_ttl(db_in: StrataDb) -> GcResult
    uses [FS.Read, FS.Write, Clock]
{
    let mut db: StrataDb = db_in
    let now_ms: i64 = clock_now_ms()
    let total: i64 = nl_count(db.keys_nl)
    let mut cur_seq: i64 = db.seq
    let mut cur_prev: str = db.last_leaf
    let mut batch_buf: str = ""
    let mut evicted: i64 = 0
    let mut i: i64 = 0
    while i < total {
        let fk: str = nl_at(db.keys_nl, i)
        let exp_ms: i64 = db.expiries.get(fk).unwrap_or(0)
        if exp_ms > 0 && now_ms >= exp_ms {
            let tenant: str = split_tenant_from_full_key(fk)
            let local_key: str = split_local_from_full_key(fk)
            cur_seq = cur_seq + 1
            let frame_str: str = wal_encode_frame(cur_seq, now_ms, "DEL", tenant, local_key, "", 0, cur_prev)
            let dec: WalDecodeResult = wal_decode_frame(frame_str, 0)
            if dec.ok {
                cur_prev = dec.frame.leaf_hex
                batch_buf = str_concat(batch_buf, frame_str)
                evicted = evicted + 1
            }
        }
        i = i + 1
    }
    if evicted == 0 {
        return GcResult { db: db, evicted: 0, err: "" }
    }
    let wr: res[i64, str] = fs_append(db.wal_path, batch_buf)
    match wr {
        Ok(_) => {}
        Err(e) => return GcResult { db: db, evicted: 0, err: str_concat("GC WAL append failed: ", e) },
    }
    let blen: i64 = str_len(batch_buf)
    let mut pos: i64 = 0
    while pos < blen {
        let dec: WalDecodeResult = wal_decode_frame(batch_buf, pos)
        if dec.ok {
            db = apply_frame_in_mem(db, dec.frame)
            pos = dec.frame.end_pos
        } else {
            pos = blen
        }
    }
    db.wal_valid_len = db.wal_valid_len + blen
    return GcResult { db: db, evicted: evicted, err: "" }
}

// Restores KV entries from a JSON backup produced by `EXPORT` in a single atomic batch WAL write.
pub fn strata_import_json(db_in: StrataDb, tenant_override: str, bundle_json: str) -> ImportResult
    uses [FS.Read, FS.Write, Clock]
{
    let mut db: StrataDb = db_in
    if !json_is_valid(bundle_json) {
        return ImportResult { ok: false, db: db, imported: 0, err: "invalid JSON backup bundle" }
    }
    let tenant: str = str_trim(tenant_override)
    let mut target_tenant: str = tenant
    if str_len(target_tenant) == 0 {
        target_tenant = json_get_str(bundle_json, "tenant").unwrap_or("default")
    }
    let entries_raw: str = json_get(bundle_json, "entries").unwrap_or("[]")
    let n: i64 = json_array_len(entries_raw).unwrap_or(0)
    if n <= 0 {
        return ImportResult { ok: true, db: db, imported: 0, err: "" }
    }
    let rep: res[StrataDb, str] = repair_torn_tail_if_needed(db)
    match rep {
        Ok(clean_db) => { db = clean_db }
        Err(e) => return ImportResult { ok: false, db: db, imported: 0, err: e },
    }
    let now_ms: i64 = clock_now_ms()
    let mut cur_seq: i64 = db.seq
    let mut cur_prev: str = db.last_leaf
    let mut batch_buf: str = ""
    let mut imported: i64 = 0
    let mut i: i64 = 0
    while i < n {
        let item_json: str = json_array_at(entries_raw, i).unwrap_or("")
        if str_len(item_json) > 0 {
            let k: str = json_get_str(item_json, "key").unwrap_or("")
            let v: str = json_get_str(item_json, "value").unwrap_or("")
            if str_len(k) > 0 {
                cur_seq = cur_seq + 1
                let frame_str: str = wal_encode_frame(cur_seq, now_ms, "PUT", target_tenant, k, v, 0, cur_prev)
                let dec: WalDecodeResult = wal_decode_frame(frame_str, 0)
                if dec.ok {
                    cur_prev = dec.frame.leaf_hex
                    batch_buf = str_concat(batch_buf, frame_str)
                    imported = imported + 1
                }
            }
        }
        i = i + 1
    }
    if imported == 0 {
        return ImportResult { ok: true, db: db, imported: 0, err: "" }
    }
    let wr: res[i64, str] = fs_append(db.wal_path, batch_buf)
    match wr {
        Ok(_) => {}
        Err(e) => return ImportResult { ok: false, db: db, imported: 0, err: str_concat("import WAL append failed: ", e) },
    }
    let blen: i64 = str_len(batch_buf)
    let mut pos: i64 = 0
    while pos < blen {
        let dec: WalDecodeResult = wal_decode_frame(batch_buf, pos)
        if dec.ok {
            db = apply_frame_in_mem(db, dec.frame)
            pos = dec.frame.end_pos
        } else {
            pos = blen
        }
    }
    db.wal_valid_len = db.wal_valid_len + blen
    return ImportResult { ok: true, db: db, imported: imported, err: "" }
}

// ============================================================================
// Phase 4: Keyed BLAKE2b-256 & XChaCha20-Poly1305 AEAD Encryption-at-Rest
// ============================================================================

// Encrypts `plaintext` with XChaCha20-Poly1305 + Keyed BLAKE2b-256 MAC bound to
// (tenant, key, seq) BEFORE writing to WAL/snapshot. On-disk storage sees only `ENC1|...`.
pub fn strata_put_encrypted(
    db: StrataDb,
    key: secret[bytes[32]],
    tenant: str,
    entry_key: str,
    plaintext: str,
    ttl_ms: i64
) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    let next_seq: i64 = db.seq + 1
    let envelope: str = strata_aead_seal(key, next_seq, tenant, entry_key, db.dir, plaintext)
    return strata_put(db, tenant, entry_key, envelope, ttl_ms)
}

// Reads and decrypts an entry, verifying Keyed BLAKE2b-256 MAC in constant time first.
pub fn strata_get_decrypted(
    db: StrataDb,
    key: secret[bytes[32]],
    tenant: str,
    entry_key: str
) -> res[opt[str], str]
    uses [Clock]
{
    let raw_opt: opt[str] = strata_get(db, tenant, entry_key)
    match raw_opt {
        None => return Ok(None),
        Some(stored) => {
            let dec: res[str, str] = strata_aead_open(key, tenant, entry_key, stored)
            match dec {
                Ok(pt) => return Ok(Some(pt)),
                Err(e) => return Err(e),
            }
        }
    }
    return Ok(None)
}

// Computes a Keyed BLAKE2b-256 authentication tag over the active Merkle root + seq.
pub fn strata_keyed_root_tag(db: StrataDb, key: secret[bytes[32]]) -> str {
    let mat: str = str_concat(str_concat("STR1ROOT|", i64_to_str(db.seq)), str_concat("|", strata_merkle_root_of(db)))
    return strata_keyed_blake2b_tag(key, mat)
}

pub fn strata_table_exists(db: StrataDb, tenant: str, table: str) -> bool {
    return db.table_set.has(strata_scoped_key(tenant, table))
}

pub fn strata_drop_table(db: StrataDb, tenant: str, table: str) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    if !is_safe_ident(table) {
        return Err("invalid table name")
    }
    let full_tbl: str = strata_scoped_key(tenant, table)
    if !db.table_set.has(full_tbl) {
        return Err(str_concat("table does not exist: ", table))
    }
    return append_op(db, "TDROP", tenant, table, "", 0)
}

pub fn strata_update_doc(db: StrataDb, tenant: str, table: str, id: str, new_doc_json: str) -> res[StrataDb, str]
    uses [FS.Read, FS.Write, Clock]
{
    if !is_safe_ident(table) || !is_safe_ident(id) {
        return Err("invalid table or row id")
    }
    if !json_is_valid(new_doc_json) {
        return Err("updated row value must be valid JSON")
    }
    if !db.table_set.has(strata_scoped_key(tenant, table)) {
        return Err(str_concat("table does not exist: ", table))
    }
    return strata_put(db, tenant, table_row_key(table, id), new_doc_json, 0)
}

pub fn strata_table_matching_ids(
    db: StrataDb,
    tenant: str,
    table: str,
    where_field: str,
    where_op: str,
    where_val: str
) -> vec[str]
    uses [Clock]
{
    let mut ids: vec[str] = vec[str]()
    let now_ms: i64 = clock_now_ms()
    if str_len(where_field) > 0 && str_eq(where_op, "=") && (str_eq(where_field, "id") || str_eq(where_field, "ID")) {
        let rk: str = table_row_key(table, where_val)
        let got: opt[str] = strata_get(db, tenant, rk)
        match got {
            Some(_doc) => {
                ids.push(where_val)
            }
            None => {}
        }
        return ids
    }
    let row_prefix: str = strata_scoped_key(tenant, str_concat(str_concat("tbl:", table), ":"))
    let plen: i64 = str_len(row_prefix)
    let total: i64 = db.keys_vec.len()
    let mut i: i64 = 0
    while i < total {
        let fk: str = db.keys_vec[i]
        if str_starts_with(fk, row_prefix) {
            let exp_ms: i64 = db.expiries.get(fk).unwrap_or(0)
            if exp_ms == 0 || now_ms < exp_ms {
                let doc: str = db.entries.get(fk).unwrap_or("")
                if doc_matches_where(doc, where_field, where_op, where_val) {
                    ids.push(str_slice(fk, plen, str_len(fk)))
                }
            }
        }
        i = i + 1
    }
    return ids
}
