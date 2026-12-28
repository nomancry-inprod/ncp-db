mod engine

import types
import merkle
import wal_codec
import vector

// Strata Core Storage Engine:
//   - Crash-safe append-only WAL (wal.strata) + BLAKE2b-256 Merkle chain
//   - Atomic snapshot compaction (snapshot.strata via fs_write_atomic)
//   - MVCC time-travel queries (AS OF <seq> + full key history)
//   - Multi-model: KV + TTL, JSON Tables, Dense Vector Cosine Search
//   - Compile-time linear ACID transactions via `linear struct TxLease`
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
    let mut empty_entries: map[str, str] = map[str, str]()
    let mut empty_expiries: map[str, i64] = map[str, i64]()
    let mut empty_vectors: map[str, str] = map[str, str]()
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
        torn_tail: false,
        wal_valid_len: 0,
        next_tx_id: 1,
    }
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

pub fn apply_frame_in_mem(db_in: StrataDb, frame: WalFrame) -> StrataDb {
    let mut db: StrataDb = db_in
    let full_key: str = strata_scoped_key(frame.tenant, frame.key)
    if str_eq(frame.op, "PUT") {
        let mut m: map[str, str] = db.entries
        m.set(full_key, frame.value)
        db.entries = m
        db.keys_nl = nl_add_unique(db.keys_nl, full_key)
        let mut ex: map[str, i64] = db.expiries
        if frame.ttl_ms > 0 {
            ex.set(full_key, frame.ts_ms + frame.ttl_ms)
        } else {
            ex.set(full_key, 0)
        }
        db.expiries = ex
        db.history_nl = nl_append(db.history_nl, history_encode(frame.seq, "PUT", full_key, frame.value))
    }
    if str_eq(frame.op, "DEL") {
        let mut m: map[str, str] = db.entries
        let _rm: opt[str] = m.remove(full_key)
        db.entries = m
        db.keys_nl = nl_remove(db.keys_nl, full_key)
        let mut ex: map[str, i64] = db.expiries
        let _rm_ex: opt[i64] = ex.remove(full_key)
        db.expiries = ex
        db.history_nl = nl_append(db.history_nl, history_encode(frame.seq, "DEL", full_key, ""))
    }
    if str_eq(frame.op, "TBL") {
        db.tables_nl = nl_add_unique(db.tables_nl, full_key)
    }
    if str_eq(frame.op, "VEC") {
        let mut vm: map[str, str] = db.vectors
        vm.set(full_key, frame.value)
        db.vectors = vm
        db.vec_ids_nl = nl_add_unique(db.vec_ids_nl, full_key)
    }
    if str_eq(frame.op, "VDEL") {
        let mut vm: map[str, str] = db.vectors
        let _rm: opt[str] = vm.remove(full_key)
        db.vectors = vm
        db.vec_ids_nl = nl_remove(db.vec_ids_nl, full_key)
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
            let mut m: map[str, str] = db.entries
            m.set(key, val)
            db.entries = m
            db.keys_nl = nl_add_unique(db.keys_nl, key)
            let mut ex: map[str, i64] = db.expiries
            ex.set(key, exp_ms)
            db.expiries = ex
            db.history_nl = nl_append(db.history_nl, history_encode(snap_seq, "PUT", key, val))
        }
        if str_eq(kind, "TBL") {
            db.tables_nl = nl_add_unique(db.tables_nl, key)
        }
        if str_eq(kind, "VEC") {
            let mut vm: map[str, str] = db.vectors
            vm.set(key, val)
            db.vectors = vm
            db.vec_ids_nl = nl_add_unique(db.vec_ids_nl, key)
        }
        pos = p_nl + 1
    }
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
                        // Trailing partial/torn write at EOF -> mark for repair.
                        // Corruption followed by another valid frame header is a hard error.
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
    let exp_opt: opt[i64] = db.expiries.get(full_key)
    let exp_ms: i64 = exp_opt.unwrap_or(0)
    if exp_ms > 0 && clock_now_ms() >= exp_ms {
        return None
    }
    return db.entries.get(full_key)
}

pub fn strata_scan_json(db: StrataDb, tenant: str, prefix: str, limit: i64) -> str
    uses [Clock]
{
    let scope_prefix: str = strata_scoped_key(tenant, prefix)
    let scope_base: str = strata_scoped_key(tenant, "")
    let base_len: i64 = str_len(scope_base)
    let now_ms: i64 = clock_now_ms()
    let total: i64 = nl_count(db.keys_nl)
    let mut out: str = "["
    let mut emitted: i64 = 0
    let mut i: i64 = 0
    while i < total {
        if limit > 0 && emitted >= limit {
            i = total
        } else {
            let fk: str = nl_at(db.keys_nl, i)
            if str_starts_with(fk, scope_prefix) {
                let exp_ms: i64 = db.expiries.get(fk).unwrap_or(0)
                if exp_ms == 0 || now_ms < exp_ms {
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

// --- JSON Document Tables ---------------------------------------------------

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

pub fn strata_table_select_json(
    db: StrataDb,
    tenant: str,
    table: str,
    where_field: str,
    where_val: str,
    limit: i64
) -> str
    uses [Clock]
{
    let row_prefix: str = str_concat(str_concat("tbl:", table), ":")
    let scope_prefix: str = strata_scoped_key(tenant, row_prefix)
    let prefix_len: i64 = str_len(scope_prefix)
    let now_ms: i64 = clock_now_ms()
    let total: i64 = nl_count(db.keys_nl)
    let has_where: bool = str_len(where_field) > 0
    let mut out: str = "["
    let mut emitted: i64 = 0
    let mut i: i64 = 0
    while i < total {
        if limit > 0 && emitted >= limit {
            i = total
        } else {
            let fk: str = nl_at(db.keys_nl, i)
            if str_starts_with(fk, scope_prefix) {
                let exp_ms: i64 = db.expiries.get(fk).unwrap_or(0)
                if exp_ms == 0 || now_ms < exp_ms {
                    let row_id: str = str_slice(fk, prefix_len, str_len(fk))
                    let doc: str = db.entries.get(fk).unwrap_or("{}")
                    let mut matched: bool = true
                    if has_where {
                        let f_str: str = json_get_str(doc, where_field).unwrap_or("__STRATA_MISS__")
                        if str_eq(f_str, "__STRATA_MISS__") {
                            let f_i64: i64 = json_get_i64(doc, where_field).unwrap_or(-9223372036854775807)
                            if !str_eq(i64_to_str(f_i64), where_val) {
                                matched = false
                            }
                        } else {
                            if !str_eq(f_str, where_val) {
                                matched = false
                            }
                        }
                    }
                    if matched {
                        if emitted > 0 {
                            out = str_concat(out, ",")
                        }
                        let mut item: str = "{\"id\":"
                        item = str_concat(item, json_quote(row_id))
                        item = str_concat(item, ",\"doc\":")
                        item = str_concat(item, doc)
                        item = str_concat(item, "}")
                        out = str_concat(out, item)
                        emitted = emitted + 1
                    }
                }
            }
            i = i + 1
        }
    }
    return str_concat(out, "]")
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

pub fn strata_vec_search_json(db: StrataDb, tenant: str, query_csv: str, top_k: i64) -> str {
    let scope_base: str = strata_scoped_key(tenant, "")
    let base_len: i64 = str_len(scope_base)
    let total: i64 = nl_count(db.vec_ids_nl)
    let mut scoped_ids: str = ""
    let mut scoped_vecs: map[str, str] = map[str, str]()
    let mut i: i64 = 0
    while i < total {
        let fk: str = nl_at(db.vec_ids_nl, i)
        if str_starts_with(fk, scope_base) {
            let short_id: str = str_slice(fk, base_len, str_len(fk))
            scoped_ids = nl_append(scoped_ids, short_id)
            scoped_vecs.set(short_id, db.vectors.get(fk).unwrap_or(""))
        }
        i = i + 1
    }
    return vec_search_top_k_json(query_csv, scoped_ids, scoped_vecs, top_k)
}

// --- Compile-Time Linear ACID Transactions (`linear struct TxLease`) --------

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

        let step: res[StrataDb, str] = append_op(db, op, tenant, key, val, ttl_ms)
        match step {
            Ok(next_db) => { db = next_db }
            Err(e) => return Err(e),
        }
        i = i + 1
    }
    return Ok(db)
}

// --- Merkle Verification & Atomic Compaction --------------------------------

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
        vectors_count: nl_count(db.vec_ids_nl),
        merkle_root: strata_merkle_root_of(db),
        torn_tail_repaired: db.torn_tail,
    }
}
