mod nql

import types
import merkle
import engine

// StrataQL (Phase 2) — Multi-model query language for Strata.
//
// Supported commands:
//   PUT <key> <value>
//   PUTEX <key> <ttl_ms> <value>
//   GET <key>
//   DEL <key>
//   SCAN [prefix] [LIMIT <n>] [OFFSET <m>]
//   CREATE TABLE <name>
//   CREATE INDEX <table> <field>
//   DROP INDEX <table> <field>
//   INDEXES
//   INSERT INTO <table> ID <id> VALUE <json>
//   SELECT FROM <table> [WHERE <field> (=|!=|>=|<=|>|<) <val>] [LIMIT <n>] [OFFSET <m>]
//   COUNT FROM <table> [WHERE <field> (=|!=|>=|<=|>|<) <val>]
//   DELETE FROM <table> ID <id>
//   VEC PUT <id> <v1,v2,...> [META <json>]
//   VEC SEARCH <v1,v2,...> TOP <k>
//   AS OF <seq> GET <key>
//   HISTORY <key>
//   EXPORT
//   VERIFY
//   PROOF <seq>
//   COMPACT
//   STATS

pub struct NqlExecResult {
    db: StrataDb,
    res: QueryResult,
}

pub struct ParsedWhere {
    field: str,
    op: str,
    val: str,
    limit: i64,
    offset: i64,
}

pub fn q_ok(db: StrataDb, body_json: str) -> NqlExecResult {
    return NqlExecResult {
        db: db,
        res: QueryResult { ok: true, status: 200, body_json: body_json, err: "" },
    }
}

pub fn q_err(db: StrataDb, status: i64, msg: str) -> NqlExecResult {
    let body: str = str_concat(str_concat("{\"ok\":false,\"error\":", json_quote(msg)), "}")
    return NqlExecResult {
        db: db,
        res: QueryResult { ok: false, status: status, body_json: body, err: msg },
    }
}

pub fn next_space(s: str, start: i64) -> i64 {
    return find_char(s, " ", start)
}

pub fn parse_limit_offset(tail: str, default_lim: i64) -> ParsedWhere {
    let mut lim: i64 = default_lim
    let mut off: i64 = 0
    let mut cur: str = str_trim(tail)
    let mut guard: i64 = 0
    while str_len(cur) > 0 && guard < 4 {
        if str_starts_with(cur, "LIMIT ") {
            let r: str = str_trim(str_slice(cur, 6, str_len(cur)))
            let sp: i64 = next_space(r, 0)
            if sp >= 0 {
                lim = parse_i64(str_slice(r, 0, sp))
                cur = str_trim(str_slice(r, sp + 1, str_len(r)))
            } else {
                lim = parse_i64(r)
                cur = ""
            }
        } else {
            if str_starts_with(cur, "OFFSET ") {
                let r: str = str_trim(str_slice(cur, 7, str_len(cur)))
                let sp: i64 = next_space(r, 0)
                if sp >= 0 {
                    off = parse_i64(str_slice(r, 0, sp))
                    cur = str_trim(str_slice(r, sp + 1, str_len(r)))
                } else {
                    off = parse_i64(r)
                    cur = ""
                }
            } else {
                cur = ""
            }
        }
        guard = guard + 1
    }
    return ParsedWhere { field: "", op: "=", val: "", limit: lim, offset: off }
}

pub fn parse_select_clause(clause: str) -> ParsedWhere {
    let c: str = str_trim(clause)
    if str_len(c) == 0 {
        return ParsedWhere { field: "", op: "=", val: "", limit: 100, offset: 0 }
    }
    if !str_starts_with(c, "WHERE ") {
        return parse_limit_offset(c, 100)
    }
    let w: str = str_trim(str_slice(c, 6, str_len(c)))
    let sp1: i64 = next_space(w, 0)
    if sp1 < 0 {
        return ParsedWhere { field: "", op: "=", val: "", limit: 100, offset: 0 }
    }
    let field: str = str_slice(w, 0, sp1)
    let r1: str = str_trim(str_slice(w, sp1 + 1, str_len(w)))
    let sp2: i64 = next_space(r1, 0)
    if sp2 < 0 {
        return ParsedWhere { field: "", op: "=", val: "", limit: 100, offset: 0 }
    }
    let op: str = str_slice(r1, 0, sp2)
    let r2: str = str_trim(str_slice(r1, sp2 + 1, str_len(r1)))
    let sp3: i64 = next_space(r2, 0)
    let mut val: str = r2
    let mut tail: str = ""
    if sp3 >= 0 {
        val = str_slice(r2, 0, sp3)
        tail = str_trim(str_slice(r2, sp3 + 1, str_len(r2)))
    }
    let lo: ParsedWhere = parse_limit_offset(tail, 100)
    return ParsedWhere { field: field, op: op, val: val, limit: lo.limit, offset: lo.offset }
}

pub fn strata_exec_nql(db: StrataDb, tenant: str, query_raw: str) -> NqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let q: str = str_trim(query_raw)
    if str_len(q) == 0 {
        return q_err(db, 400, "empty query")
    }

    if str_eq(q, "STATS") {
        let st: DbStats = strata_stats(db)
        let mut j: str = "{\"ok\":true,\"seq\":"
        j = str_concat(j, i64_to_str(st.seq))
        j = str_concat(j, ",\"live_keys\":")
        j = str_concat(j, i64_to_str(st.live_keys))
        j = str_concat(j, ",\"wal_frames\":")
        j = str_concat(j, i64_to_str(st.wal_frames))
        j = str_concat(j, ",\"tables\":")
        j = str_concat(j, i64_to_str(st.tables_count))
        j = str_concat(j, ",\"indexes\":")
        j = str_concat(j, i64_to_str(st.indexes_count))
        j = str_concat(j, ",\"index_hits\":")
        j = str_concat(j, i64_to_str(st.index_hits))
        j = str_concat(j, ",\"vectors\":")
        j = str_concat(j, i64_to_str(st.vectors_count))
        j = str_concat(j, ",\"merkle_root\":")
        j = str_concat(j, json_quote(st.merkle_root))
        j = str_concat(j, "}")
        return q_ok(db, j)
    }

    if str_eq(q, "INDEXES") {
        let arr: str = strata_list_indexes_json(db, tenant)
        return q_ok(db, str_concat(str_concat("{\"ok\":true,\"indexes\":", arr), "}"))
    }

    if str_eq(q, "GC TTL") {
        let g: GcResult = strata_gc_ttl(db)
        if str_len(g.err) > 0 {
            return q_err(g.db, 500, g.err)
        }
        let j: str = str_concat(
            str_concat("{\"ok\":true,\"evicted\":", i64_to_str(g.evicted)),
            str_concat(",\"seq\":", str_concat(i64_to_str(g.db.seq), "}"))
        )
        return q_ok(g.db, j)
    }

    if str_starts_with(q, "REPLICATE FROM ") {
        let since_seq: i64 = parse_i64(str_trim(str_slice(q, 15, str_len(q))))
        let body: str = strata_replicate_since_json(db, since_seq)
        return q_ok(db, body)
    }

    if str_starts_with(q, "IMPORT ") {
        let bundle: str = str_trim(str_slice(q, 7, str_len(q)))
        let imp: ImportResult = strata_import_json(db, tenant, bundle)
        if !imp.ok {
            return q_err(imp.db, 400, imp.err)
        }
        let j: str = str_concat(
            str_concat("{\"ok\":true,\"imported\":", i64_to_str(imp.imported)),
            str_concat(",\"seq\":", str_concat(i64_to_str(imp.db.seq), "}"))
        )
        return q_ok(imp.db, j)
    }

    if str_eq(q, "EXPORT") {
        let body: str = strata_export_json(db, tenant)
        return q_ok(db, body)
    }

    if str_eq(q, "VERIFY") {
        let vr: VerifyResult = strata_verify_on_disk(db)
        let mut j: str = "{\"ok\":"
        j = str_concat(j, json_encode_bool(vr.ok))
        j = str_concat(j, ",\"checked_frames\":")
        j = str_concat(j, i64_to_str(vr.checked_frames))
        j = str_concat(j, ",\"merkle_root\":")
        j = str_concat(j, json_quote(vr.merkle_root))
        j = str_concat(j, ",\"error\":")
        j = str_concat(j, json_quote(vr.err))
        j = str_concat(j, "}")
        if vr.ok {
            return q_ok(db, j)
        }
        return NqlExecResult {
            db: db,
            res: QueryResult { ok: false, status: 500, body_json: j, err: vr.err },
        }
    }

    if str_eq(q, "COMPACT") {
        let cr: res[StrataDb, str] = strata_compact(db)
        match cr {
            Ok(next_db) => {
                let st: DbStats = strata_stats(next_db)
                let j: str = str_concat(
                    str_concat("{\"ok\":true,\"compacted_seq\":", i64_to_str(st.seq)),
                    str_concat(",\"merkle_root\":", str_concat(json_quote(st.merkle_root), "}"))
                )
                return q_ok(next_db, j)
            }
            Err(e) => return q_err(db, 500, e),
        }
    }

    if str_starts_with(q, "PUT ") {
        let rest: str = str_trim(str_slice(q, 4, str_len(q)))
        let sp: i64 = next_space(rest, 0)
        if sp < 0 {
            return q_err(db, 400, "syntax: PUT <key> <value>")
        }
        let key: str = str_slice(rest, 0, sp)
        let val: str = str_trim(str_slice(rest, sp + 1, str_len(rest)))
        let wr: res[StrataDb, str] = strata_put(db, tenant, key, val, 0)
        match wr {
            Ok(next_db) => {
                let j: str = str_concat(
                    str_concat("{\"ok\":true,\"seq\":", i64_to_str(next_db.seq)),
                    str_concat(",\"key\":", str_concat(json_quote(key), "}"))
                )
                return q_ok(next_db, j)
            }
            Err(e) => return q_err(db, 400, e),
        }
    }

    if str_starts_with(q, "PUTEX ") {
        let rest: str = str_trim(str_slice(q, 6, str_len(q)))
        let sp1: i64 = next_space(rest, 0)
        if sp1 < 0 { return q_err(db, 400, "syntax: PUTEX <key> <ttl_ms> <value>") }
        let key: str = str_slice(rest, 0, sp1)
        let rest2: str = str_trim(str_slice(rest, sp1 + 1, str_len(rest)))
        let sp2: i64 = next_space(rest2, 0)
        if sp2 < 0 { return q_err(db, 400, "syntax: PUTEX <key> <ttl_ms> <value>") }
        let ttl_ms: i64 = parse_i64(str_slice(rest2, 0, sp2))
        let val: str = str_trim(str_slice(rest2, sp2 + 1, str_len(rest2)))
        let wr: res[StrataDb, str] = strata_put(db, tenant, key, val, ttl_ms)
        match wr {
            Ok(next_db) => {
                let j: str = str_concat(
                    str_concat("{\"ok\":true,\"seq\":", i64_to_str(next_db.seq)),
                    str_concat(",\"ttl_ms\":", str_concat(i64_to_str(ttl_ms), "}"))
                )
                return q_ok(next_db, j)
            }
            Err(e) => return q_err(db, 400, e),
        }
    }

    if str_starts_with(q, "GET ") {
        let key: str = str_trim(str_slice(q, 4, str_len(q)))
        let got: opt[str] = strata_get(db, tenant, key)
        match got {
            Some(v) => {
                let j: str = str_concat(
                    str_concat("{\"ok\":true,\"found\":true,\"key\":", json_quote(key)),
                    str_concat(",\"value\":", str_concat(json_quote(v), "}"))
                )
                return q_ok(db, j)
            }
            None => {
                let j: str = str_concat("{\"ok\":true,\"found\":false,\"key\":", str_concat(json_quote(key), "}"))
                return q_ok(db, j)
            }
        }
    }

    if str_starts_with(q, "DEL ") {
        let key: str = str_trim(str_slice(q, 4, str_len(q)))
        let wr: res[StrataDb, str] = strata_del(db, tenant, key)
        match wr {
            Ok(next_db) => {
                let j: str = str_concat(
                    str_concat("{\"ok\":true,\"seq\":", i64_to_str(next_db.seq)),
                    str_concat(",\"deleted\":", str_concat(json_quote(key), "}"))
                )
                return q_ok(next_db, j)
            }
            Err(e) => return q_err(db, 400, e),
        }
    }

    if str_eq(q, "SCAN") || str_starts_with(q, "SCAN ") {
        let mut prefix: str = ""
        let mut lim: i64 = 100
        let mut off: i64 = 0
        if str_len(q) > 5 {
            let rest: str = str_trim(str_slice(q, 5, str_len(q)))
            if str_starts_with(rest, "LIMIT ") || str_starts_with(rest, "OFFSET ") {
                let lo: ParsedWhere = parse_limit_offset(rest, 100)
                lim = lo.limit
                off = lo.offset
            } else {
                let sp: i64 = next_space(rest, 0)
                if sp >= 0 {
                    prefix = str_slice(rest, 0, sp)
                    let lo: ParsedWhere = parse_limit_offset(str_slice(rest, sp + 1, str_len(rest)), 100)
                    lim = lo.limit
                    off = lo.offset
                } else {
                    prefix = rest
                }
            }
        }
        let arr: str = strata_scan_paged_json(db, tenant, prefix, lim, off)
        return q_ok(db, str_concat(str_concat("{\"ok\":true,\"items\":", arr), "}"))
    }

    if str_starts_with(q, "AS OF ") {
        let rest: str = str_trim(str_slice(q, 6, str_len(q)))
        let sp: i64 = next_space(rest, 0)
        if sp < 0 { return q_err(db, 400, "syntax: AS OF <seq> GET <key>") }
        let target_seq: i64 = parse_i64(str_slice(rest, 0, sp))
        let rest2: str = str_trim(str_slice(rest, sp + 1, str_len(rest)))
        if !str_starts_with(rest2, "GET ") {
            return q_err(db, 400, "syntax: AS OF <seq> GET <key>")
        }
        let key: str = str_trim(str_slice(rest2, 4, str_len(rest2)))
        let got: opt[str] = strata_get_as_of(db, tenant, key, target_seq)
        match got {
            Some(v) => {
                let mut j: str = "{\"ok\":true,\"as_of\":"
                j = str_concat(j, i64_to_str(target_seq))
                j = str_concat(j, ",\"found\":true,\"value\":")
                j = str_concat(j, json_quote(v))
                j = str_concat(j, "}")
                return q_ok(db, j)
            }
            None => {
                let j: str = str_concat(
                    str_concat("{\"ok\":true,\"as_of\":", i64_to_str(target_seq)),
                    ",\"found\":false}"
                )
                return q_ok(db, j)
            }
        }
    }

    if str_starts_with(q, "HISTORY ") {
        let key: str = str_trim(str_slice(q, 8, str_len(q)))
        let arr: str = strata_history_json(db, tenant, key)
        return q_ok(db, str_concat(str_concat("{\"ok\":true,\"history\":", arr), "}"))
    }

    if str_starts_with(q, "PROOF ") {
        let target_seq: i64 = parse_i64(str_trim(str_slice(q, 6, str_len(q))))
        let proof: str = strata_proof_for_seq(db, target_seq)
        if str_len(proof) == 0 {
            return q_err(db, 404, "sequence not in active WAL window")
        }
        let root: str = strata_merkle_root_of(db)
        let j: str = str_concat(
            str_concat("{\"ok\":true,\"seq\":", i64_to_str(target_seq)),
            str_concat(",\"merkle_root\":", str_concat(json_quote(root), str_concat(",\"proof\":", str_concat(json_quote(proof), "}"))))
        )
        return q_ok(db, j)
    }

    if str_starts_with(q, "DROP TABLE ") {
        let tbl: str = str_trim(str_slice(q, 11, str_len(q)))
        let wr: res[StrataDb, str] = strata_drop_table(db, tenant, tbl)
        match wr {
            Ok(next_db) => return q_ok(next_db, str_concat(str_concat("{\"ok\":true,\"dropped\":", json_quote(tbl)), "}")),
            Err(e) => return q_err(db, 400, e),
        }
    }
    if str_starts_with(q, "CREATE TABLE ") {
        let tbl: str = str_trim(str_slice(q, 13, str_len(q)))
        let wr: res[StrataDb, str] = strata_create_table(db, tenant, tbl)
        match wr {
            Ok(next_db) => {
                return q_ok(next_db, str_concat(str_concat("{\"ok\":true,\"table\":", json_quote(tbl)), "}"))
            }
            Err(e) => return q_err(db, 400, e),
        }
    }

    if str_starts_with(q, "CREATE INDEX ") {
        let rest: str = str_trim(str_slice(q, 13, str_len(q)))
        let sp: i64 = next_space(rest, 0)
        if sp < 0 { return q_err(db, 400, "syntax: CREATE INDEX <table> <field>") }
        let tbl: str = str_slice(rest, 0, sp)
        let field: str = str_trim(str_slice(rest, sp + 1, str_len(rest)))
        let wr: res[StrataDb, str] = strata_create_index(db, tenant, tbl, field)
        match wr {
            Ok(next_db) => {
                let mut j: str = "{\"ok\":true,\"index\":"
                j = str_concat(j, json_quote(idx_spec_name(tbl, field)))
                j = str_concat(j, "}")
                return q_ok(next_db, j)
            }
            Err(e) => return q_err(db, 400, e),
        }
    }

    if str_starts_with(q, "DROP INDEX ") {
        let rest: str = str_trim(str_slice(q, 11, str_len(q)))
        let sp: i64 = next_space(rest, 0)
        if sp < 0 { return q_err(db, 400, "syntax: DROP INDEX <table> <field>") }
        let tbl: str = str_slice(rest, 0, sp)
        let field: str = str_trim(str_slice(rest, sp + 1, str_len(rest)))
        let wr: res[StrataDb, str] = strata_drop_index(db, tenant, tbl, field)
        match wr {
            Ok(next_db) => {
                let mut j: str = "{\"ok\":true,\"dropped\":"
                j = str_concat(j, json_quote(idx_spec_name(tbl, field)))
                j = str_concat(j, "}")
                return q_ok(next_db, j)
            }
            Err(e) => return q_err(db, 400, e),
        }
    }

    if str_starts_with(q, "INSERT INTO ") {
        let rest: str = str_trim(str_slice(q, 12, str_len(q)))
        let sp1: i64 = next_space(rest, 0)
        if sp1 < 0 { return q_err(db, 400, "syntax: INSERT INTO <table> ID <id> VALUE <json>") }
        let tbl: str = str_slice(rest, 0, sp1)
        let r2: str = str_trim(str_slice(rest, sp1 + 1, str_len(rest)))
        if !str_starts_with(r2, "ID ") { return q_err(db, 400, "missing ID clause") }
        let r3: str = str_trim(str_slice(r2, 3, str_len(r2)))
        let sp2: i64 = next_space(r3, 0)
        if sp2 < 0 { return q_err(db, 400, "missing VALUE clause") }
        let id: str = str_slice(r3, 0, sp2)
        let r4: str = str_trim(str_slice(r3, sp2 + 1, str_len(r3)))
        if !str_starts_with(r4, "VALUE ") { return q_err(db, 400, "missing VALUE clause") }
        let doc: str = str_trim(str_slice(r4, 6, str_len(r4)))
        let wr: res[StrataDb, str] = strata_table_insert(db, tenant, tbl, id, doc)
        match wr {
            Ok(next_db) => {
                let j: str = str_concat(
                    str_concat("{\"ok\":true,\"seq\":", i64_to_str(next_db.seq)),
                    str_concat(",\"id\":", str_concat(json_quote(id), "}"))
                )
                return q_ok(next_db, j)
            }
            Err(e) => return q_err(db, 400, e),
        }
    }

    if str_starts_with(q, "DELETE FROM ") {
        let rest: str = str_trim(str_slice(q, 12, str_len(q)))
        let sp1: i64 = next_space(rest, 0)
        if sp1 < 0 { return q_err(db, 400, "syntax: DELETE FROM <table> ID <id>") }
        let tbl: str = str_slice(rest, 0, sp1)
        let r2: str = str_trim(str_slice(rest, sp1 + 1, str_len(rest)))
        if !str_starts_with(r2, "ID ") { return q_err(db, 400, "missing ID clause") }
        let id: str = str_trim(str_slice(r2, 3, str_len(r2)))
        let wr: res[StrataDb, str] = strata_table_delete(db, tenant, tbl, id)
        match wr {
            Ok(next_db) => return q_ok(next_db, str_concat(str_concat("{\"ok\":true,\"deleted\":", json_quote(id)), "}")),
            Err(e) => return q_err(db, 400, e),
        }
    }

    if str_starts_with(q, "COUNT FROM ") {
        let rest: str = str_trim(str_slice(q, 11, str_len(q)))
        let sp1: i64 = next_space(rest, 0)
        let mut tbl: str = rest
        let mut clause: str = ""
        if sp1 >= 0 {
            tbl = str_slice(rest, 0, sp1)
            clause = str_trim(str_slice(rest, sp1 + 1, str_len(rest)))
        }
        let pw: ParsedWhere = parse_select_clause(clause)
        let out: SelectOutcome = strata_table_select_op(db, tenant, tbl, pw.field, pw.op, pw.val, 0, 0)
        let mut j: str = "{\"ok\":true,\"count\":"
        j = str_concat(j, i64_to_str(out.count))
        j = str_concat(j, ",\"used_index\":")
        j = str_concat(j, json_encode_bool(out.used_index))
        j = str_concat(j, "}")
        return q_ok(out.db, j)
    }

    if str_starts_with(q, "SELECT FROM ") {
        let rest: str = str_trim(str_slice(q, 12, str_len(q)))
        let sp1: i64 = next_space(rest, 0)
        let mut tbl: str = rest
        let mut clause: str = ""
        if sp1 >= 0 {
            tbl = str_slice(rest, 0, sp1)
            clause = str_trim(str_slice(rest, sp1 + 1, str_len(rest)))
        }
        let pw: ParsedWhere = parse_select_clause(clause)
        let out: SelectOutcome = strata_table_select_op(db, tenant, tbl, pw.field, pw.op, pw.val, pw.limit, pw.offset)
        let mut j: str = "{\"ok\":true,\"used_index\":"
        j = str_concat(j, json_encode_bool(out.used_index))
        j = str_concat(j, ",\"total\":")
        j = str_concat(j, i64_to_str(out.count))
        j = str_concat(j, ",\"rows\":")
        j = str_concat(j, out.rows_json)
        j = str_concat(j, "}")
        return q_ok(out.db, j)
    }

    if str_starts_with(q, "VEC PUT ") {
        let rest: str = str_trim(str_slice(q, 8, str_len(q)))
        let sp1: i64 = next_space(rest, 0)
        if sp1 < 0 { return q_err(db, 400, "syntax: VEC PUT <id> <v1,v2,...> [META <json>]") }
        let id: str = str_slice(rest, 0, sp1)
        let r2: str = str_trim(str_slice(rest, sp1 + 1, str_len(rest)))
        let sp2: i64 = next_space(r2, 0)
        let mut vcsv: str = r2
        let mut meta: str = "{}"
        if sp2 >= 0 {
            vcsv = str_slice(r2, 0, sp2)
            let r3: str = str_trim(str_slice(r2, sp2 + 1, str_len(r2)))
            if str_starts_with(r3, "META ") {
                meta = str_trim(str_slice(r3, 5, str_len(r3)))
            }
        }
        let wr: res[StrataDb, str] = strata_vec_put(db, tenant, id, vcsv, meta)
        match wr {
            Ok(next_db) => {
                let j: str = str_concat(
                    str_concat("{\"ok\":true,\"seq\":", i64_to_str(next_db.seq)),
                    str_concat(",\"vec_id\":", str_concat(json_quote(id), "}"))
                )
                return q_ok(next_db, j)
            }
            Err(e) => return q_err(db, 400, e),
        }
    }

    if str_starts_with(q, "VEC SEARCH ") {
        let rest: str = str_trim(str_slice(q, 11, str_len(q)))
        let sp1: i64 = next_space(rest, 0)
        let mut qcsv: str = rest
        let mut top_k: i64 = 5
        let mut filter_field: str = ""
        let mut filter_val: str = ""
        if sp1 >= 0 {
            qcsv = str_slice(rest, 0, sp1)
            let mut r2: str = str_trim(str_slice(rest, sp1 + 1, str_len(rest)))
            let mut wpos: i64 = -1
            let r2_len: i64 = str_len(r2)
            let mut wi: i64 = 0
            while wi + 7 <= r2_len && wpos < 0 {
                if str_eq(str_slice(r2, wi, wi + 7), " WHERE ") {
                    wpos = wi
                }
                wi = wi + 1
            }
            if wpos >= 0 {
                let wpart: str = str_trim(str_slice(r2, wpos + 7, str_len(r2)))
                r2 = str_trim(str_slice(r2, 0, wpos))
                let eqp: i64 = find_char(wpart, "=", 0)
                if eqp > 0 {
                    filter_field = str_trim(str_slice(wpart, 0, eqp))
                    let fv: str = str_trim(str_slice(wpart, eqp + 1, str_len(wpart)))
                    filter_val = fv
                    let flen: i64 = str_len(fv)
                    if flen >= 2 {
                        let c0: str = str_slice(fv, 0, 1)
                        let c1: str = str_slice(fv, flen - 1, flen)
                        if (str_eq(c0, "\"") && str_eq(c1, "\"")) || (str_eq(c0, "'") && str_eq(c1, "'")) {
                            filter_val = str_slice(fv, 1, flen - 1)
                        }
                    }
                }
            }
            if str_starts_with(r2, "TOP ") {
                top_k = parse_i64(str_slice(r2, 4, str_len(r2)))
            }
        }
        let hits: str = strata_vec_search_filtered_json(db, tenant, qcsv, top_k, filter_field, filter_val)
        return q_ok(db, str_concat(str_concat("{\"ok\":true,\"hits\":", hits), "}"))
    }

    return q_err(db, 400, "unknown StrataQL command")
}
