mod nql

import types
import merkle
import engine

// StrataQL — Clean, zero-dependency multi-model query language for Strata.
//
// Supported commands:
//   PUT <key> <value>
//   PUTEX <key> <ttl_ms> <value>
//   GET <key>
//   DEL <key>
//   SCAN [prefix]
//   CREATE TABLE <name>
//   INSERT INTO <table> ID <id> VALUE <json>
//   SELECT FROM <table> [WHERE <field> = <val>] [LIMIT <n>]
//   DELETE FROM <table> ID <id>
//   VEC PUT <id> <v1,v2,...> [META <json>]
//   VEC SEARCH <v1,v2,...> TOP <k>
//   AS OF <seq> GET <key>
//   HISTORY <key>
//   VERIFY
//   PROOF <seq>
//   COMPACT
//   STATS

pub struct NqlExecResult {
    db: StrataDb,
    res: QueryResult,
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
        j = str_concat(j, ",\"vectors\":")
        j = str_concat(j, i64_to_str(st.vectors_count))
        j = str_concat(j, ",\"merkle_root\":")
        j = str_concat(j, json_quote(st.merkle_root))
        j = str_concat(j, "}")
        return q_ok(db, j)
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
        if str_len(q) > 5 {
            prefix = str_trim(str_slice(q, 5, str_len(q)))
        }
        let arr: str = strata_scan_json(db, tenant, prefix, 100)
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

    if str_starts_with(q, "SELECT FROM ") {
        let rest: str = str_trim(str_slice(q, 12, str_len(q)))
        let sp1: i64 = next_space(rest, 0)
        let mut tbl: str = rest
        let mut clause: str = ""
        if sp1 >= 0 {
            tbl = str_slice(rest, 0, sp1)
            clause = str_trim(str_slice(rest, sp1 + 1, str_len(rest)))
        }
        let mut where_field: str = ""
        let mut where_val: str = ""
        let mut limit: i64 = 100
        if str_starts_with(clause, "WHERE ") {
            let w: str = str_trim(str_slice(clause, 6, str_len(clause)))
            let eq_pos: i64 = find_char(w, "=", 0)
            if eq_pos > 0 {
                where_field = str_trim(str_slice(w, 0, eq_pos))
                let after_eq: str = str_trim(str_slice(w, eq_pos + 1, str_len(w)))
                let sp_lim: i64 = next_space(after_eq, 0)
                if sp_lim >= 0 {
                    where_val = str_slice(after_eq, 0, sp_lim)
                    let lim_part: str = str_trim(str_slice(after_eq, sp_lim + 1, str_len(after_eq)))
                    if str_starts_with(lim_part, "LIMIT ") {
                        limit = parse_i64(str_slice(lim_part, 6, str_len(lim_part)))
                    }
                } else {
                    where_val = after_eq
                }
            }
        } else {
            if str_starts_with(clause, "LIMIT ") {
                limit = parse_i64(str_slice(clause, 6, str_len(clause)))
            }
        }
        let rows: str = strata_table_select_json(db, tenant, tbl, where_field, where_val, limit)
        return q_ok(db, str_concat(str_concat("{\"ok\":true,\"rows\":", rows), "}"))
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
        if sp1 >= 0 {
            qcsv = str_slice(rest, 0, sp1)
            let r2: str = str_trim(str_slice(rest, sp1 + 1, str_len(rest)))
            if str_starts_with(r2, "TOP ") {
                top_k = parse_i64(str_slice(r2, 4, str_len(r2)))
            }
        }
        let hits: str = strata_vec_search_json(db, tenant, qcsv, top_k)
        return q_ok(db, str_concat(str_concat("{\"ok\":true,\"hits\":", hits), "}"))
    }

    return q_err(db, 400, "unknown StrataQL command")
}
