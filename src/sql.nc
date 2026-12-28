mod sql

import types
import merkle
import engine
import nql

// Strata SQL Compatibility Layer (Phase 5 — DBeaver / pgwire v3 bridge).
// Translates standard SQL & PostgreSQL/DBeaver introspection queries into
// StrataQL and returns tabular JSON:
//   {"ok":true,"command":"SELECT","columns":[...],"rows":[[...]],"row_count":N}
// Raw StrataQL commands also pass through transparently.

pub struct SqlExecResult {
    db: StrataDb,
    status: i64,
    body_json: str,
}

fn ascii_upper(s_in: str) -> str {
    let mut s: str = s_in
    s = str_replace(s, "a", "A")
    s = str_replace(s, "b", "B")
    s = str_replace(s, "c", "C")
    s = str_replace(s, "d", "D")
    s = str_replace(s, "e", "E")
    s = str_replace(s, "f", "F")
    s = str_replace(s, "g", "G")
    s = str_replace(s, "h", "H")
    s = str_replace(s, "i", "I")
    s = str_replace(s, "j", "J")
    s = str_replace(s, "k", "K")
    s = str_replace(s, "l", "L")
    s = str_replace(s, "m", "M")
    s = str_replace(s, "n", "N")
    s = str_replace(s, "o", "O")
    s = str_replace(s, "p", "P")
    s = str_replace(s, "q", "Q")
    s = str_replace(s, "r", "R")
    s = str_replace(s, "s", "S")
    s = str_replace(s, "t", "T")
    s = str_replace(s, "u", "U")
    s = str_replace(s, "v", "V")
    s = str_replace(s, "w", "W")
    s = str_replace(s, "x", "X")
    s = str_replace(s, "y", "Y")
    s = str_replace(s, "z", "Z")
    return s
}

fn sql_strip_semi(s_in: str) -> str {
    let mut s: str = str_trim(s_in)
    while str_len(s) > 0 && str_eq(str_slice(s, str_len(s) - 1, str_len(s)), ";") {
        s = str_trim(str_slice(s, 0, str_len(s) - 1))
    }
    return s
}

fn sql_unquote(s_in: str) -> str {
    let s: str = str_trim(s_in)
    let n: i64 = str_len(s)
    if n >= 2 {
        let first: str = str_slice(s, 0, 1)
        let last: str = str_slice(s, n - 1, n)
        if (str_eq(first, "'") && str_eq(last, "'")) || (str_eq(first, "\"") && str_eq(last, "\"")) {
            return str_slice(s, 1, n - 1)
        }
    }
    return s
}

fn sql_is_number(s_in: str) -> bool {
    let s: str = str_trim(s_in)
    let n: i64 = str_len(s)
    if n == 0 {
        return false
    }
    let mut i: i64 = 0
    if str_eq(str_slice(s, 0, 1), "-") {
        if n == 1 {
            return false
        }
        i = 1
    }
    let mut dots: i64 = 0
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        if str_eq(ch, ".") {
            dots = dots + 1
            if dots > 1 {
                return false
            }
        } else {
            if !str_contains("0123456789", ch) {
                return false
            }
        }
        i = i + 1
    }
    return true
}

fn sql_scalar_to_json(v_in: str) -> str {
    let v: str = str_trim(v_in)
    let up: str = ascii_upper(v)
    if str_eq(up, "TRUE") {
        return "true"
    }
    if str_eq(up, "FALSE") {
        return "false"
    }
    if str_eq(up, "NULL") {
        return "null"
    }
    if sql_is_number(v) {
        return v
    }
    return json_quote(sql_unquote(v))
}

fn sql_ok_table(db: StrataDb, command: str, cols_json: str, rows_json: str, row_count: i64) -> SqlExecResult {
    let mut b: str = "{\"ok\":true,\"command\":"
    b = str_concat(b, json_quote(command))
    b = str_concat(b, ",\"columns\":")
    b = str_concat(b, cols_json)
    b = str_concat(b, ",\"rows\":")
    b = str_concat(b, rows_json)
    b = str_concat(b, ",\"row_count\":")
    b = str_concat(b, i64_to_str(row_count))
    b = str_concat(b, "}")
    return SqlExecResult { db: db, status: 200, body_json: b }
}

fn sql_ok_tag(db: StrataDb, command: str, row_count: i64, payload_json: str) -> SqlExecResult {
    let mut b: str = "{\"ok\":true,\"command\":"
    b = str_concat(b, json_quote(command))
    b = str_concat(b, ",\"columns\":[\"result\"],\"rows\":[[")
    b = str_concat(b, json_quote(payload_json))
    b = str_concat(b, "]],\"row_count\":")
    b = str_concat(b, i64_to_str(row_count))
    b = str_concat(b, "}")
    return SqlExecResult { db: db, status: 200, body_json: b }
}

fn sql_err(db: StrataDb, status: i64, code: str, msg: str) -> SqlExecResult {
    let mut b: str = "{\"ok\":false,\"code\":"
    b = str_concat(b, json_quote(code))
    b = str_concat(b, ",\"error\":")
    b = str_concat(b, json_quote(msg))
    b = str_concat(b, "}")
    return SqlExecResult { db: db, status: status, body_json: b }
}

fn sql_strip_schema(name_in: str) -> str {
    let n: str = sql_unquote(str_trim(name_in))
    let dot: i64 = find_char(n, ".", 0)
    if dot >= 0 {
        return sql_unquote(str_slice(n, dot + 1, str_len(n)))
    }
    return n
}

fn sql_list_nl_rows(nl: str, col_name: str, extra_col_val: str) -> SqlExecResult {
    // Returns rows_json fragment encoded in body_json and row_count in status (internal helper)
    let mut rows: str = "["
    let mut count: i64 = 0
    let mut pos: i64 = 0
    let n: i64 = str_len(nl)
    while pos < n {
        let eol: i64 = find_char(nl, "\n", pos)
        let mut end_p: i64 = eol
        if end_p < 0 {
            end_p = n
        }
        let raw_line: str = str_trim(str_slice(nl, pos, end_p))
        let mut line: str = raw_line
        let sep: i64 = find_char(raw_line, ":", 0)
        if sep >= 0 && sep + 1 < str_len(raw_line) && str_eq(str_slice(raw_line, sep, sep + 2), "::") {
            line = str_slice(raw_line, sep + 2, str_len(raw_line))
        }
        if str_len(line) > 0 {
            if count > 0 {
                rows = str_concat(rows, ",")
            }
            if str_len(extra_col_val) > 0 {
                rows = str_concat(rows, str_concat(str_concat("[", json_quote(extra_col_val)), str_concat(",", str_concat(json_quote(line), "]"))))
            } else {
                rows = str_concat(rows, str_concat(str_concat("[", json_quote(line)), "]"))
            }
            count = count + 1
        }
        if eol < 0 {
            pos = n
        } else {
            pos = eol + 1
        }
    }
    rows = str_concat(rows, "]")
    let dummy: StrataDb = strata_empty_db("")
    let _c: str = col_name
    return SqlExecResult { db: dummy, status: count, body_json: rows }
}

fn sql_split_csv(s: str) -> vec[str] {
    let mut out: vec[str] = vec[str]()
    let n: i64 = str_len(s)
    let mut start: i64 = 0
    let mut i: i64 = 0
    let mut in_sq: bool = false
    let mut in_dq: bool = false
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        if str_eq(ch, "'") && !in_dq {
            in_sq = !in_sq
        } else if str_eq(ch, "\"") && !in_sq {
            in_dq = !in_dq
        } else if str_eq(ch, ",") && !in_sq && !in_dq {
            out.push(str_trim(str_slice(s, start, i)))
            start = i + 1
        }
        i = i + 1
    }
    let tail: str = str_trim(str_slice(s, start, n))
    if str_len(tail) > 0 || out.len() > 0 {
        out.push(tail)
    }
    return out
}

fn sql_translate_insert(db: StrataDb, tenant: str, q: str, up: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    // Pass through native StrataQL: INSERT INTO <table> ID <id> VALUE <json>
    if str_contains(up, " ID ") && str_contains(up, " VALUE ") {
        let out: NqlExecResult = strata_exec_nql(db, tenant, q)
        if !out.res.ok {
            return sql_err(out.db, out.res.status, "42601", out.res.err)
        }
        return sql_ok_tag(out.db, "INSERT", 1, out.res.body_json)
    }

    // Standard SQL: INSERT INTO <table> (c1, c2, ...) VALUES (v1, v2, ...)
    let after_into: str = str_trim(str_slice(q, 12, str_len(q)))
    let lp1: i64 = find_char(after_into, "(", 0)
    let rp1: i64 = find_char(after_into, ")", lp1 + 1)
    if lp1 < 0 || rp1 < 0 {
        return sql_err(db, 400, "42601", "expected INSERT INTO <table> (<cols>) VALUES (<vals>)")
    }
    let tbl: str = sql_strip_schema(str_trim(str_slice(after_into, 0, lp1)))
    let cols_raw: str = str_slice(after_into, lp1 + 1, rp1)

    let rest: str = str_trim(str_slice(after_into, rp1 + 1, str_len(after_into)))
    let rest_up: str = ascii_upper(rest)
    if !str_starts_with(rest_up, "VALUES") {
        return sql_err(db, 400, "42601", "expected VALUES clause in INSERT")
    }
    let lp2: i64 = find_char(rest, "(", 0)
    let rp2: i64 = find_char(rest, ")", lp2 + 1)
    if lp2 < 0 || rp2 < 0 {
        return sql_err(db, 400, "42601", "expected parenthesized VALUES list")
    }
    let vals_raw: str = str_slice(rest, lp2 + 1, rp2)
    let cols: vec[str] = sql_split_csv(cols_raw)
    let vals: vec[str] = sql_split_csv(vals_raw)
    if cols.len() == 0 || cols.len() != vals.len() {
        return sql_err(db, 400, "42601", "INSERT column count does not match VALUES count")
    }

    let mut doc_id: str = ""
    let mut j: str = "{"
    let mut i: i64 = 0
    while i < cols.len() {
        let c: str = sql_unquote(cols[i])
        let v_raw: str = vals[i]
        let v_json: str = sql_scalar_to_json(v_raw)
        if str_eq(ascii_upper(c), "ID") {
            doc_id = sql_unquote(v_raw)
        }
        if i > 0 {
            j = str_concat(j, ",")
        }
        j = str_concat(j, str_concat(json_quote(c), str_concat(":", v_json)))
        i = i + 1
    }
    j = str_concat(j, "}")

    if str_len(doc_id) == 0 {
        doc_id = str_concat("r", i64_to_str(db.seq + 1))
    }

    // Ensure table exists (idempotent in StrataQL)
    let mut db_cur: StrataDb = db
    let _mk: NqlExecResult = strata_exec_nql(db_cur, tenant, str_concat("CREATE TABLE ", tbl))
    db_cur = _mk.db

    let nql_cmd: str = str_concat(str_concat("INSERT INTO ", tbl), str_concat(str_concat(" ID ", doc_id), str_concat(" VALUE ", j)))
    let ins: NqlExecResult = strata_exec_nql(db_cur, tenant, nql_cmd)
    if !ins.res.ok {
        return sql_err(ins.db, ins.res.status, "22000", ins.res.err)
    }
    return sql_ok_tag(ins.db, "INSERT", 1, ins.res.body_json)
}

fn sql_translate_create_index(db: StrataDb, tenant: str, q: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let up: str = ascii_upper(q)
    // Standard SQL: CREATE INDEX <idx_name> ON <table> (<field>)
    if str_contains(up, " ON ") {
        let on_pos: i64 = find_char(up, "(", 0)
        let close_pos: i64 = find_char(up, ")", on_pos + 1)
        if on_pos < 0 || close_pos < 0 {
            return sql_err(db, 400, "42601", "expected CREATE INDEX <name> ON <table> (<field>)")
        }
        let field: str = sql_unquote(str_trim(str_slice(q, on_pos + 1, close_pos)))
        let before_lp: str = str_trim(str_slice(q, 0, on_pos))
        let mut last_sp: i64 = 0
        let mut i: i64 = 0
        while i < str_len(before_lp) {
            if str_eq(str_slice(before_lp, i, i + 1), " ") {
                last_sp = i + 1
            }
            i = i + 1
        }
        let tbl: str = sql_strip_schema(str_trim(str_slice(before_lp, last_sp, str_len(before_lp))))
        let nql_cmd: str = str_concat(str_concat("CREATE INDEX ", tbl), str_concat(" ", field))
        let out: NqlExecResult = strata_exec_nql(db, tenant, nql_cmd)
        if !out.res.ok {
            return sql_err(out.db, out.res.status, "42601", out.res.err)
        }
        return sql_ok_tag(out.db, "CREATE INDEX", 0, out.res.body_json)
    }
    let out: NqlExecResult = strata_exec_nql(db, tenant, q)
    if !out.res.ok {
        return sql_err(out.db, out.res.status, "42601", out.res.err)
    }
    return sql_ok_tag(out.db, "CREATE INDEX", 0, out.res.body_json)
}

fn sql_translate_select_from(db: StrataDb, tenant: str, q: str, up: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    // Pass through DBeaver / PostgreSQL catalog queries
    if str_contains(up, "PG_TABLES") || str_contains(up, "INFORMATION_SCHEMA.TABLES") || str_contains(up, "PG_CLASS") {
        let listed: SqlExecResult = sql_list_nl_rows(db.tables_nl, "tablename", "public")
        return sql_ok_table(db, "SELECT", "[\"schemaname\",\"tablename\"]", listed.body_json, listed.status)
    }
    if str_contains(up, "PG_INDEXES") {
        let listed: SqlExecResult = sql_list_nl_rows(db.indexes_nl, "indexname", "public")
        return sql_ok_table(db, "SELECT", "[\"schemaname\",\"indexname\"]", listed.body_json, listed.status)
    }
    if str_contains(up, "PG_NAMESPACE") || str_contains(up, "INFORMATION_SCHEMA.SCHEMATA") {
        return sql_ok_table(db, "SELECT", "[\"nspname\"]", "[[\"public\"]]", 1)
    }
    if str_contains(up, "PG_DATABASE") {
        return sql_ok_table(db, "SELECT", "[\"datname\"]", "[[\"strata\"]]", 1)
    }

    // Standard COUNT(*) FROM <table> ...
    let is_count: bool = str_contains(up, "COUNT(")
    // Locate " FROM "
    let mut from_idx: i64 = 0
    let mut found_from: bool = false
    let n: i64 = str_len(up)
    let mut i: i64 = 0
    while i + 6 <= n {
        if str_eq(str_slice(up, i, i + 6), " FROM ") {
            from_idx = i + 6
            found_from = true
            i = n
        } else {
            i = i + 1
        }
    }
    if !found_from {
        return sql_err(db, 400, "42601", "unsupported SELECT statement")
    }
    let after_from: str = str_trim(str_slice(q, from_idx, str_len(q)))
    let mut nql_cmd: str = ""
    if is_count {
        nql_cmd = str_concat("COUNT FROM ", after_from)
    } else {
        nql_cmd = str_concat("SELECT FROM ", after_from)
    }
    // Strip single quotes around WHERE values for StrataQL equality/range parsing
    nql_cmd = str_replace(nql_cmd, "'", "")

    let out: NqlExecResult = strata_exec_nql(db, tenant, nql_cmd)
    if !out.res.ok {
        return sql_err(out.db, out.res.status, "42P01", out.res.err)
    }
    if is_count {
        let mut cnt_s: str = "0"
        let cj: str = out.res.body_json
        let ckey: str = "\"count\":"
        let ckl: i64 = str_len(ckey)
        let cn: i64 = str_len(cj)
        let mut ci: i64 = 0
        while ci + ckl <= cn {
            if str_eq(str_slice(cj, ci, ci + ckl), ckey) {
                let st: i64 = ci + ckl
                let mut en: i64 = st
                while en < cn && str_contains("0123456789", str_slice(cj, en, en + 1)) {
                    en = en + 1
                }
                if en > st {
                    cnt_s = str_slice(cj, st, en)
                }
                ci = cn
            } else {
                ci = ci + 1
            }
        }
        let cnt: i64 = parse_i64(cnt_s)
        return sql_ok_table(out.db, "SELECT", "[\"count\"]", str_concat(str_concat("[[\"", i64_to_str(cnt)), "\"]]"), 1)
    }
    // Return raw JSON document rows cleanly as (id, doc) style table or single JSON row column for DBeaver grid
    return sql_ok_table(out.db, "SELECT", "[\"result_json\"]", str_concat(str_concat("[[", json_quote(out.res.body_json)), "]]"), 1)
}

pub fn strata_exec_sql(db: StrataDb, tenant: str, sql_raw: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let q: str = sql_strip_semi(sql_raw)
    if str_len(q) == 0 {
        return sql_ok_table(db, "EMPTY", "[]", "[]", 0)
    }
    let up: str = ascii_upper(q)

    // Transaction / session no-ops commonly sent by DBeaver / JDBC / psql
    if str_eq(up, "BEGIN") || str_eq(up, "BEGIN TRANSACTION") || str_eq(up, "START TRANSACTION") {
        return sql_ok_tag(db, "BEGIN", 0, "ok")
    }
    if str_eq(up, "COMMIT") || str_eq(up, "END") {
        return sql_ok_tag(db, "COMMIT", 0, "ok")
    }
    if str_eq(up, "ROLLBACK") || str_eq(up, "ABORT") {
        return sql_ok_tag(db, "ROLLBACK", 0, "ok")
    }
    if str_starts_with(up, "SET ") || str_starts_with(up, "DISCARD ") || str_starts_with(up, "DEALLOCATE ") || str_starts_with(up, "RESET ") {
        return sql_ok_tag(db, "SET", 0, "ok")
    }
    if str_eq(up, "SHOW TABLES") {
        let listed: SqlExecResult = sql_list_nl_rows(db.tables_nl, "table_name", "")
        return sql_ok_table(db, "SELECT", "[\"table_name\"]", listed.body_json, listed.status)
    }
    if str_eq(up, "SHOW INDEXES") || str_eq(up, "INDEXES") {
        let listed: SqlExecResult = sql_list_nl_rows(db.indexes_nl, "index_name", "")
        return sql_ok_table(db, "SELECT", "[\"index_name\"]", listed.body_json, listed.status)
    }
    if str_starts_with(up, "SHOW ") {
        return sql_ok_table(db, "SHOW", "[\"setting\"]", "[[\"strata\"]]", 1)
    }

    // DBeaver / psql / JDBC handshake introspection queries
    if str_eq(up, "SELECT 1") {
        return sql_ok_table(db, "SELECT", "[\"?column?\"]", "[[\"1\"]]", 1)
    }
    if str_starts_with(up, "SELECT VERSION()") {
        return sql_ok_table(db, "SELECT", "[\"version\"]", "[[\"Strata 0.5.0 (pure NC, PostgreSQL 16.0 wire-compatible)\"]]", 1)
    }
    if str_starts_with(up, "SELECT CURRENT_DATABASE()") {
        return sql_ok_table(db, "SELECT", "[\"current_database\"]", "[[\"strata\"]]", 1)
    }
    if str_starts_with(up, "SELECT CURRENT_SCHEMA()") {
        return sql_ok_table(db, "SELECT", "[\"current_schema\"]", "[[\"public\"]]", 1)
    }
    if str_starts_with(up, "SELECT CURRENT_USER") || str_starts_with(up, "SELECT SESSION_USER") {
        return sql_ok_table(db, "SELECT", "[\"current_user\"]", "[[\"strata\"]]", 1)
    }

    // Standard SQL DDL / DML
    if str_starts_with(up, "INSERT INTO ") {
        return sql_translate_insert(db, tenant, q, up)
    }
    if str_starts_with(up, "CREATE INDEX ") {
        return sql_translate_create_index(db, tenant, q)
    }
    if str_starts_with(up, "SELECT ") {
        return sql_translate_select_from(db, tenant, q, up)
    }

    // Transparent fallback to native StrataQL (PUT, GET, DEL, SCAN, STATS, VERIFY, PROOF, HISTORY, GC TTL, etc.)
    let out: NqlExecResult = strata_exec_nql(db, tenant, q)
    if !out.res.ok {
        return sql_err(out.db, out.res.status, "42601", out.res.err)
    }
    return sql_ok_table(out.db, "STRATAQL", "[\"result_json\"]", str_concat(str_concat("[[", json_quote(out.res.body_json)), "]]"), 1)
}
