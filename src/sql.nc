mod sql

import types
import merkle
import engine
import nql
import vector

// Strata SQL Compatibility Layer (v0.9.0 — Transactions, JOIN, GROUP BY & Aggregates).
// - Full SQL CRUD/DDL: CREATE TABLE [IF NOT EXISTS], DROP TABLE [IF EXISTS],
//   INSERT INTO, SELECT [cols|*] ... [WHERE ...] [ORDER BY ... [ASC|DESC]]
//   [LIMIT n] [OFFSET m], UPDATE ... SET ... [WHERE ...], DELETE FROM ... WHERE ...,
//   CREATE INDEX, DROP INDEX [IF EXISTS].
// - Real named columns & rows matrix for DBeaver's spreadsheet grid.
// - DBeaver/PostgreSQL catalog introspection (tenant-isolated):
//   pg_catalog.pg_tables, pg_catalog.pg_indexes, pg_catalog.pg_namespace,
//   pg_catalog.pg_database, pg_catalog.pg_type, pg_catalog.pg_attribute,
//   information_schema.tables, information_schema.columns, information_schema.schemata.
// - Transparent fallback to native StrataQL commands.

pub struct SqlExecResult {
    db: StrataDb,
    status: i64,
    body_json: str,
}

pub struct SqlTxSession {
    db: StrataDb,
    in_tx: bool,
    tx_failed: bool,
    base_db: StrataDb,
    base_wal: str,
}

pub struct SqlSessionExecResult {
    session: SqlTxSession,
    status: i64,
    body_json: str,
}

pub fn sql_session_new(db: StrataDb) -> SqlTxSession {
    return SqlTxSession {
        db: db,
        in_tx: false,
        tx_failed: false,
        base_db: db,
        base_wal: "",
    }
}

pub fn sql_session_tx_status(sess: SqlTxSession) -> str {
    if sess.in_tx {
        if sess.tx_failed { return "45" }
        return "54"
    }
    return "49"
}

pub fn sql_session_close_abort(sess: SqlTxSession) -> StrataDb
    uses [FS.Write]
{
    if sess.in_tx {
        if str_len(sess.base_wal) > 0 {
            let _w: res[i64, str] = fs_write_atomic(sess.base_wal, "")
        }
        return sess.base_db
    }
    return sess.db
}

struct SqlProjItem {
    expr: str,
    alias: str,
    agg_fn: str,
    agg_arg: str,
}

struct SqlJoinSpec {
    has_join: bool,
    join_type: str,
    left_tbl: str,
    left_alias: str,
    right_tbl: str,
    right_alias: str,
    on_left: str,
    on_right: str,
    err: str,
}

struct SqlRowSet {
    left_tbl: str,
    left_alias: str,
    right_tbl: str,
    right_alias: str,
    left_ids: vec[str],
    left_docs: vec[str],
    right_ids: vec[str],
    right_docs: vec[str],
}

struct SqlWhere {
    ok: bool,
    field: str,
    op: str,
    val: str,
    err: str,
}

struct SqlPairList {
    keys: vec[str],
    vals: vec[str],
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
        if str_eq(first, "'") && str_eq(last, "'") {
            let inner: str = str_slice(s, 1, n - 1)
            return str_replace(inner, "''", "'")
        }
        if str_eq(first, "\"") && str_eq(last, "\"") {
            let inner: str = str_slice(s, 1, n - 1)
            return str_replace(inner, "\"\"", "\"")
        }
    }
    return s
}

fn sql_is_int(s_in: str) -> bool {
    let s: str = str_trim(s_in)
    let n: i64 = str_len(s)
    if n == 0 { return false }
    let mut i: i64 = 0
    if str_eq(str_slice(s, 0, 1), "-") {
        if n == 1 { return false }
        i = 1
    }
    while i < n {
        if !str_contains("0123456789", str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn sql_is_number(s_in: str) -> bool {
    let s: str = str_trim(s_in)
    let n: i64 = str_len(s)
    if n == 0 { return false }
    let mut i: i64 = 0
    if str_eq(str_slice(s, 0, 1), "-") {
        if n == 1 { return false }
        i = 1
    }
    let mut dots: i64 = 0
    let mut digits: i64 = 0
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        if str_eq(ch, ".") {
            dots = dots + 1
            if dots > 1 { return false }
        } else if str_contains("0123456789", ch) {
            digits = digits + 1
        } else {
            return false
        }
        i = i + 1
    }
    return digits > 0
}

fn sql_scalar_to_json(v_in: str) -> str {
    let v: str = str_trim(v_in)
    let up: str = ascii_upper(v)
    if str_eq(up, "TRUE") { return "true" }
    if str_eq(up, "FALSE") { return "false" }
    if str_eq(up, "NULL") { return "null" }
    if sql_is_number(v) { return v }
    return json_quote(sql_unquote(v))
}

fn sql_strip_schema(name_in: str) -> str {
    let n: str = sql_unquote(str_trim(name_in))
    let dot: i64 = find_char(n, ".", 0)
    if dot >= 0 {
        return sql_unquote(str_slice(n, dot + 1, str_len(n)))
    }
    return n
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
            if in_sq && i + 1 < n && str_eq(str_slice(s, i + 1, i + 2), "'") {
                i = i + 2
            } else {
                in_sq = !in_sq
                i = i + 1
            }
        } else if str_eq(ch, "\"") && !in_sq {
            if in_dq && i + 1 < n && str_eq(str_slice(s, i + 1, i + 2), "\"") {
                i = i + 2
            } else {
                in_dq = !in_dq
                i = i + 1
            }
        } else if str_eq(ch, ",") && !in_sq && !in_dq {
            out.push(str_trim(str_slice(s, start, i)))
            start = i + 1
            i = i + 1
        } else {
            i = i + 1
        }
    }
    let tail: str = str_trim(str_slice(s, start, n))
    if str_len(tail) > 0 || out.len() > 0 {
        out.push(tail)
    }
    return out
}

fn sql_find_kw_outside_quotes(s: str, kw_upper: str, start: i64) -> i64 {
    let up: str = ascii_upper(s)
    let n: i64 = str_len(s)
    let kl: i64 = str_len(kw_upper)
    let mut i: i64 = start
    let mut in_sq: bool = false
    let mut in_dq: bool = false
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        if str_eq(ch, "'") && !in_dq {
            if in_sq && i + 1 < n && str_eq(str_slice(s, i + 1, i + 2), "'") {
                i = i + 2
            } else {
                in_sq = !in_sq
                i = i + 1
            }
        } else if str_eq(ch, "\"") && !in_sq {
            in_dq = !in_dq
            i = i + 1
        } else if !in_sq && !in_dq && i + kl <= n && str_eq(str_slice(up, i, i + kl), kw_upper) {
            return i
        } else {
            i = i + 1
        }
    }
    return -1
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
    b = str_concat(b, ",\"columns\":[],\"rows\":[],\"row_count\":")
    b = str_concat(b, i64_to_str(row_count))
    b = str_concat(b, ",\"detail\":")
    b = str_concat(b, json_quote(payload_json))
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

fn sql_list_nl_rows(tenant: str, nl: str, extra_col_val: str) -> SqlExecResult {
    let scope_base: str = strata_scoped_key(tenant, "")
    let blen: i64 = str_len(scope_base)
    let mut rows: str = "["
    let mut count: i64 = 0
    let mut pos: i64 = 0
    let n: i64 = str_len(nl)
    while pos < n {
        let eol: i64 = find_char(nl, "\n", pos)
        let mut end_p: i64 = eol
        if end_p < 0 { end_p = n }
        let raw_line: str = str_trim(str_slice(nl, pos, end_p))
        if str_starts_with(raw_line, scope_base) {
            let line: str = str_slice(raw_line, blen, str_len(raw_line))
            if str_len(line) > 0 {
                if count > 0 { rows = str_concat(rows, ",") }
                if str_len(extra_col_val) > 0 {
                    rows = str_concat(rows, str_concat(str_concat("[", json_quote(extra_col_val)), str_concat(",", str_concat(json_quote(line), "]"))))
                } else {
                    rows = str_concat(rows, str_concat(str_concat("[", json_quote(line)), "]"))
                }
                count = count + 1
            }
        }
        if eol < 0 { pos = n } else { pos = eol + 1 }
    }
    rows = str_concat(rows, "]")
    return SqlExecResult { db: strata_empty_db(""), status: count, body_json: rows }
}

fn sql_parse_where_clause(where_raw_in: str) -> SqlWhere {
    let w: str = str_trim(where_raw_in)
    if str_len(w) == 0 {
        return SqlWhere { ok: true, field: "", op: "", val: "", err: "" }
    }
    let n: i64 = str_len(w)
    let mut i: i64 = 0
    let mut in_sq: bool = false
    let mut in_dq: bool = false
    while i < n {
        let ch: str = str_slice(w, i, i + 1)
        if str_eq(ch, "'") && !in_dq {
            in_sq = !in_sq
            i = i + 1
        } else if str_eq(ch, "\"") && !in_sq {
            in_dq = !in_dq
            i = i + 1
        } else if !in_sq && !in_dq {
            let mut op: str = ""
            let mut op_len: i64 = 0
            if i + 2 <= n {
                let two: str = str_slice(w, i, i + 2)
                if str_eq(two, "!=") || str_eq(two, "<>") {
                    op = "!="
                    op_len = 2
                } else if str_eq(two, ">=") || str_eq(two, "<=") {
                    op = two
                    op_len = 2
                }
            }
            if op_len == 0 && (str_eq(ch, "=") || str_eq(ch, ">") || str_eq(ch, "<")) {
                op = ch
                op_len = 1
            }
            if op_len > 0 {
                let fld: str = sql_unquote(str_trim(str_slice(w, 0, i)))
                let v_raw: str = str_trim(str_slice(w, i + op_len, n))
                let val: str = sql_unquote(v_raw)
                if str_len(fld) == 0 {
                    return SqlWhere { ok: false, field: "", op: "", val: "", err: "missing field in WHERE clause" }
                }
                return SqlWhere { ok: true, field: fld, op: op, val: val, err: "" }
            }
            i = i + 1
        } else {
            i = i + 1
        }
    }
    return SqlWhere { ok: false, field: "", op: "", val: "", err: "unsupported WHERE operator" }
}

// Shallow JSON object parser: extracts top-level key -> raw JSON value pairs.
fn json_parse_top_pairs(doc: str) -> SqlPairList {
    let mut keys: vec[str] = vec[str]()
    let mut vals: vec[str] = vec[str]()
    let n: i64 = str_len(doc)
    let mut i: i64 = 0
    // Skip leading whitespace and opening '{'
    while i < n && !str_eq(str_slice(doc, i, i + 1), "{") {
        i = i + 1
    }
    if i >= n {
        return SqlPairList { keys: keys, vals: vals }
    }
    i = i + 1
    while i < n {
        // Skip whitespace / commas
        while i < n && (str_eq(str_slice(doc, i, i + 1), " ") || str_eq(str_slice(doc, i, i + 1), "\t") || str_eq(str_slice(doc, i, i + 1), "\n") || str_eq(str_slice(doc, i, i + 1), "\r") || str_eq(str_slice(doc, i, i + 1), ",")) {
            i = i + 1
        }
        if i >= n || str_eq(str_slice(doc, i, i + 1), "}") {
            return SqlPairList { keys: keys, vals: vals }
        }
        if !str_eq(str_slice(doc, i, i + 1), "\"") {
            return SqlPairList { keys: keys, vals: vals }
        }
        // Read key string
        let k_start: i64 = i + 1
        i = k_start
        while i < n {
            let ch: str = str_slice(doc, i, i + 1)
            if str_eq(ch, "\\") {
                i = i + 2
            } else if str_eq(ch, "\"") {
                let k: str = str_slice(doc, k_start, i)
                i = i + 1
                // Skip whitespace and ':'
                while i < n && !str_eq(str_slice(doc, i, i + 1), ":") {
                    i = i + 1
                }
                if i < n { i = i + 1 }
                while i < n && (str_eq(str_slice(doc, i, i + 1), " ") || str_eq(str_slice(doc, i, i + 1), "\t")) {
                    i = i + 1
                }
                // Read raw JSON value (string, object/array, or primitive)
                let v_start: i64 = i
                if i < n && str_eq(str_slice(doc, i, i + 1), "\"") {
                    i = i + 1
                    while i < n {
                        let vc: str = str_slice(doc, i, i + 1)
                        if str_eq(vc, "\\") {
                            i = i + 2
                        } else if str_eq(vc, "\"") {
                            i = i + 1
                            keys.push(k)
                            vals.push(str_slice(doc, v_start, i))
                            i = i + 0
                            // break inner loop via flag position
                            let _done_v: i64 = 1
                            if _done_v == 1 {
                                let cur: i64 = i
                                i = n + cur
                            }
                        } else {
                            i = i + 1
                        }
                    }
                    if i > n { i = i - n }
                } else if i < n && (str_eq(str_slice(doc, i, i + 1), "{") || str_eq(str_slice(doc, i, i + 1), "[")) {
                    let mut depth: i64 = 1
                    let mut in_s: bool = false
                    i = i + 1
                    while i < n && depth > 0 {
                        let vc: str = str_slice(doc, i, i + 1)
                        if in_s {
                            if str_eq(vc, "\\") {
                                i = i + 2
                            } else if str_eq(vc, "\"") {
                                in_s = false
                                i = i + 1
                            } else {
                                i = i + 1
                            }
                        } else {
                            if str_eq(vc, "\"") {
                                in_s = true
                            } else if str_eq(vc, "{") || str_eq(vc, "[") {
                                depth = depth + 1
                            } else if str_eq(vc, "}") || str_eq(vc, "]") {
                                depth = depth - 1
                            }
                            i = i + 1
                        }
                    }
                    keys.push(k)
                    vals.push(str_slice(doc, v_start, i))
                } else {
                    while i < n && !str_eq(str_slice(doc, i, i + 1), ",") && !str_eq(str_slice(doc, i, i + 1), "}") {
                        i = i + 1
                    }
                    keys.push(k)
                    vals.push(str_trim(str_slice(doc, v_start, i)))
                }
                let end_k: i64 = i
                i = n + end_k
            } else {
                i = i + 1
            }
        }
        if i > n { i = i - n }
    }
    return SqlPairList { keys: keys, vals: vals }
}

fn json_obj_merge(base_doc: str, patch_keys: vec[str], patch_vals_json: vec[str]) -> str {
    let parsed: SqlPairList = json_parse_top_pairs(base_doc)
    let mut keys: vec[str] = parsed.keys
    let mut vals: vec[str] = parsed.vals
    let mut pi: i64 = 0
    while pi < patch_keys.len() {
        let pk: str = patch_keys[pi]
        let pv: str = patch_vals_json[pi]
        let mut found: bool = false
        let mut ki: i64 = 0
        while ki < keys.len() {
            if str_eq(keys[ki], pk) {
                vals[ki] = pv
                found = true
                ki = keys.len()
            } else {
                ki = ki + 1
            }
        }
        if !found {
            keys.push(pk)
            vals.push(pv)
        }
        pi = pi + 1
    }
    let mut out: str = "{"
    let mut j: i64 = 0
    while j < keys.len() {
        if j > 0 { out = str_concat(out, ",") }
        out = str_concat(out, str_concat(json_quote(keys[j]), str_concat(":", vals[j])))
        j = j + 1
    }
    return str_concat(out, "}")
}

fn json_raw_to_cell(raw_in: str) -> str {
    let r: str = str_trim(raw_in)
    if str_len(r) == 0 || str_eq(r, "null") {
        return "null"
    }
    let n: i64 = str_len(r)
    if n >= 2 && str_eq(str_slice(r, 0, 1), "\"") && str_eq(str_slice(r, n - 1, n), "\"") {
        return r
    }
    return json_quote(r)
}

fn json_raw_to_plain(raw_in: str) -> str {
    let r: str = str_trim(raw_in)
    let n: i64 = str_len(r)
    if n >= 2 && str_eq(str_slice(r, 0, 1), "\"") && str_eq(str_slice(r, n - 1, n), "\"") {
        return str_slice(r, 1, n - 1)
    }
    return r
}

fn sql_get_doc_field_raw(doc: str, row_id: str, col: str) -> str {
    if str_eq(ascii_upper(col), "ID") {
        return json_quote(row_id)
    }
    let parsed: SqlPairList = json_parse_top_pairs(doc)
    let mut i: i64 = 0
    while i < parsed.keys.len() {
        if str_eq(parsed.keys[i], col) {
            return parsed.vals[i]
        }
        i = i + 1
    }
    return "null"
}

fn sql_ascii_cmp(a: str, b: str) -> i64 {
    let alpha: str = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
    let la: i64 = str_len(a)
    let lb: i64 = str_len(b)
    let mut lim: i64 = la
    if lb < lim { lim = lb }
    let mut i: i64 = 0
    while i < lim {
        let ca: str = str_slice(a, i, i + 1)
        let cb: str = str_slice(b, i, i + 1)
        if !str_eq(ca, cb) {
            let pa: i64 = find_char(alpha, ca, 0)
            let pb: i64 = find_char(alpha, cb, 0)
            if pa < pb { return -1 }
            return 1
        }
        i = i + 1
    }
    if la < lb { return -1 }
    if la > lb { return 1 }
    return 0
}

fn sql_compare_cells(raw_a: str, raw_b: str) -> i64 {
    let a: str = json_raw_to_plain(raw_a)
    let b: str = json_raw_to_plain(raw_b)
    let a_null: bool = str_len(a) == 0 || str_eq(a, "null")
    let b_null: bool = str_len(b) == 0 || str_eq(b, "null")
    if a_null && b_null { return 0 }
    if a_null { return 1 }
    if b_null { return -1 }
    if sql_is_int(a) && sql_is_int(b) {
        let ia: i64 = parse_i64(a)
        let ib: i64 = parse_i64(b)
        if ia < ib { return -1 }
        if ia > ib { return 1 }
        return 0
    }
    return sql_ascii_cmp(a, b)
}

fn sql_infer_pg_type(raw_val: str) -> str {
    let r: str = str_trim(raw_val)
    if str_eq(r, "true") || str_eq(r, "false") { return "boolean" }
    if sql_is_int(r) { return "bigint" }
    if sql_is_number(r) { return "double precision" }
    return "text"
}

fn sql_pg_type_oid(pg_type: str) -> i64 {
    if str_eq(pg_type, "boolean") { return 16 }
    if str_eq(pg_type, "bigint") { return 20 }
    if str_eq(pg_type, "integer") { return 23 }
    if str_eq(pg_type, "double precision") { return 701 }
    return 25
}

fn sql_pg_type_len(pg_type: str) -> i64 {
    if str_eq(pg_type, "boolean") { return 1 }
    if str_eq(pg_type, "bigint") { return 8 }
    if str_eq(pg_type, "integer") { return 4 }
    if str_eq(pg_type, "double precision") { return 8 }
    return -1
}

fn sql_table_oid(tbl: str) -> i64 {
    let mut h: i64 = 16384
    let n: i64 = str_len(tbl)
    let mut i: i64 = 0
    while i < n {
        let ch: str = str_slice(tbl, i, i + 1)
        let p: i64 = find_char("0123456789abcdefghijklmnopqrstuvwxyz_", ch, 0)
        h = h + (p + 1) * (i + 1) * 13
        i = i + 1
    }
    return h
}

fn sql_introspect_columns(db: StrataDb, tenant: str, as_pg_attr: bool) -> SqlExecResult
    uses [Clock]
{
    let scope_base: str = strata_scoped_key(tenant, "")
    let blen: i64 = str_len(scope_base)
    let mut rows: str = "["
    let mut count: i64 = 0
    let nt: i64 = nl_count(db.tables_nl)
    let mut ti: i64 = 0
    while ti < nt {
        let raw_t: str = str_trim(nl_at(db.tables_nl, ti))
        if str_starts_with(raw_t, scope_base) {
            let tbl: str = str_slice(raw_t, blen, str_len(raw_t))
            let ids: vec[str] = strata_table_matching_ids(db, tenant, tbl, "", "=", "")
            let mut cols_nl: str = "id"
            let mut type_map: map[str, str] = map[str, str]()
            let mut tm0: map[str, str] = type_map
            tm0.set("id", "text")
            type_map = tm0
            let mut ri: i64 = 0
            while ri < ids.len() && ri < 50 {
                let doc: str = strata_get(db, tenant, table_row_key(tbl, ids[ri])).unwrap_or("")
                let pairs: SqlPairList = json_parse_top_pairs(doc)
                let mut pi: i64 = 0
                while pi < pairs.keys.len() {
                    let k: str = pairs.keys[pi]
                    let v: str = pairs.vals[pi]
                    if !str_eq(k, "id") {
                        cols_nl = nl_add_unique(cols_nl, k)
                        if !type_map.has(k) {
                            let mut tm: map[str, str] = type_map
                            tm.set(k, sql_infer_pg_type(v))
                            type_map = tm
                        }
                    }
                    pi = pi + 1
                }
                ri = ri + 1
            }
            let nc: i64 = nl_count(cols_nl)
            let toid: i64 = sql_table_oid(tbl)
            let mut ci: i64 = 0
            while ci < nc {
                let cname: str = nl_at(cols_nl, ci)
                let pg_t: str = type_map.get(cname).unwrap_or("text")
                if count > 0 { rows = str_concat(rows, ",") }
                if as_pg_attr {
                    let mut r: str = "["
                    r = str_concat(r, json_quote(i64_to_str(toid)))
                    r = str_concat(r, str_concat(",", json_quote(cname)))
                    r = str_concat(r, str_concat(",", json_quote(i64_to_str(sql_pg_type_oid(pg_t)))))
                    r = str_concat(r, str_concat(",", json_quote(i64_to_str(sql_pg_type_len(pg_t)))))
                    r = str_concat(r, str_concat(",", json_quote(i64_to_str(ci + 1))))
                    r = str_concat(r, ",\"f\",\"f\",\"f\",\"\",\"\",\"-1\",")
                    r = str_concat(r, json_quote(pg_t))
                    r = str_concat(r, ",null]")
                    rows = str_concat(rows, r)
                } else {
                    let mut r: str = "[\"public\","
                    r = str_concat(r, json_quote(tbl))
                    r = str_concat(r, str_concat(",", json_quote(cname)))
                    r = str_concat(r, str_concat(",", json_quote(i64_to_str(ci + 1))))
                    r = str_concat(r, str_concat(",", json_quote(pg_t)))
                    r = str_concat(r, ",\"YES\",null]")
                    rows = str_concat(rows, r)
                }
                count = count + 1
                ci = ci + 1
            }
        }
        ti = ti + 1
    }
    rows = str_concat(rows, "]")
    if as_pg_attr {
        return sql_ok_table(db, "SELECT", "[\"attrelid\",\"attname\",\"atttypid\",\"attlen\",\"attnum\",\"attnotnull\",\"atthasdef\",\"attisdropped\",\"attidentity\",\"attgenerated\",\"atttypmod\",\"typname\",\"description\"]", rows, count)
    }
    return sql_ok_table(db, "SELECT", "[\"table_schema\",\"table_name\",\"column_name\",\"ordinal_position\",\"data_type\",\"is_nullable\",\"column_default\"]", rows, count)
}

fn sql_translate_create_table(db: StrataDb, tenant: str, q: str, up: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let mut rest: str = str_trim(str_slice(q, 13, str_len(q)))
    let mut rest_up: str = ascii_upper(rest)
    let mut if_not_exists: bool = false
    if str_starts_with(rest_up, "IF NOT EXISTS ") {
        if_not_exists = true
        rest = str_trim(str_slice(rest, 14, str_len(rest)))
        rest_up = ascii_upper(rest)
    }
    let _u: str = rest_up
    let lp: i64 = find_char(rest, "(", 0)
    let mut tbl: str = ""
    if lp >= 0 {
        let rp: i64 = find_char(rest, ")", lp + 1)
        if rp < 0 {
            return sql_err(db, 400, "42601", "unterminated column list in CREATE TABLE")
        }
        tbl = sql_strip_schema(str_trim(str_slice(rest, 0, lp)))
    } else {
        tbl = sql_strip_schema(rest)
    }
    if if_not_exists && strata_table_exists(db, tenant, tbl) {
        return sql_ok_tag(db, "CREATE TABLE", 0, "{\"ok\":true,\"existed\":true}")
    }
    let cr: res[StrataDb, str] = strata_create_table(db, tenant, tbl)
    match cr {
        Ok(next_db) => return sql_ok_tag(next_db, "CREATE TABLE", 0, str_concat(str_concat("{\"ok\":true,\"table\":", json_quote(tbl)), "}")),
        Err(e) => return sql_err(db, 400, "42601", e),
    }
}

fn sql_translate_drop_table(db: StrataDb, tenant: str, q: str, up: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let mut rest: str = str_trim(str_slice(q, 11, str_len(q)))
    let rest_up: str = ascii_upper(rest)
    let mut if_exists: bool = false
    if str_starts_with(rest_up, "IF EXISTS ") {
        if_exists = true
        rest = str_trim(str_slice(rest, 10, str_len(rest)))
    }
    let tbl: str = sql_strip_schema(rest)
    if if_exists && !strata_table_exists(db, tenant, tbl) {
        return sql_ok_tag(db, "DROP TABLE", 0, "{\"ok\":true,\"dropped\":false}")
    }
    let dr: res[StrataDb, str] = strata_drop_table(db, tenant, tbl)
    match dr {
        Ok(next_db) => return sql_ok_tag(next_db, "DROP TABLE", 0, str_concat(str_concat("{\"ok\":true,\"dropped\":", json_quote(tbl)), "}")),
        Err(e) => return sql_err(db, 404, "42P01", e),
    }
}

fn sql_is_simple_where(w_raw: str) -> bool {
    let w: str = str_trim(w_raw)
    if str_len(w) == 0 { return true }
    let up: str = ascii_upper(w)
    if sql_find_kw_outside_quotes(up, " AND ", 0) >= 0 { return false }
    if sql_find_kw_outside_quotes(up, " OR ", 0) >= 0 { return false }
    if sql_find_kw_outside_quotes(up, " IN ", 0) >= 0 { return false }
    if sql_find_kw_outside_quotes(up, " IN(", 0) >= 0 { return false }
    if sql_find_kw_outside_quotes(up, " LIKE ", 0) >= 0 { return false }
    if sql_find_kw_outside_quotes(up, " ILIKE ", 0) >= 0 { return false }
    if sql_find_kw_outside_quotes(up, " BETWEEN ", 0) >= 0 { return false }
    if sql_find_kw_outside_quotes(up, " IS NULL", 0) >= 0 { return false }
    if sql_find_kw_outside_quotes(up, " IS NOT NULL", 0) >= 0 { return false }
    if find_char(w, "(", 0) >= 0 { return false }
    return true
}

fn sql_like_match(text_in: str, pat_in: str, case_insensitive: bool) -> bool {
    let mut text: str = text_in
    let mut pat: str = pat_in
    if case_insensitive {
        text = ascii_upper(text_in)
        pat = ascii_upper(pat_in)
    }
    let tn: i64 = str_len(text)
    let pn: i64 = str_len(pat)
    let mut ti: i64 = 0
    let mut pi: i64 = 0
    let mut star_idx: i64 = -1
    let mut match_idx: i64 = 0
    while ti < tn {
        if pi < pn && (str_eq(str_slice(pat, pi, pi + 1), "_") || str_eq(str_slice(pat, pi, pi + 1), str_slice(text, ti, ti + 1))) {
            ti = ti + 1
            pi = pi + 1
        } else if pi < pn && str_eq(str_slice(pat, pi, pi + 1), "%") {
            star_idx = pi
            match_idx = ti
            pi = pi + 1
        } else if star_idx >= 0 {
            pi = star_idx + 1
            match_idx = match_idx + 1
            ti = match_idx
        } else {
            return false
        }
    }
    while pi < pn && str_eq(str_slice(pat, pi, pi + 1), "%") {
        pi = pi + 1
    }
    return pi == pn
}

fn sql_strip_outer_parens(s_in: str) -> str {
    let mut s: str = str_trim(s_in)
    let mut keep: bool = true
    while keep && str_len(s) >= 2 && str_eq(str_slice(s, 0, 1), "(") && str_eq(str_slice(s, str_len(s) - 1, str_len(s)), ")") {
        let n: i64 = str_len(s)
        let mut depth: i64 = 0
        let mut in_sq: bool = false
        let mut in_dq: bool = false
        let mut wraps_all: bool = true
        let mut i: i64 = 0
        while i < n {
            let ch: str = str_slice(s, i, i + 1)
            if str_eq(ch, "'") && !in_dq {
                in_sq = !in_sq
            } else if str_eq(ch, "\"") && !in_sq {
                in_dq = !in_dq
            } else if !in_sq && !in_dq {
                if str_eq(ch, "(") { depth = depth + 1 }
                else if str_eq(ch, ")") {
                    depth = depth - 1
                    if depth == 0 && i < n - 1 {
                        wraps_all = false
                    }
                }
            }
            i = i + 1
        }
        if wraps_all && depth == 0 {
            s = str_trim(str_slice(s, 1, n - 1))
        } else {
            keep = false
        }
    }
    return s
}

fn sql_split_logical_top(s: str, kw_upper: str) -> vec[str] {
    let mut out: vec[str] = vec[str]()
    let up: str = ascii_upper(s)
    let n: i64 = str_len(s)
    let kl: i64 = str_len(kw_upper)
    let is_and: bool = str_eq(kw_upper, " AND ")
    let mut in_sq: bool = false
    let mut in_dq: bool = false
    let mut depth: i64 = 0
    let mut in_between: bool = false
    let mut start: i64 = 0
    let mut i: i64 = 0
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        if str_eq(ch, "'") && !in_dq {
            if in_sq && i + 1 < n && str_eq(str_slice(s, i + 1, i + 2), "'") {
                i = i + 2
            } else {
                in_sq = !in_sq
                i = i + 1
            }
        } else if str_eq(ch, "\"") && !in_sq {
            in_dq = !in_dq
            i = i + 1
        } else if !in_sq && !in_dq {
            if str_eq(ch, "(") {
                depth = depth + 1
                i = i + 1
            } else if str_eq(ch, ")") {
                if depth > 0 { depth = depth - 1 }
                i = i + 1
            } else if depth == 0 && is_and && i + 9 <= n && str_eq(str_slice(up, i, i + 9), " BETWEEN ") {
                in_between = true
                i = i + 9
            } else if depth == 0 && i + kl <= n && str_eq(str_slice(up, i, i + kl), kw_upper) {
                if is_and && in_between {
                    in_between = false
                    i = i + kl
                } else {
                    out.push(str_trim(str_slice(s, start, i)))
                    i = i + kl
                    start = i
                }
            } else {
                i = i + 1
            }
        } else {
            i = i + 1
        }
    }
    let tail: str = str_trim(str_slice(s, start, n))
    if str_len(tail) > 0 {
        out.push(tail)
    }
    return out
}

fn sql_eval_atom_raw(raw_val: str, atom_op: str, rhs: str) -> bool {
    let v_null: bool = str_eq(raw_val, "null")
    if str_eq(atom_op, "IS NULL") { return v_null }
    if str_eq(atom_op, "IS NOT NULL") { return !v_null }
    if str_eq(atom_op, "LIKE") {
        if v_null { return false }
        return sql_like_match(json_raw_to_plain(raw_val), sql_unquote(rhs), false)
    }
    if str_eq(atom_op, "NOT LIKE") {
        if v_null { return false }
        return !sql_like_match(json_raw_to_plain(raw_val), sql_unquote(rhs), false)
    }
    if str_eq(atom_op, "ILIKE") {
        if v_null { return false }
        return sql_like_match(json_raw_to_plain(raw_val), sql_unquote(rhs), true)
    }
    if str_eq(atom_op, "NOT ILIKE") {
        if v_null { return false }
        return !sql_like_match(json_raw_to_plain(raw_val), sql_unquote(rhs), true)
    }
    if str_eq(atom_op, "IN") || str_eq(atom_op, "NOT IN") {
        let lp: i64 = find_char(rhs, "(", 0)
        let rp: i64 = find_char(rhs, ")", lp + 1)
        if lp < 0 || rp < 0 { return false }
        let items: vec[str] = sql_split_csv(str_slice(rhs, lp + 1, rp))
        let plain: str = json_raw_to_plain(raw_val)
        let mut found: bool = false
        let mut k: i64 = 0
        while k < items.len() {
            if !v_null && str_eq(plain, sql_unquote(items[k])) {
                found = true
            }
            k = k + 1
        }
        if str_eq(atom_op, "IN") { return found }
        return !found
    }
    if str_eq(atom_op, "BETWEEN") || str_eq(atom_op, "NOT BETWEEN") {
        if v_null { return false }
        let ap: i64 = sql_find_kw_outside_quotes(rhs, " AND ", 0)
        if ap < 0 { return false }
        let lo_v: str = sql_unquote(str_trim(str_slice(rhs, 0, ap)))
        let hi_v: str = sql_unquote(str_trim(str_slice(rhs, ap + 5, str_len(rhs))))
        let in_r: bool = sql_compare_cells(raw_val, json_quote(lo_v)) >= 0 && sql_compare_cells(raw_val, json_quote(hi_v)) <= 0
        if str_eq(atom_op, "BETWEEN") { return in_r }
        return !in_r
    }
    return sql_where_matches_raw(raw_val, atom_op, sql_unquote(rhs))
}

fn sql_split_atom(atom_in: str) -> vec[str] {
    let a: str = sql_strip_outer_parens(atom_in)
    let up: str = ascii_upper(a)
    let mut out: vec[str] = vec[str]()

    let p_isnn: i64 = sql_find_kw_outside_quotes(up, " IS NOT NULL", 0)
    if p_isnn > 0 && p_isnn + 12 == str_len(a) {
        out.push(sql_unquote(str_trim(str_slice(a, 0, p_isnn))))
        out.push("IS NOT NULL")
        out.push("")
        return out
    }
    let p_isn: i64 = sql_find_kw_outside_quotes(up, " IS NULL", 0)
    if p_isn > 0 && p_isn + 8 == str_len(a) {
        out.push(sql_unquote(str_trim(str_slice(a, 0, p_isn))))
        out.push("IS NULL")
        out.push("")
        return out
    }
    let p_nb: i64 = sql_find_kw_outside_quotes(a, " NOT BETWEEN ", 0)
    if p_nb > 0 {
        out.push(sql_unquote(str_trim(str_slice(a, 0, p_nb))))
        out.push("NOT BETWEEN")
        out.push(str_trim(str_slice(a, p_nb + 13, str_len(a))))
        return out
    }
    let p_b: i64 = sql_find_kw_outside_quotes(a, " BETWEEN ", 0)
    if p_b > 0 {
        out.push(sql_unquote(str_trim(str_slice(a, 0, p_b))))
        out.push("BETWEEN")
        out.push(str_trim(str_slice(a, p_b + 9, str_len(a))))
        return out
    }
    let p_nin: i64 = sql_find_kw_outside_quotes(a, " NOT IN ", 0)
    if p_nin > 0 {
        out.push(sql_unquote(str_trim(str_slice(a, 0, p_nin))))
        out.push("NOT IN")
        out.push(str_trim(str_slice(a, p_nin + 8, str_len(a))))
        return out
    }
    let p_in: i64 = sql_find_kw_outside_quotes(a, " IN ", 0)
    if p_in > 0 {
        out.push(sql_unquote(str_trim(str_slice(a, 0, p_in))))
        out.push("IN")
        out.push(str_trim(str_slice(a, p_in + 4, str_len(a))))
        return out
    }
    let p_nilike: i64 = sql_find_kw_outside_quotes(a, " NOT ILIKE ", 0)
    if p_nilike > 0 {
        out.push(sql_unquote(str_trim(str_slice(a, 0, p_nilike))))
        out.push("NOT ILIKE")
        out.push(str_trim(str_slice(a, p_nilike + 11, str_len(a))))
        return out
    }
    let p_ilike: i64 = sql_find_kw_outside_quotes(a, " ILIKE ", 0)
    if p_ilike > 0 {
        out.push(sql_unquote(str_trim(str_slice(a, 0, p_ilike))))
        out.push("ILIKE")
        out.push(str_trim(str_slice(a, p_ilike + 7, str_len(a))))
        return out
    }
    let p_nlike: i64 = sql_find_kw_outside_quotes(a, " NOT LIKE ", 0)
    if p_nlike > 0 {
        out.push(sql_unquote(str_trim(str_slice(a, 0, p_nlike))))
        out.push("NOT LIKE")
        out.push(str_trim(str_slice(a, p_nlike + 10, str_len(a))))
        return out
    }
    let p_like: i64 = sql_find_kw_outside_quotes(a, " LIKE ", 0)
    if p_like > 0 {
        out.push(sql_unquote(str_trim(str_slice(a, 0, p_like))))
        out.push("LIKE")
        out.push(str_trim(str_slice(a, p_like + 6, str_len(a))))
        return out
    }
    let w: SqlWhere = sql_parse_where_clause(a)
    if w.ok && str_len(w.field) > 0 {
        out.push(w.field)
        out.push(w.op)
        out.push(w.val)
    }
    return out
}

fn sql_eval_where_row(rs: SqlRowSet, idx: i64, expr_in: str) -> bool {
    let e: str = sql_strip_outer_parens(expr_in)
    if str_len(e) == 0 { return true }
    let or_parts: vec[str] = sql_split_logical_top(e, " OR ")
    if or_parts.len() > 1 {
        let mut i: i64 = 0
        while i < or_parts.len() {
            if sql_eval_where_row(rs, idx, or_parts[i]) {
                return true
            }
            i = i + 1
        }
        return false
    }
    let and_parts: vec[str] = sql_split_logical_top(e, " AND ")
    if and_parts.len() > 1 {
        let mut i: i64 = 0
        while i < and_parts.len() {
            if !sql_eval_where_row(rs, idx, and_parts[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }
    let parts: vec[str] = sql_split_atom(e)
    if parts.len() != 3 { return false }
    let raw_v: str = sql_row_get_raw(rs, idx, parts[0])
    return sql_eval_atom_raw(raw_v, parts[1], parts[2])
}

fn sql_eval_where_doc(tbl: str, row_id: str, doc: str, where_raw: str) -> bool {
    if str_len(str_trim(where_raw)) == 0 { return true }
    let mut lids: vec[str] = vec[str]()
    let mut ldocs: vec[str] = vec[str]()
    let mut rids: vec[str] = vec[str]()
    let mut rdocs: vec[str] = vec[str]()
    lids.push(row_id)
    ldocs.push(doc)
    rids.push("")
    rdocs.push("")
    let rs: SqlRowSet = SqlRowSet {
        left_tbl: tbl, left_alias: "", right_tbl: "", right_alias: "",
        left_ids: lids, left_docs: ldocs, right_ids: rids, right_docs: rdocs,
    }
    return sql_eval_where_row(rs, 0, where_raw)
}

fn sql_eval_having_row(col_names: vec[str], proj_items: vec[SqlProjItem], row_vals: vec[str], expr_in: str) -> bool {
    let e: str = sql_strip_outer_parens(expr_in)
    if str_len(e) == 0 { return true }
    let or_parts: vec[str] = sql_split_logical_top(e, " OR ")
    if or_parts.len() > 1 {
        let mut i: i64 = 0
        while i < or_parts.len() {
            if sql_eval_having_row(col_names, proj_items, row_vals, or_parts[i]) {
                return true
            }
            i = i + 1
        }
        return false
    }
    let and_parts: vec[str] = sql_split_logical_top(e, " AND ")
    if and_parts.len() > 1 {
        let mut i: i64 = 0
        while i < and_parts.len() {
            if !sql_eval_having_row(col_names, proj_items, row_vals, and_parts[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }
    let parts: vec[str] = sql_split_atom(e)
    if parts.len() != 3 { return false }
    let target_lhs: str = ascii_upper(str_trim(parts[0]))
    let mut raw_v: str = "null"
    let mut found: bool = false
    let mut ci: i64 = 0
    while ci < col_names.len() && !found {
        if str_eq(ascii_upper(col_names[ci]), target_lhs) {
            raw_v = row_vals[ci]
            found = true
        } else if ci < proj_items.len() && str_eq(ascii_upper(proj_items[ci].expr), target_lhs) {
            raw_v = row_vals[ci]
            found = true
        }
        ci = ci + 1
    }
    return sql_eval_atom_raw(raw_v, parts[1], parts[2])
}

fn sql_split_value_tuples(s: str) -> vec[str] {
    let mut tuples: vec[str] = vec[str]()
    let n: i64 = str_len(s)
    let mut i: i64 = 0
    let mut in_sq: bool = false
    let mut in_dq: bool = false
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        if str_eq(ch, "'") && !in_dq {
            in_sq = !in_sq
            i = i + 1
        } else if str_eq(ch, "\"") && !in_sq {
            in_dq = !in_dq
            i = i + 1
        } else if !in_sq && !in_dq && str_eq(ch, "(") {
            let start: i64 = i + 1
            let mut depth: i64 = 1
            i = i + 1
            while i < n && depth > 0 {
                let c2: str = str_slice(s, i, i + 1)
                if str_eq(c2, "'") && !in_dq {
                    if in_sq && i + 1 < n && str_eq(str_slice(s, i + 1, i + 2), "'") {
                        i = i + 2
                    } else {
                        in_sq = !in_sq
                        i = i + 1
                    }
                } else if str_eq(c2, "\"") && !in_sq {
                    in_dq = !in_dq
                    i = i + 1
                } else if !in_sq && !in_dq {
                    if str_eq(c2, "(") { depth = depth + 1 }
                    else if str_eq(c2, ")") { depth = depth - 1 }
                    i = i + 1
                } else {
                    i = i + 1
                }
            }
            if depth == 0 {
                tuples.push(str_slice(s, start, i - 1))
            }
        } else {
            i = i + 1
        }
    }
    return tuples
}

fn sql_translate_insert(db: StrataDb, tenant: str, q: str, up: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    if str_contains(up, " ID ") && str_contains(up, " VALUE ") {
        let out: NqlExecResult = strata_exec_nql(db, tenant, q)
        if !out.res.ok {
            return sql_err(out.db, out.res.status, "42601", out.res.err)
        }
        return sql_ok_tag(out.db, "INSERT", 1, out.res.body_json)
    }
    let after_into: str = str_trim(str_slice(q, 12, str_len(q)))
    let lp1: i64 = find_char(after_into, "(", 0)
    let rp1: i64 = find_char(after_into, ")", lp1 + 1)
    if lp1 < 0 || rp1 < 0 {
        return sql_err(db, 400, "42601", "expected INSERT INTO <table> (<cols>) VALUES (<vals>)")
    }
    let tbl: str = sql_strip_schema(str_trim(str_slice(after_into, 0, lp1)))
    let cols_raw: str = str_slice(after_into, lp1 + 1, rp1)
    let rest: str = str_trim(str_slice(after_into, rp1 + 1, str_len(after_into)))
    if !str_starts_with(ascii_upper(rest), "VALUES") {
        return sql_err(db, 400, "42601", "expected VALUES clause in INSERT")
    }
    let mut after_vals: str = str_trim(str_slice(rest, 6, str_len(rest)))

    // Optional UPSERT: ON CONFLICT [(col)] DO NOTHING | DO UPDATE SET ...
    let mut has_conflict: bool = false
    let mut conflict_col: str = "id"
    let mut do_update: bool = false
    let mut upd_keys: vec[str] = vec[str]()
    let mut upd_exprs: vec[str] = vec[str]()
    let oc_pos: i64 = sql_find_kw_outside_quotes(after_vals, " ON CONFLICT", 0)
    if oc_pos >= 0 {
        has_conflict = true
        let oc_tail: str = str_trim(str_slice(after_vals, oc_pos + 12, str_len(after_vals)))
        after_vals = str_trim(str_slice(after_vals, 0, oc_pos))
        if str_starts_with(oc_tail, "(") {
            let rp_c: i64 = find_char(oc_tail, ")", 1)
            if rp_c > 1 {
                conflict_col = sql_unquote(str_trim(str_slice(oc_tail, 1, rp_c)))
            }
        }
        let oc_up: str = ascii_upper(oc_tail)
        if str_contains(oc_up, "DO UPDATE SET ") {
            do_update = true
            let set_p: i64 = sql_find_kw_outside_quotes(oc_tail, " SET ", 0)
            let set_raw: str = str_trim(str_slice(oc_tail, set_p + 5, str_len(oc_tail)))
            let assigns: vec[str] = sql_split_csv(set_raw)
            let mut ai: i64 = 0
            while ai < assigns.len() {
                let eq_p: i64 = find_char(assigns[ai], "=", 0)
                if eq_p > 0 {
                    upd_keys.push(sql_unquote(str_trim(str_slice(assigns[ai], 0, eq_p))))
                    upd_exprs.push(str_trim(str_slice(assigns[ai], eq_p + 1, str_len(assigns[ai]))))
                }
                ai = ai + 1
            }
        }
    }

    let tuples: vec[str] = sql_split_value_tuples(after_vals)
    if tuples.len() == 0 {
        return sql_err(db, 400, "42601", "expected parenthesized VALUES list")
    }
    let cols: vec[str] = sql_split_csv(cols_raw)
    if cols.len() == 0 {
        return sql_err(db, 400, "42601", "empty column list in INSERT")
    }
    let mut db_cur: StrataDb = db
    if !strata_table_exists(db_cur, tenant, tbl) {
        let mk: res[StrataDb, str] = strata_create_table(db_cur, tenant, tbl)
        match mk {
            Ok(nd) => { db_cur = nd }
            Err(e) => { return sql_err(db_cur, 400, "42601", e) }
        }
    }
    let mut affected: i64 = 0
    let mut last_id: str = ""
    let mut ti: i64 = 0
    while ti < tuples.len() {
        let vals: vec[str] = sql_split_csv(tuples[ti])
        if cols.len() != vals.len() {
            return sql_err(db_cur, 400, "42601", "INSERT column count does not match VALUES count")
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
            if i > 0 { j = str_concat(j, ",") }
            j = str_concat(j, str_concat(json_quote(c), str_concat(":", v_json)))
            i = i + 1
        }
        j = str_concat(j, "}")
        if str_len(doc_id) == 0 {
            doc_id = str_concat("r", i64_to_str(db_cur.seq + 1))
        }
        last_id = doc_id

        // Conflict resolution check
        let mut existing_id: str = ""
        if has_conflict {
            if str_eq(ascii_upper(conflict_col), "ID") {
                if strata_get(db_cur, tenant, table_row_key(tbl, doc_id)).is_some() {
                    existing_id = doc_id
                }
            } else {
                let cval: str = json_raw_to_plain(sql_get_doc_field_raw(j, doc_id, conflict_col))
                let hits: vec[str] = strata_table_matching_ids(db_cur, tenant, tbl, conflict_col, "=", cval)
                if hits.len() > 0 {
                    existing_id = hits[0]
                }
            }
        }

        if str_len(existing_id) > 0 {
            if do_update {
                let old_doc: str = strata_get(db_cur, tenant, table_row_key(tbl, existing_id)).unwrap_or("{}")
                let mut pkeys: vec[str] = vec[str]()
                let mut pvals: vec[str] = vec[str]()
                let mut ui: i64 = 0
                while ui < upd_keys.len() {
                    let rhs_raw: str = upd_exprs[ui]
                    let rhs_up: str = ascii_upper(rhs_raw)
                    pkeys.push(upd_keys[ui])
                    if str_starts_with(rhs_up, "EXCLUDED.") {
                        let ex_col: str = sql_unquote(str_slice(rhs_raw, 9, str_len(rhs_raw)))
                        pvals.push(sql_get_doc_field_raw(j, doc_id, ex_col))
                    } else {
                        pvals.push(sql_scalar_to_json(rhs_raw))
                    }
                    ui = ui + 1
                }
                let merged: str = json_obj_merge(old_doc, pkeys, pvals)
                let ur: res[StrataDb, str] = strata_update_doc(db_cur, tenant, tbl, existing_id, merged)
                match ur {
                    Ok(nd) => {
                        db_cur = nd
                        affected = affected + 1
                    }
                    Err(e) => return sql_err(db_cur, 400, "22000", e),
                }
            }
        } else {
            let ins: res[StrataDb, str] = strata_table_insert(db_cur, tenant, tbl, doc_id, j)
            match ins {
                Ok(nd) => {
                    db_cur = nd
                    affected = affected + 1
                }
                Err(e) => return sql_err(db_cur, 400, "22000", e),
            }
        }
        ti = ti + 1
    }
    return sql_ok_tag(db_cur, "INSERT", affected, str_concat(str_concat("{\"ok\":true,\"id\":", json_quote(last_id)), str_concat(",\"inserted\":", str_concat(i64_to_str(affected), "}"))))
}

fn sql_translate_update(db_in: StrataDb, tenant: str, q: str, up: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let mut db: StrataDb = db_in
    let rest: str = str_trim(str_slice(q, 7, str_len(q)))
    let set_pos: i64 = sql_find_kw_outside_quotes(rest, " SET ", 0)
    if set_pos < 0 {
        return sql_err(db, 400, "42601", "expected UPDATE <table> SET <col> = <val>")
    }
    let _u: str = up
    let tbl: str = sql_strip_schema(str_trim(str_slice(rest, 0, set_pos)))
    if !strata_table_exists(db, tenant, tbl) {
        return sql_err(db, 404, "42P01", str_concat("table does not exist: ", tbl))
    }
    let after_set: str = str_trim(str_slice(rest, set_pos + 5, str_len(rest)))
    let w_pos: i64 = sql_find_kw_outside_quotes(after_set, " WHERE ", 0)
    let mut set_raw: str = after_set
    let mut where_raw: str = ""
    if w_pos >= 0 {
        set_raw = str_trim(str_slice(after_set, 0, w_pos))
        where_raw = str_trim(str_slice(after_set, w_pos + 7, str_len(after_set)))
    }
    let assigns: vec[str] = sql_split_csv(set_raw)
    if assigns.len() == 0 {
        return sql_err(db, 400, "42601", "empty SET clause in UPDATE")
    }
    let mut patch_keys: vec[str] = vec[str]()
    let mut patch_vals: vec[str] = vec[str]()
    let mut ai: i64 = 0
    while ai < assigns.len() {
        let a: str = assigns[ai]
        let eq_p: i64 = find_char(a, "=", 0)
        if eq_p < 0 {
            return sql_err(db, 400, "42601", "expected col = val in SET clause")
        }
        let col: str = sql_unquote(str_trim(str_slice(a, 0, eq_p)))
        let val_json: str = sql_scalar_to_json(str_slice(a, eq_p + 1, str_len(a)))
        patch_keys.push(col)
        patch_vals.push(val_json)
        ai = ai + 1
    }
    let mut ids: vec[str] = vec[str]()
    if sql_is_simple_where(where_raw) {
        let w: SqlWhere = sql_parse_where_clause(where_raw)
        if !w.ok {
            return sql_err(db, 400, "42601", w.err)
        }
        ids = strata_table_matching_ids(db, tenant, tbl, w.field, w.op, w.val)
    } else {
        let all_ids: vec[str] = strata_table_matching_ids(db, tenant, tbl, "", "=", "")
        let mut wi: i64 = 0
        while wi < all_ids.len() {
            let rid: str = all_ids[wi]
            let rdoc: str = strata_get(db, tenant, table_row_key(tbl, rid)).unwrap_or("{}")
            if sql_eval_where_doc(tbl, rid, rdoc, where_raw) {
                ids.push(rid)
            }
            wi = wi + 1
        }
    }
    let mut updated: i64 = 0
    let mut i: i64 = 0
    while i < ids.len() {
        let id: str = ids[i]
        let doc: str = strata_get(db, tenant, table_row_key(tbl, id)).unwrap_or("{}")
        let merged: str = json_obj_merge(doc, patch_keys, patch_vals)
        let ur: res[StrataDb, str] = strata_update_doc(db, tenant, tbl, id, merged)
        match ur {
            Ok(nd) => {
                db = nd
                updated = updated + 1
            }
            Err(e) => return sql_err(db, 500, "XX000", e),
        }
        i = i + 1
    }
    return sql_ok_tag(db, "UPDATE", updated, str_concat(str_concat("{\"ok\":true,\"updated\":", i64_to_str(updated)), "}"))
}

fn sql_translate_delete(db_in: StrataDb, tenant: str, q: str, up: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let mut db: StrataDb = db_in
    if str_contains(up, " ID ") && !str_contains(up, " WHERE ") {
        let out: NqlExecResult = strata_exec_nql(db, tenant, q)
        if !out.res.ok {
            return sql_err(out.db, out.res.status, "42P01", out.res.err)
        }
        return sql_ok_tag(out.db, "DELETE", 1, out.res.body_json)
    }
    let rest: str = str_trim(str_slice(q, 12, str_len(q)))
    let w_pos: i64 = sql_find_kw_outside_quotes(rest, " WHERE ", 0)
    if w_pos < 0 {
        return sql_err(db, 400, "42601", "expected DELETE FROM <table> WHERE <field> <op> <val>")
    }
    let tbl: str = sql_strip_schema(str_trim(str_slice(rest, 0, w_pos)))
    if !strata_table_exists(db, tenant, tbl) {
        return sql_err(db, 404, "42P01", str_concat("table does not exist: ", tbl))
    }
    let where_raw: str = str_trim(str_slice(rest, w_pos + 7, str_len(rest)))
    let mut ids: vec[str] = vec[str]()
    if sql_is_simple_where(where_raw) {
        let w: SqlWhere = sql_parse_where_clause(where_raw)
        if !w.ok {
            return sql_err(db, 400, "42601", w.err)
        }
        ids = strata_table_matching_ids(db, tenant, tbl, w.field, w.op, w.val)
    } else {
        let all_ids: vec[str] = strata_table_matching_ids(db, tenant, tbl, "", "=", "")
        let mut wi: i64 = 0
        while wi < all_ids.len() {
            let rid: str = all_ids[wi]
            let rdoc: str = strata_get(db, tenant, table_row_key(tbl, rid)).unwrap_or("{}")
            if sql_eval_where_doc(tbl, rid, rdoc, where_raw) {
                ids.push(rid)
            }
            wi = wi + 1
        }
    }
    let mut deleted: i64 = 0
    let mut i: i64 = 0
    while i < ids.len() {
        let dr: res[StrataDb, str] = strata_table_delete(db, tenant, tbl, ids[i])
        match dr {
            Ok(nd) => {
                db = nd
                deleted = deleted + 1
            }
            Err(e) => return sql_err(db, 500, "XX000", e),
        }
        i = i + 1
    }
    return sql_ok_tag(db, "DELETE", deleted, str_concat(str_concat("{\"ok\":true,\"deleted\":", i64_to_str(deleted)), "}"))
}

fn sql_translate_create_index(db: StrataDb, tenant: str, q: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let up: str = ascii_upper(q)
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
            if str_eq(str_slice(before_lp, i, i + 1), " ") { last_sp = i + 1 }
            i = i + 1
        }
        let tbl: str = sql_strip_schema(str_trim(str_slice(before_lp, last_sp, str_len(before_lp))))
        let ir: res[StrataDb, str] = strata_create_index(db, tenant, tbl, field)
        match ir {
            Ok(next_db) => return sql_ok_tag(next_db, "CREATE INDEX", 0, "{\"ok\":true}"),
            Err(e) => return sql_err(db, 400, "42601", e),
        }
    }
    let out: NqlExecResult = strata_exec_nql(db, tenant, q)
    if !out.res.ok {
        return sql_err(out.db, out.res.status, "42601", out.res.err)
    }
    return sql_ok_tag(out.db, "CREATE INDEX", 0, out.res.body_json)
}

fn sql_translate_drop_index(db: StrataDb, tenant: str, q: str, up: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let _u: str = up
    let mut rest: str = str_trim(str_slice(q, 11, str_len(q)))
    let mut if_exists: bool = false
    if str_starts_with(ascii_upper(rest), "IF EXISTS ") {
        if_exists = true
        rest = str_trim(str_slice(rest, 10, str_len(rest)))
    }
    // Native StrataQL: DROP INDEX <table> <field>
    if find_char(rest, " ", 0) >= 0 {
        let sp: i64 = find_char(rest, " ", 0)
        let tbl: str = str_trim(str_slice(rest, 0, sp))
        let fld: str = str_trim(str_slice(rest, sp + 1, str_len(rest)))
        let dr: res[StrataDb, str] = strata_drop_index(db, tenant, tbl, fld)
        match dr {
            Ok(nd) => return sql_ok_tag(nd, "DROP INDEX", 0, "{\"ok\":true}"),
            Err(e) => {
                if if_exists { return sql_ok_tag(db, "DROP INDEX", 0, "{\"ok\":true,\"dropped\":false}") }
                return sql_err(db, 404, "42704", e)
            }
        }
    }
    let name: str = sql_unquote(rest)
    // Match against tenant-scoped indexes (table.field, table_field, idx_table_field)
    let scope_base: str = strata_scoped_key(tenant, "")
    let blen: i64 = str_len(scope_base)
    let total: i64 = nl_count(db.indexes_nl)
    let mut i: i64 = 0
    while i < total {
        let raw_spec: str = str_trim(nl_at(db.indexes_nl, i))
        if str_starts_with(raw_spec, scope_base) {
            let local_spec: str = str_slice(raw_spec, blen, str_len(raw_spec))
            let dot: i64 = find_char(local_spec, ".", 0)
            if dot >= 0 {
                let t: str = str_slice(local_spec, 0, dot)
                let f: str = str_slice(local_spec, dot + 1, str_len(local_spec))
                let under: str = str_concat(str_concat(t, "_"), f)
                let idx_name: str = str_concat("idx_", under)
                if str_eq(name, local_spec) || str_eq(name, under) || str_eq(name, idx_name) {
                    let dr: res[StrataDb, str] = strata_drop_index(db, tenant, t, f)
                    match dr {
                        Ok(nd) => return sql_ok_tag(nd, "DROP INDEX", 0, str_concat(str_concat("{\"ok\":true,\"dropped\":", json_quote(local_spec)), "}")),
                        Err(e) => return sql_err(db, 400, "42704", e),
                    }
                }
            }
        }
        i = i + 1
    }
    if if_exists {
        return sql_ok_tag(db, "DROP INDEX", 0, "{\"ok\":true,\"dropped\":false}")
    }
    return sql_err(db, 404, "42704", str_concat("index does not exist: ", name))
}

fn sql_split_ws_tokens(s: str) -> vec[str] {
    let mut out: vec[str] = vec[str]()
    let n: i64 = str_len(s)
    let mut i: i64 = 0
    while i < n {
        while i < n && (str_eq(str_slice(s, i, i + 1), " ") || str_eq(str_slice(s, i, i + 1), "\t") || str_eq(str_slice(s, i, i + 1), "\n") || str_eq(str_slice(s, i, i + 1), "\r")) {
            i = i + 1
        }
        let start: i64 = i
        while i < n && !str_eq(str_slice(s, i, i + 1), " ") && !str_eq(str_slice(s, i, i + 1), "\t") && !str_eq(str_slice(s, i, i + 1), "\n") && !str_eq(str_slice(s, i, i + 1), "\r") {
            i = i + 1
        }
        if i > start {
            out.push(str_slice(s, start, i))
        }
    }
    return out
}

fn sql_parse_proj_item(raw_in: str) -> SqlProjItem {
    let raw: str = str_trim(raw_in)
    let mut expr: str = raw
    let mut alias: str = ""
    let as_pos: i64 = sql_find_kw_outside_quotes(raw, " AS ", 0)
    if as_pos >= 0 {
        expr = str_trim(str_slice(raw, 0, as_pos))
        alias = sql_unquote(str_trim(str_slice(raw, as_pos + 4, str_len(raw))))
    }
    let up_e: str = ascii_upper(expr)
    let lp: i64 = find_char(expr, "(", 0)
    let rp: i64 = find_char(expr, ")", lp + 1)
    let mut agg_fn: str = ""
    let mut agg_arg: str = ""
    if lp > 0 && rp == str_len(expr) - 1 {
        let fn_name: str = str_trim(str_slice(up_e, 0, lp))
        if str_eq(fn_name, "COUNT") || str_eq(fn_name, "SUM") || str_eq(fn_name, "AVG") || str_eq(fn_name, "MIN") || str_eq(fn_name, "MAX") {
            agg_fn = fn_name
            agg_arg = str_trim(str_slice(expr, lp + 1, rp))
        }
    }
    if str_len(alias) == 0 {
        if str_len(agg_fn) > 0 {
            if str_eq(agg_fn, "COUNT") { alias = "count" }
            else if str_eq(agg_fn, "SUM") { alias = "sum" }
            else if str_eq(agg_fn, "AVG") { alias = "avg" }
            else if str_eq(agg_fn, "MIN") { alias = "min" }
            else { alias = "max" }
        } else {
            let dot: i64 = find_char(expr, ".", 0)
            if dot >= 0 {
                alias = sql_unquote(str_slice(expr, dot + 1, str_len(expr)))
            } else {
                alias = sql_unquote(expr)
            }
        }
    }
    return SqlProjItem { expr: expr, alias: alias, agg_fn: agg_fn, agg_arg: agg_arg }
}

fn sql_parse_tbl_and_alias(spec_in: str) -> SqlPairList {
    let toks: vec[str] = sql_split_ws_tokens(spec_in)
    let mut keys: vec[str] = vec[str]()
    let mut vals: vec[str] = vec[str]()
    if toks.len() == 0 {
        keys.push("")
        vals.push("")
        return SqlPairList { keys: keys, vals: vals }
    }
    let tbl: str = sql_strip_schema(toks[0])
    let mut al: str = ""
    if toks.len() >= 3 && str_eq(ascii_upper(toks[1]), "AS") {
        al = sql_unquote(toks[2])
    } else if toks.len() >= 2 {
        al = sql_unquote(toks[1])
    }
    keys.push(tbl)
    vals.push(al)
    return SqlPairList { keys: keys, vals: vals }
}

fn sql_parse_join_spec(from_raw: str) -> SqlJoinSpec {
    let mut j_pos: i64 = sql_find_kw_outside_quotes(from_raw, " LEFT OUTER JOIN ", 0)
    let mut j_kw_len: i64 = 17
    let mut j_type: str = "LEFT"
    if j_pos < 0 {
        j_pos = sql_find_kw_outside_quotes(from_raw, " LEFT JOIN ", 0)
        j_kw_len = 11
        j_type = "LEFT"
    }
    if j_pos < 0 {
        j_pos = sql_find_kw_outside_quotes(from_raw, " INNER JOIN ", 0)
        j_kw_len = 12
        j_type = "INNER"
    }
    if j_pos < 0 {
        j_pos = sql_find_kw_outside_quotes(from_raw, " JOIN ", 0)
        j_kw_len = 6
        j_type = "INNER"
    }
    if j_pos < 0 {
        let lp: SqlPairList = sql_parse_tbl_and_alias(from_raw)
        return SqlJoinSpec {
            has_join: false,
            join_type: "",
            left_tbl: lp.keys[0],
            left_alias: lp.vals[0],
            right_tbl: "",
            right_alias: "",
            on_left: "",
            on_right: "",
            err: "",
        }
    }
    let left_part: str = str_trim(str_slice(from_raw, 0, j_pos))
    let after_join: str = str_trim(str_slice(from_raw, j_pos + j_kw_len, str_len(from_raw)))
    let on_pos: i64 = sql_find_kw_outside_quotes(after_join, " ON ", 0)
    if on_pos < 0 {
        return SqlJoinSpec {
            has_join: true, join_type: j_type, left_tbl: "", left_alias: "",
            right_tbl: "", right_alias: "", on_left: "", on_right: "",
            err: "expected ON clause in JOIN",
        }
    }
    let right_part: str = str_trim(str_slice(after_join, 0, on_pos))
    let on_part: str = str_trim(str_slice(after_join, on_pos + 4, str_len(after_join)))
    let eq_pos: i64 = find_char(on_part, "=", 0)
    if eq_pos < 0 {
        return SqlJoinSpec {
            has_join: true, join_type: j_type, left_tbl: "", left_alias: "",
            right_tbl: "", right_alias: "", on_left: "", on_right: "",
            err: "expected '=' in JOIN ON clause",
        }
    }
    let lp: SqlPairList = sql_parse_tbl_and_alias(left_part)
    let rp: SqlPairList = sql_parse_tbl_and_alias(right_part)
    return SqlJoinSpec {
        has_join: true,
        join_type: j_type,
        left_tbl: lp.keys[0],
        left_alias: lp.vals[0],
        right_tbl: rp.keys[0],
        right_alias: rp.vals[0],
        on_left: str_trim(str_slice(on_part, 0, eq_pos)),
        on_right: str_trim(str_slice(on_part, eq_pos + 1, str_len(on_part))),
        err: "",
    }
}

fn sql_row_get_raw(rs: SqlRowSet, idx: i64, col_expr_in: str) -> str {
    let col_expr: str = sql_unquote(str_trim(col_expr_in))
    let dot: i64 = find_char(col_expr, ".", 0)
    if dot >= 0 {
        let qual: str = sql_unquote(str_trim(str_slice(col_expr, 0, dot)))
        let field: str = sql_unquote(str_trim(str_slice(col_expr, dot + 1, str_len(col_expr))))
        if str_eq(qual, rs.left_tbl) || (str_len(rs.left_alias) > 0 && str_eq(qual, rs.left_alias)) {
            return sql_get_doc_field_raw(rs.left_docs[idx], rs.left_ids[idx], field)
        }
        if str_len(rs.right_tbl) > 0 && (str_eq(qual, rs.right_tbl) || (str_len(rs.right_alias) > 0 && str_eq(qual, rs.right_alias))) {
            if str_len(rs.right_ids[idx]) == 0 {
                return "null"
            }
            return sql_get_doc_field_raw(rs.right_docs[idx], rs.right_ids[idx], field)
        }
        return "null"
    }
    let lv: str = sql_get_doc_field_raw(rs.left_docs[idx], rs.left_ids[idx], col_expr)
    if !str_eq(lv, "null") {
        return lv
    }
    if str_len(rs.right_tbl) > 0 && str_len(rs.right_ids[idx]) > 0 {
        return sql_get_doc_field_raw(rs.right_docs[idx], rs.right_ids[idx], col_expr)
    }
    return "null"
}

fn sql_where_matches_raw(raw_val: str, op: str, target_val: str) -> bool {
    let v_plain: str = json_raw_to_plain(raw_val)
    if str_eq(op, "=") {
        return str_eq(v_plain, target_val)
    }
    if str_eq(op, "!=") {
        return !str_eq(v_plain, target_val)
    }
    let cmp: i64 = sql_compare_cells(raw_val, json_quote(target_val))
    if str_eq(op, ">") { return cmp > 0 }
    if str_eq(op, "<") { return cmp < 0 }
    if str_eq(op, ">=") { return cmp >= 0 }
    if str_eq(op, "<=") { return cmp <= 0 }
    return false
}

fn sql_format_avg(val: f64) -> str {
    let raw: str = f64_to_str(val)
    // Trim redundant trailing zeros after decimal point
    if find_char(raw, ".", 0) < 0 { return raw }
    let mut end_p: i64 = str_len(raw)
    while end_p > 0 && str_eq(str_slice(raw, end_p - 1, end_p), "0") {
        end_p = end_p - 1
    }
    if end_p > 0 && str_eq(str_slice(raw, end_p - 1, end_p), ".") {
        end_p = end_p - 1
    }
    return str_slice(raw, 0, end_p)
}

fn sql_sort_matrix(rows_mat_in: vec[vec[str]], col_idx: i64, desc: bool) -> vec[vec[str]] {
    let mut rows_mat: vec[vec[str]] = rows_mat_in
    if col_idx < 0 || rows_mat.len() <= 1 {
        return rows_mat
    }
    let mut i: i64 = 1
    while i < rows_mat.len() {
        let key_row: vec[str] = rows_mat[i]
        let key_val: str = key_row[col_idx]
        let mut j: i64 = i - 1
        let mut keep_moving: bool = true
        while j >= 0 && keep_moving {
            let cmp: i64 = sql_compare_cells(rows_mat[j][col_idx], key_val)
            let mut shift: bool = false
            if !desc && cmp > 0 { shift = true }
            if desc && cmp < 0 { shift = true }
            if shift {
                rows_mat[j + 1] = rows_mat[j]
                j = j - 1
            } else {
                keep_moving = false
            }
        }
        rows_mat[j + 1] = key_row
        i = i + 1
    }
    return rows_mat
}

fn sql_emit_matrix(db: StrataDb, col_names: vec[str], rows_mat: vec[vec[str]], offset_val: i64, limit_val: i64) -> SqlExecResult {
    let mut start_i: i64 = offset_val
    if start_i < 0 { start_i = 0 }
    let mut end_i: i64 = rows_mat.len()
    if limit_val > 0 && start_i + limit_val < end_i {
        end_i = start_i + limit_val
    }
    let mut cols_json: str = "["
    let mut ci: i64 = 0
    while ci < col_names.len() {
        if ci > 0 { cols_json = str_concat(cols_json, ",") }
        cols_json = str_concat(cols_json, json_quote(col_names[ci]))
        ci = ci + 1
    }
    cols_json = str_concat(cols_json, "]")

    let mut rows_json: str = "["
    let mut emitted: i64 = 0
    let mut ri: i64 = start_i
    while ri < end_i {
        if emitted > 0 { rows_json = str_concat(rows_json, ",") }
        rows_json = str_concat(rows_json, "[")
        let row: vec[str] = rows_mat[ri]
        let mut k: i64 = 0
        while k < row.len() {
            if k > 0 { rows_json = str_concat(rows_json, ",") }
            rows_json = str_concat(rows_json, json_raw_to_cell(row[k]))
            k = k + 1
        }
        rows_json = str_concat(rows_json, "]")
        emitted = emitted + 1
        ri = ri + 1
    }
    rows_json = str_concat(rows_json, "]")
    return sql_ok_table(db, "SELECT", cols_json, rows_json, emitted)
}

fn sql_translate_select_from(db: StrataDb, tenant: str, q: str, up: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    // Match PG_ATTRIBUTE / INFORMATION_SCHEMA.COLUMNS BEFORE PG_CLASS!
    if str_contains(up, "PG_ATTRIBUTE") {
        return sql_introspect_columns(db, tenant, true)
    }
    if str_contains(up, "INFORMATION_SCHEMA.COLUMNS") {
        return sql_introspect_columns(db, tenant, false)
    }
    if str_contains(up, "PG_TYPE") {
        return sql_ok_table(db, "SELECT", "[\"oid\",\"typname\",\"typnamespace\",\"typlen\",\"typtype\",\"typcategory\"]", "[[\"16\",\"bool\",\"11\",\"1\",\"b\",\"B\"],[\"20\",\"int8\",\"11\",\"8\",\"b\",\"N\"],[\"23\",\"int4\",\"11\",\"4\",\"b\",\"N\"],[\"25\",\"text\",\"11\",\"-1\",\"b\",\"S\"],[\"701\",\"float8\",\"11\",\"8\",\"b\",\"N\"],[\"1043\",\"varchar\",\"11\",\"-1\",\"b\",\"S\"],[\"114\",\"json\",\"11\",\"-1\",\"b\",\"U\"],[\"3802\",\"jsonb\",\"11\",\"-1\",\"b\",\"U\"]]", 8)
    }
    if str_contains(up, "PG_TABLES") || str_contains(up, "INFORMATION_SCHEMA.TABLES") || str_contains(up, "PG_CLASS") {
        let listed: SqlExecResult = sql_list_nl_rows(tenant, db.tables_nl, "public")
        return sql_ok_table(db, "SELECT", "[\"schemaname\",\"tablename\"]", listed.body_json, listed.status)
    }
    if str_contains(up, "PG_INDEXES") {
        let listed: SqlExecResult = sql_list_nl_rows(tenant, db.indexes_nl, "public")
        return sql_ok_table(db, "SELECT", "[\"schemaname\",\"indexname\"]", listed.body_json, listed.status)
    }
    if str_contains(up, "PG_NAMESPACE") || str_contains(up, "INFORMATION_SCHEMA.SCHEMATA") {
        return sql_ok_table(db, "SELECT", "[\"nspname\"]", "[[\"public\"]]", 1)
    }
    if str_contains(up, "PG_DATABASE") {
        return sql_ok_table(db, "SELECT", "[\"datname\"]", "[[\"strata\"]]", 1)
    }

    let from_pos: i64 = sql_find_kw_outside_quotes(q, " FROM ", 0)
    if from_pos < 0 {
        return sql_err(db, 400, "42601", "unsupported SELECT statement")
    }
    let mut proj_raw: str = str_trim(str_slice(q, 7, from_pos))
    let mut is_distinct: bool = false
    if str_starts_with(ascii_upper(proj_raw), "DISTINCT ") {
        is_distinct = true
        proj_raw = str_trim(str_slice(proj_raw, 9, str_len(proj_raw)))
    }
    let mut after: str = str_trim(str_slice(q, from_pos + 6, str_len(q)))

    // Parse OFFSET, LIMIT, ORDER BY, HAVING, GROUP BY, WHERE outside quotes (right to left)
    let mut offset_val: i64 = 0
    let mut limit_val: i64 = 0
    let mut order_col: str = ""
    let mut order_desc: bool = false
    let mut having_raw: str = ""
    let mut group_raw: str = ""
    let mut where_raw: str = ""

    let off_pos: i64 = sql_find_kw_outside_quotes(after, " OFFSET ", 0)
    if off_pos >= 0 {
        offset_val = parse_i64(str_trim(str_slice(after, off_pos + 8, str_len(after))))
        after = str_trim(str_slice(after, 0, off_pos))
    }
    let lim_pos: i64 = sql_find_kw_outside_quotes(after, " LIMIT ", 0)
    if lim_pos >= 0 {
        limit_val = parse_i64(str_trim(str_slice(after, lim_pos + 7, str_len(after))))
        after = str_trim(str_slice(after, 0, lim_pos))
    }
    let ord_pos: i64 = sql_find_kw_outside_quotes(after, " ORDER BY ", 0)
    if ord_pos >= 0 {
        let ord_part: str = str_trim(str_slice(after, ord_pos + 10, str_len(after)))
        let sp: i64 = find_char(ord_part, " ", 0)
        if sp >= 0 {
            order_col = sql_unquote(str_trim(str_slice(ord_part, 0, sp)))
            let dir: str = ascii_upper(str_trim(str_slice(ord_part, sp + 1, str_len(ord_part))))
            if str_starts_with(dir, "DESC") { order_desc = true }
        } else {
            order_col = sql_unquote(ord_part)
        }
        after = str_trim(str_slice(after, 0, ord_pos))
    }
    let hav_pos: i64 = sql_find_kw_outside_quotes(after, " HAVING ", 0)
    if hav_pos >= 0 {
        having_raw = str_trim(str_slice(after, hav_pos + 8, str_len(after)))
        after = str_trim(str_slice(after, 0, hav_pos))
    }
    let grp_pos: i64 = sql_find_kw_outside_quotes(after, " GROUP BY ", 0)
    if grp_pos >= 0 {
        group_raw = str_trim(str_slice(after, grp_pos + 10, str_len(after)))
        after = str_trim(str_slice(after, 0, grp_pos))
    }
    let w_pos: i64 = sql_find_kw_outside_quotes(after, " WHERE ", 0)
    if w_pos >= 0 {
        where_raw = str_trim(str_slice(after, w_pos + 7, str_len(after)))
        after = str_trim(str_slice(after, 0, w_pos))
    }

    let jspec: SqlJoinSpec = sql_parse_join_spec(after)
    if str_len(jspec.err) > 0 {
        return sql_err(db, 400, "42601", jspec.err)
    }
    if !strata_table_exists(db, tenant, jspec.left_tbl) {
        return sql_err(db, 404, "42P01", str_concat("table does not exist: ", jspec.left_tbl))
    }
    if jspec.has_join && !strata_table_exists(db, tenant, jspec.right_tbl) {
        return sql_err(db, 404, "42P01", str_concat("table does not exist: ", jspec.right_tbl))
    }
    let simple_where: bool = sql_is_simple_where(where_raw)
    let mut w: SqlWhere = SqlWhere { ok: true, field: "", op: "", val: "", err: "" }
    if simple_where {
        w = sql_parse_where_clause(where_raw)
        if !w.ok {
            return sql_err(db, 400, "42601", w.err)
        }
    }

    // Materialize rows (single-table pushdown or nested-loop JOIN)
    let mut left_ids: vec[str] = vec[str]()
    let mut left_docs: vec[str] = vec[str]()
    let mut right_ids: vec[str] = vec[str]()
    let mut right_docs: vec[str] = vec[str]()

    if !jspec.has_join {
        if simple_where {
            let ids: vec[str] = strata_table_matching_ids(db, tenant, jspec.left_tbl, w.field, w.op, w.val)
            let mut ri: i64 = 0
            while ri < ids.len() {
                let rid: str = ids[ri]
                left_ids.push(rid)
                left_docs.push(strata_get(db, tenant, table_row_key(jspec.left_tbl, rid)).unwrap_or("{}"))
                right_ids.push("")
                right_docs.push("")
                ri = ri + 1
            }
        } else {
            let ids: vec[str] = strata_table_matching_ids(db, tenant, jspec.left_tbl, "", "=", "")
            let mut ri: i64 = 0
            while ri < ids.len() {
                let rid: str = ids[ri]
                let rdoc: str = strata_get(db, tenant, table_row_key(jspec.left_tbl, rid)).unwrap_or("{}")
                if sql_eval_where_doc(jspec.left_tbl, rid, rdoc, where_raw) {
                    left_ids.push(rid)
                    left_docs.push(rdoc)
                    right_ids.push("")
                    right_docs.push("")
                }
                ri = ri + 1
            }
        }
    } else {
        let l_all: vec[str] = strata_table_matching_ids(db, tenant, jspec.left_tbl, "", "=", "")
        let r_all: vec[str] = strata_table_matching_ids(db, tenant, jspec.right_tbl, "", "=", "")
        let mut r_docs_cache: vec[str] = vec[str]()
        let mut rci: i64 = 0
        while rci < r_all.len() {
            r_docs_cache.push(strata_get(db, tenant, table_row_key(jspec.right_tbl, r_all[rci])).unwrap_or("{}"))
            rci = rci + 1
        }
        let mut li: i64 = 0
        while li < l_all.len() {
            let lid: str = l_all[li]
            let ldoc: str = strata_get(db, tenant, table_row_key(jspec.left_tbl, lid)).unwrap_or("{}")
            let tmp_rs_l: SqlRowSet = SqlRowSet {
                left_tbl: jspec.left_tbl, left_alias: jspec.left_alias,
                right_tbl: jspec.right_tbl, right_alias: jspec.right_alias,
                left_ids: vec[str](), left_docs: vec[str](),
                right_ids: vec[str](), right_docs: vec[str](),
            }
            let _unused: str = tmp_rs_l.left_tbl
            // Build 1-row lookup for ON left value
            let mut l1_i: vec[str] = vec[str]()
            let mut l1_d: vec[str] = vec[str]()
            let mut r1_i: vec[str] = vec[str]()
            let mut r1_d: vec[str] = vec[str]()
            l1_i.push(lid)
            l1_d.push(ldoc)
            r1_i.push("")
            r1_d.push("")
            let probe_l: SqlRowSet = SqlRowSet {
                left_tbl: jspec.left_tbl, left_alias: jspec.left_alias,
                right_tbl: jspec.right_tbl, right_alias: jspec.right_alias,
                left_ids: l1_i, left_docs: l1_d, right_ids: r1_i, right_docs: r1_d,
            }
            let l_join_val: str = json_raw_to_plain(sql_row_get_raw(probe_l, 0, jspec.on_left))
            let mut matched_any: bool = false
            let mut rj: i64 = 0
            while rj < r_all.len() {
                let rid: str = r_all[rj]
                let rdoc: str = r_docs_cache[rj]
                let mut l2_i: vec[str] = vec[str]()
                let mut l2_d: vec[str] = vec[str]()
                let mut r2_i: vec[str] = vec[str]()
                let mut r2_d: vec[str] = vec[str]()
                l2_i.push(lid)
                l2_d.push(ldoc)
                r2_i.push(rid)
                r2_d.push(rdoc)
                let probe_lr: SqlRowSet = SqlRowSet {
                    left_tbl: jspec.left_tbl, left_alias: jspec.left_alias,
                    right_tbl: jspec.right_tbl, right_alias: jspec.right_alias,
                    left_ids: l2_i, left_docs: l2_d, right_ids: r2_i, right_docs: r2_d,
                }
                let r_join_val: str = json_raw_to_plain(sql_row_get_raw(probe_lr, 0, jspec.on_right))
                if str_len(l_join_val) > 0 && str_eq(l_join_val, r_join_val) {
                    matched_any = true
                    let mut keep: bool = true
                    if str_len(where_raw) > 0 {
                        if simple_where {
                            let wv: str = sql_row_get_raw(probe_lr, 0, w.field)
                            keep = sql_where_matches_raw(wv, w.op, w.val)
                        } else {
                            keep = sql_eval_where_row(probe_lr, 0, where_raw)
                        }
                    }
                    if keep {
                        left_ids.push(lid)
                        left_docs.push(ldoc)
                        right_ids.push(rid)
                        right_docs.push(rdoc)
                    }
                }
                rj = rj + 1
            }
            if !matched_any && str_eq(jspec.join_type, "LEFT") {
                let mut keep_l: bool = true
                if str_len(where_raw) > 0 {
                    if simple_where {
                        let wv: str = sql_row_get_raw(probe_l, 0, w.field)
                        keep_l = sql_where_matches_raw(wv, w.op, w.val)
                    } else {
                        keep_l = sql_eval_where_row(probe_l, 0, where_raw)
                    }
                }
                if keep_l {
                    left_ids.push(lid)
                    left_docs.push(ldoc)
                    right_ids.push("")
                    right_docs.push("")
                }
            }
            li = li + 1
        }
    }

    let rs: SqlRowSet = SqlRowSet {
        left_tbl: jspec.left_tbl,
        left_alias: jspec.left_alias,
        right_tbl: jspec.right_tbl,
        right_alias: jspec.right_alias,
        left_ids: left_ids,
        left_docs: left_docs,
        right_ids: right_ids,
        right_docs: right_docs,
    }

    // Parse projections
    let mut proj_items: vec[SqlProjItem] = vec[SqlProjItem]()
    let mut has_agg: bool = false
    if !str_eq(proj_raw, "*") {
        let raw_cols: vec[str] = sql_split_csv(proj_raw)
        let mut ci: i64 = 0
        while ci < raw_cols.len() {
            let item: SqlProjItem = sql_parse_proj_item(raw_cols[ci])
            if str_len(item.agg_fn) > 0 { has_agg = true }
            proj_items.push(item)
            ci = ci + 1
        }
    }

    // GROUP BY / Aggregate path
    if str_len(group_raw) > 0 || has_agg {
        let mut grp_cols: vec[str] = vec[str]()
        if str_len(group_raw) > 0 {
            let raw_g: vec[str] = sql_split_csv(group_raw)
            let mut gi: i64 = 0
            while gi < raw_g.len() {
                grp_cols.push(str_trim(raw_g[gi]))
                gi = gi + 1
            }
        }
        // Build distinct group keys and map each row -> group index
        let mut group_keys: vec[str] = vec[str]()
        let mut group_rep_row: vec[i64] = vec[i64]()
        let mut row_group: vec[i64] = vec[i64]()
        let mut gk_map: map[str, i64] = map[str, i64]()
        let n_rows: i64 = rs.left_ids.len()
        if str_len(group_raw) == 0 {
            // Single global aggregate group
            group_keys.push("")
            group_rep_row.push(0)
            let mut ri: i64 = 0
            while ri < n_rows {
                row_group.push(0)
                ri = ri + 1
            }
        } else {
            let mut ri: i64 = 0
            while ri < n_rows {
                let mut gkey: str = ""
                let mut gi: i64 = 0
                while gi < grp_cols.len() {
                    if gi > 0 { gkey = str_concat(gkey, "\u{1f}") }
                    gkey = str_concat(gkey, json_raw_to_plain(sql_row_get_raw(rs, ri, grp_cols[gi])))
                    gi = gi + 1
                }
                if gk_map.has(gkey) {
                    row_group.push(gk_map.get(gkey).unwrap_or(0))
                } else {
                    let gidx: i64 = group_keys.len()
                    group_keys.push(gkey)
                    group_rep_row.push(ri)
                    let mut gm: map[str, i64] = gk_map
                    gm.set(gkey, gidx)
                    gk_map = gm
                    row_group.push(gidx)
                }
                ri = ri + 1
            }
        }

        let mut col_names: vec[str] = vec[str]()
        let mut ci: i64 = 0
        while ci < proj_items.len() {
            col_names.push(proj_items[ci].alias)
            ci = ci + 1
        }

        let mut out_mat: vec[vec[str]] = vec[vec[str]]()
        let mut gi: i64 = 0
        while gi < group_keys.len() {
            let mut out_row: vec[str] = vec[str]()
            let mut pi: i64 = 0
            while pi < proj_items.len() {
                let item: SqlProjItem = proj_items[pi]
                if str_len(item.agg_fn) == 0 {
                    if n_rows > 0 {
                        out_row.push(sql_row_get_raw(rs, group_rep_row[gi], item.expr))
                    } else {
                        out_row.push("null")
                    }
                } else if str_eq(item.agg_fn, "COUNT") {
                    let mut cnt: i64 = 0
                    let mut ri: i64 = 0
                    while ri < n_rows {
                        if row_group[ri] == gi {
                            if str_eq(item.agg_arg, "*") {
                                cnt = cnt + 1
                            } else {
                                let cv: str = sql_row_get_raw(rs, ri, item.agg_arg)
                                if !str_eq(cv, "null") { cnt = cnt + 1 }
                            }
                        }
                        ri = ri + 1
                    }
                    out_row.push(i64_to_str(cnt))
                } else if str_eq(item.agg_fn, "SUM") || str_eq(item.agg_fn, "AVG") {
                    let mut sum_f: f64 = 0.0
                    let mut cnt_n: i64 = 0
                    let mut any_float: bool = false
                    let mut sum_i: i64 = 0
                    let mut ri: i64 = 0
                    while ri < n_rows {
                        if row_group[ri] == gi {
                            let plain: str = json_raw_to_plain(sql_row_get_raw(rs, ri, item.agg_arg))
                            if sql_is_int(plain) {
                                let iv: i64 = parse_i64(plain)
                                sum_i = sum_i + iv
                                sum_f = sum_f + vec_parse_f64(plain)
                                cnt_n = cnt_n + 1
                            } else if sql_is_number(plain) {
                                any_float = true
                                sum_f = sum_f + vec_parse_f64(plain)
                                cnt_n = cnt_n + 1
                            }
                        }
                        ri = ri + 1
                    }
                    if cnt_n == 0 {
                        out_row.push("null")
                    } else if str_eq(item.agg_fn, "SUM") {
                        if any_float { out_row.push(sql_format_avg(sum_f)) }
                        else { out_row.push(i64_to_str(sum_i)) }
                    } else {
                        out_row.push(sql_format_avg(sum_f / vec_parse_f64(i64_to_str(cnt_n))))
                    }
                } else {
                    // MIN / MAX
                    let mut has_best: bool = false
                    let mut best_raw: str = "null"
                    let mut ri: i64 = 0
                    while ri < n_rows {
                        if row_group[ri] == gi {
                            let cur: str = sql_row_get_raw(rs, ri, item.agg_arg)
                            if !str_eq(cur, "null") {
                                if !has_best {
                                    best_raw = cur
                                    has_best = true
                                } else {
                                    let cmp: i64 = sql_compare_cells(cur, best_raw)
                                    if str_eq(item.agg_fn, "MIN") && cmp < 0 { best_raw = cur }
                                    if str_eq(item.agg_fn, "MAX") && cmp > 0 { best_raw = cur }
                                }
                            }
                        }
                        ri = ri + 1
                    }
                    out_row.push(best_raw)
                }
                pi = pi + 1
            }
            if str_len(having_raw) == 0 || sql_eval_having_row(col_names, proj_items, out_row, having_raw) {
                out_mat.push(out_row)
            }
            gi = gi + 1
        }

        // Apply ORDER BY on aggregated columns
        if str_len(order_col) > 0 {
            let mut ord_idx: i64 = -1
            let mut ci2: i64 = 0
            while ci2 < col_names.len() {
                if str_eq(col_names[ci2], order_col) || (ci2 < proj_items.len() && str_eq(proj_items[ci2].expr, order_col)) {
                    ord_idx = ci2
                    ci2 = col_names.len()
                } else {
                    ci2 = ci2 + 1
                }
            }
            out_mat = sql_sort_matrix(out_mat, ord_idx, order_desc)
        }
        return sql_emit_matrix(db, col_names, out_mat, offset_val, limit_val)
    }

    // Regular SELECT / JOIN projection path
    let mut col_names: vec[str] = vec[str]()
    let mut col_exprs: vec[str] = vec[str]()
    if str_eq(proj_raw, "*") {
        let mut seen_nl: str = ""
        col_names.push("id")
        col_exprs.push(str_concat(rs.left_tbl, ".id"))
        seen_nl = nl_append(seen_nl, "id")
        let mut di: i64 = 0
        while di < rs.left_ids.len() {
            let lpairs: SqlPairList = json_parse_top_pairs(rs.left_docs[di])
            let mut pi: i64 = 0
            while pi < lpairs.keys.len() {
                let k: str = lpairs.keys[pi]
                if !nl_contains(seen_nl, k) {
                    seen_nl = nl_append(seen_nl, k)
                    col_names.push(k)
                    col_exprs.push(str_concat(rs.left_tbl, str_concat(".", k)))
                }
                pi = pi + 1
            }
            if jspec.has_join && str_len(rs.right_ids[di]) > 0 {
                let rpairs: SqlPairList = json_parse_top_pairs(rs.right_docs[di])
                let mut rpi: i64 = 0
                while rpi < rpairs.keys.len() {
                    let k: str = rpairs.keys[rpi]
                    let mut cname: str = k
                    if nl_contains(seen_nl, k) {
                        cname = str_concat(rs.right_tbl, str_concat(".", k))
                    }
                    if !nl_contains(seen_nl, cname) {
                        seen_nl = nl_append(seen_nl, cname)
                        col_names.push(cname)
                        col_exprs.push(str_concat(rs.right_tbl, str_concat(".", k)))
                    }
                    rpi = rpi + 1
                }
            }
            di = di + 1
        }
    } else {
        let mut ci: i64 = 0
        while ci < proj_items.len() {
            col_names.push(proj_items[ci].alias)
            col_exprs.push(proj_items[ci].expr)
            ci = ci + 1
        }
    }

    // Build sortable matrix (if ORDER BY column is not projected, append hidden sort key)
    let mut sort_idx: i64 = -1
    let mut hide_sort_col: bool = false
    if str_len(order_col) > 0 {
        let mut ci2: i64 = 0
        while ci2 < col_names.len() {
            if str_eq(col_names[ci2], order_col) || str_eq(col_exprs[ci2], order_col) {
                sort_idx = ci2
                ci2 = col_names.len()
            } else {
                ci2 = ci2 + 1
            }
        }
        if sort_idx < 0 {
            sort_idx = col_exprs.len()
            hide_sort_col = true
        }
    }

    let mut mat: vec[vec[str]] = vec[vec[str]]()
    let mut ri: i64 = 0
    while ri < rs.left_ids.len() {
        let mut row: vec[str] = vec[str]()
        let mut k: i64 = 0
        while k < col_exprs.len() {
            row.push(sql_row_get_raw(rs, ri, col_exprs[k]))
            k = k + 1
        }
        if hide_sort_col {
            row.push(sql_row_get_raw(rs, ri, order_col))
        }
        mat.push(row)
        ri = ri + 1
    }
    if is_distinct {
        let mut uniq_mat: vec[vec[str]] = vec[vec[str]]()
        let mut seen_rows: map[str, bool] = map[str, bool]()
        let mut ui: i64 = 0
        while ui < mat.len() {
            let rcur: vec[str] = mat[ui]
            let mut rkey: str = ""
            let mut rk: i64 = 0
            while rk < col_exprs.len() {
                if rk > 0 { rkey = str_concat(rkey, "\u{1f}") }
                rkey = str_concat(rkey, rcur[rk])
                rk = rk + 1
            }
            if !seen_rows.has(rkey) {
                let mut sm: map[str, bool] = seen_rows
                sm.set(rkey, true)
                seen_rows = sm
                uniq_mat.push(rcur)
            }
            ui = ui + 1
        }
        mat = uniq_mat
    }
    if sort_idx >= 0 {
        mat = sql_sort_matrix(mat, sort_idx, order_desc)
    }
    if hide_sort_col {
        let mut trimmed: vec[vec[str]] = vec[vec[str]]()
        let mut ti: i64 = 0
        while ti < mat.len() {
            let full_r: vec[str] = mat[ti]
            let mut tr: vec[str] = vec[str]()
            let mut k: i64 = 0
            while k < col_exprs.len() {
                tr.push(full_r[k])
                k = k + 1
            }
            trimmed.push(tr)
            ti = ti + 1
        }
        mat = trimmed
    }
    return sql_emit_matrix(db, col_names, mat, offset_val, limit_val)
}

pub fn strata_exec_sql(db: StrataDb, tenant: str, sql_raw: str) -> SqlExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let q: str = sql_strip_semi(sql_raw)
    if str_len(q) == 0 {
        return sql_ok_table(db, "EMPTY", "[]", "[]", 0)
    }
    let up: str = ascii_upper(q)

    // Session / transaction commands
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
        let listed: SqlExecResult = sql_list_nl_rows(tenant, db.tables_nl, "")
        return sql_ok_table(db, "SELECT", "[\"table_name\"]", listed.body_json, listed.status)
    }
    if str_eq(up, "SHOW INDEXES") || str_eq(up, "INDEXES") {
        let listed: SqlExecResult = sql_list_nl_rows(tenant, db.indexes_nl, "")
        return sql_ok_table(db, "SELECT", "[\"index_name\"]", listed.body_json, listed.status)
    }
    if str_starts_with(up, "SHOW ") {
        return sql_ok_table(db, "SHOW", "[\"setting\"]", "[[\"strata\"]]", 1)
    }

    // Handshake introspection
    if str_eq(up, "SELECT 1") {
        return sql_ok_table(db, "SELECT", "[\"?column?\"]", "[[\"1\"]]", 1)
    }
    if str_starts_with(up, "SELECT VERSION()") {
        return sql_ok_table(db, "SELECT", "[\"version\"]", "[[\"Strata 0.9.0 (pure NC, PostgreSQL 16.0 wire-compatible)\"]]", 1)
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

    // SQL DDL / DML
    if str_starts_with(up, "CREATE TABLE ") {
        return sql_translate_create_table(db, tenant, q, up)
    }
    if str_starts_with(up, "DROP TABLE ") {
        return sql_translate_drop_table(db, tenant, q, up)
    }
    if str_starts_with(up, "INSERT INTO ") {
        return sql_translate_insert(db, tenant, q, up)
    }
    if str_starts_with(up, "UPDATE ") {
        return sql_translate_update(db, tenant, q, up)
    }
    if str_starts_with(up, "DELETE FROM ") {
        return sql_translate_delete(db, tenant, q, up)
    }
    if str_starts_with(up, "CREATE INDEX ") {
        return sql_translate_create_index(db, tenant, q)
    }
    if str_starts_with(up, "DROP INDEX ") {
        return sql_translate_drop_index(db, tenant, q, up)
    }
    if str_starts_with(up, "SELECT ") {
        return sql_translate_select_from(db, tenant, q, up)
    }

    // Transparent StrataQL pass-through
    let out: NqlExecResult = strata_exec_nql(db, tenant, q)
    if !out.res.ok {
        return sql_err(out.db, out.res.status, "42601", out.res.err)
    }
    return sql_ok_table(out.db, "STRATAQL", "[\"result_json\"]", str_concat(str_concat("[[", json_quote(out.res.body_json)), "]]"), 1)
}

pub fn sql_session_exec(sess_in: SqlTxSession, tenant: str, sql_raw: str) -> SqlSessionExecResult
    uses [FS.Read, FS.Write, Clock]
{
    let q: str = sql_strip_semi(sql_raw)
    let up: str = ascii_upper(q)
    let mut sess: SqlTxSession = sess_in

    if str_eq(up, "BEGIN") || str_eq(up, "BEGIN TRANSACTION") || str_eq(up, "START TRANSACTION") {
        if sess.in_tx {
            let r: SqlExecResult = sql_ok_tag(sess.db, "BEGIN", 0, "ok")
            return SqlSessionExecResult { session: sess, status: r.status, body_json: r.body_json }
        }
        let mut staging_path: str = ""
        let mut tx_db: StrataDb = sess.db
        if str_len(sess.db.dir) > 0 && str_len(sess.db.wal_path) > 0 {
            staging_path = str_concat(str_concat(sess.db.dir, "/tx_"), str_concat(i64_to_str(sess.db.next_tx_id), ".staging.wal"))
            let _clr: res[i64, str] = fs_write_atomic(staging_path, "")
            tx_db.wal_path = staging_path
            tx_db.wal_valid_len = 0
            tx_db.torn_tail = false
        }
        let mut base_db: StrataDb = sess.db
        base_db.next_tx_id = base_db.next_tx_id + 1
        sess = SqlTxSession {
            db: tx_db,
            in_tx: true,
            tx_failed: false,
            base_db: base_db,
            base_wal: staging_path,
        }
        let r: SqlExecResult = sql_ok_tag(sess.db, "BEGIN", 0, "ok")
        return SqlSessionExecResult { session: sess, status: r.status, body_json: r.body_json }
    }

    if str_eq(up, "COMMIT") || str_eq(up, "END") {
        if sess.in_tx && sess.tx_failed {
            if str_len(sess.base_wal) > 0 {
                let _clr: res[i64, str] = fs_write_atomic(sess.base_wal, "")
            }
            sess = SqlTxSession {
                db: sess.base_db,
                in_tx: false,
                tx_failed: false,
                base_db: sess.base_db,
                base_wal: "",
            }
            let r: SqlExecResult = sql_ok_tag(sess.db, "ROLLBACK", 0, "ok")
            return SqlSessionExecResult { session: sess, status: r.status, body_json: r.body_json }
        }
        let mut committed_db: StrataDb = sess.db
        if sess.in_tx {
            let mut appended_len: i64 = 0
            if str_len(sess.base_wal) > 0 && fs_exists(sess.base_wal) {
                let tx_buf: str = fs_read(sess.base_wal).unwrap_or("")
                appended_len = str_len(tx_buf)
                if appended_len > 0 {
                    let _ap: res[i64, str] = fs_append(sess.base_db.wal_path, tx_buf)
                }
                let _clr: res[i64, str] = fs_write_atomic(sess.base_wal, "")
            }
            committed_db.wal_path = sess.base_db.wal_path
            committed_db.wal_valid_len = sess.base_db.wal_valid_len + appended_len
            committed_db.next_tx_id = sess.base_db.next_tx_id
        }
        sess = SqlTxSession {
            db: committed_db,
            in_tx: false,
            tx_failed: false,
            base_db: committed_db,
            base_wal: "",
        }
        let r: SqlExecResult = sql_ok_tag(sess.db, "COMMIT", 0, "ok")
        return SqlSessionExecResult { session: sess, status: r.status, body_json: r.body_json }
    }

    if str_eq(up, "ROLLBACK") || str_eq(up, "ABORT") {
        if sess.in_tx {
            if str_len(sess.base_wal) > 0 {
                let _clr: res[i64, str] = fs_write_atomic(sess.base_wal, "")
            }
            sess = SqlTxSession {
                db: sess.base_db,
                in_tx: false,
                tx_failed: false,
                base_db: sess.base_db,
                base_wal: "",
            }
        }
        let r: SqlExecResult = sql_ok_tag(sess.db, "ROLLBACK", 0, "ok")
        return SqlSessionExecResult { session: sess, status: r.status, body_json: r.body_json }
    }

    if sess.in_tx && sess.tx_failed {
        let r: SqlExecResult = sql_err(sess.db, 400, "25P02", "current transaction is aborted, commands ignored until end of transaction block")
        return SqlSessionExecResult { session: sess, status: r.status, body_json: r.body_json }
    }

    let r: SqlExecResult = strata_exec_sql(sess.db, tenant, sql_raw)
    let mut next_failed: bool = sess.tx_failed
    if sess.in_tx && (r.status != 200 || str_contains(r.body_json, "\"ok\":false")) {
        next_failed = true
    }
    sess = SqlTxSession {
        db: r.db,
        in_tx: sess.in_tx,
        tx_failed: next_failed,
        base_db: sess.base_db,
        base_wal: sess.base_wal,
    }
    return SqlSessionExecResult { session: sess, status: r.status, body_json: r.body_json }
}
