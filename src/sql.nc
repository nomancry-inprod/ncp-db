mod sql

import types
import merkle
import engine
import nql

// Strata SQL Compatibility Layer (v0.7.0 — Tracks 1 & 2).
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
        if i > 0 { j = str_concat(j, ",") }
        j = str_concat(j, str_concat(json_quote(c), str_concat(":", v_json)))
        i = i + 1
    }
    j = str_concat(j, "}")
    if str_len(doc_id) == 0 {
        doc_id = str_concat("r", i64_to_str(db.seq + 1))
    }
    let mut db_cur: StrataDb = db
    if !strata_table_exists(db_cur, tenant, tbl) {
        let mk: res[StrataDb, str] = strata_create_table(db_cur, tenant, tbl)
        match mk {
            Ok(nd) => { db_cur = nd }
            Err(e) => { return sql_err(db_cur, 400, "42601", e) }
        }
    }
    let ins: res[StrataDb, str] = strata_table_insert(db_cur, tenant, tbl, doc_id, j)
    match ins {
        Ok(next_db) => return sql_ok_tag(next_db, "INSERT", 1, str_concat(str_concat("{\"ok\":true,\"id\":", json_quote(doc_id)), "}")),
        Err(e) => return sql_err(db_cur, 400, "22000", e),
    }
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
    let w: SqlWhere = sql_parse_where_clause(where_raw)
    if !w.ok {
        return sql_err(db, 400, "42601", w.err)
    }
    let ids: vec[str] = strata_table_matching_ids(db, tenant, tbl, w.field, w.op, w.val)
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
    let w: SqlWhere = sql_parse_where_clause(where_raw)
    if !w.ok {
        return sql_err(db, 400, "42601", w.err)
    }
    let ids: vec[str] = strata_table_matching_ids(db, tenant, tbl, w.field, w.op, w.val)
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
    let proj_raw: str = str_trim(str_slice(q, 7, from_pos))
    let is_count: bool = str_contains(ascii_upper(proj_raw), "COUNT(")
    let mut after: str = str_trim(str_slice(q, from_pos + 6, str_len(q)))

    // Parse OFFSET, LIMIT, ORDER BY, WHERE outside quotes (right to left)
    let mut offset_val: i64 = 0
    let mut limit_val: i64 = 0
    let mut order_col: str = ""
    let mut order_desc: bool = false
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
    let w_pos: i64 = sql_find_kw_outside_quotes(after, " WHERE ", 0)
    if w_pos >= 0 {
        where_raw = str_trim(str_slice(after, w_pos + 7, str_len(after)))
        after = str_trim(str_slice(after, 0, w_pos))
    }
    let tbl: str = sql_strip_schema(after)
    if !strata_table_exists(db, tenant, tbl) {
        return sql_err(db, 404, "42P01", str_concat("table does not exist: ", tbl))
    }
    let w: SqlWhere = sql_parse_where_clause(where_raw)
    if !w.ok {
        return sql_err(db, 400, "42601", w.err)
    }
    let ids: vec[str] = strata_table_matching_ids(db, tenant, tbl, w.field, w.op, w.val)
    if is_count {
        return sql_ok_table(db, "SELECT", "[\"count\"]", str_concat(str_concat("[[\"", i64_to_str(ids.len())), "\"]]"), 1)
    }

    // Load docs for matched IDs
    let mut row_ids: vec[str] = vec[str]()
    let mut row_docs: vec[str] = vec[str]()
    let mut ri: i64 = 0
    while ri < ids.len() {
        let rid: str = ids[ri]
        row_ids.push(rid)
        row_docs.push(strata_get(db, tenant, table_row_key(tbl, rid)).unwrap_or("{}"))
        ri = ri + 1
    }

    // Sort BEFORE applying OFFSET/LIMIT when ORDER BY is present
    if str_len(order_col) > 0 && row_ids.len() > 1 {
        let mut i: i64 = 1
        while i < row_ids.len() {
            let key_id: str = row_ids[i]
            let key_doc: str = row_docs[i]
            let key_val: str = sql_get_doc_field_raw(key_doc, key_id, order_col)
            let mut j: i64 = i - 1
            let mut keep_moving: bool = true
            while j >= 0 && keep_moving {
                let cmp: i64 = sql_compare_cells(sql_get_doc_field_raw(row_docs[j], row_ids[j], order_col), key_val)
                let mut should_shift: bool = false
                if !order_desc && cmp > 0 { should_shift = true }
                if order_desc && cmp < 0 { should_shift = true }
                if should_shift {
                    row_ids[j + 1] = row_ids[j]
                    row_docs[j + 1] = row_docs[j]
                    j = j - 1
                } else {
                    keep_moving = false
                }
            }
            row_ids[j + 1] = key_id
            row_docs[j + 1] = key_doc
            i = i + 1
        }
    }

    // Slice OFFSET / LIMIT
    let mut start_i: i64 = offset_val
    if start_i < 0 { start_i = 0 }
    let mut end_i: i64 = row_ids.len()
    if limit_val > 0 && start_i + limit_val < end_i {
        end_i = start_i + limit_val
    }

    // Determine real named columns for DBeaver grid
    let mut cols: vec[str] = vec[str]()
    if str_eq(proj_raw, "*") {
        cols.push("id")
        let mut cols_nl: str = "id"
        let mut di: i64 = start_i
        while di < end_i {
            let pairs: SqlPairList = json_parse_top_pairs(row_docs[di])
            let mut pi: i64 = 0
            while pi < pairs.keys.len() {
                let k: str = pairs.keys[pi]
                if !nl_contains(cols_nl, k) {
                    cols_nl = nl_append(cols_nl, k)
                    cols.push(k)
                }
                pi = pi + 1
            }
            di = di + 1
        }
    } else {
        let raw_cols: vec[str] = sql_split_csv(proj_raw)
        let mut ci: i64 = 0
        while ci < raw_cols.len() {
            let mut c: str = sql_unquote(raw_cols[ci])
            let dot: i64 = find_char(c, ".", 0)
            if dot >= 0 { c = sql_unquote(str_slice(c, dot + 1, str_len(c))) }
            cols.push(c)
            ci = ci + 1
        }
    }

    // Build JSON columns array
    let mut cols_json: str = "["
    let mut ci: i64 = 0
    while ci < cols.len() {
        if ci > 0 { cols_json = str_concat(cols_json, ",") }
        cols_json = str_concat(cols_json, json_quote(cols[ci]))
        ci = ci + 1
    }
    cols_json = str_concat(cols_json, "]")

    // Build JSON rows matrix
    let mut rows_json: str = "["
    let mut emitted: i64 = 0
    let mut idx: i64 = start_i
    while idx < end_i {
        if emitted > 0 { rows_json = str_concat(rows_json, ",") }
        rows_json = str_concat(rows_json, "[")
        let mut k: i64 = 0
        while k < cols.len() {
            if k > 0 { rows_json = str_concat(rows_json, ",") }
            let raw_cell: str = sql_get_doc_field_raw(row_docs[idx], row_ids[idx], cols[k])
            rows_json = str_concat(rows_json, json_raw_to_cell(raw_cell))
            k = k + 1
        }
        rows_json = str_concat(rows_json, "]")
        emitted = emitted + 1
        idx = idx + 1
    }
    rows_json = str_concat(rows_json, "]")
    return sql_ok_table(db, "SELECT", cols_json, rows_json, emitted)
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
        return sql_ok_table(db, "SELECT", "[\"version\"]", "[[\"Strata 0.7.0 (pure NC, PostgreSQL 16.0 wire-compatible)\"]]", 1)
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
