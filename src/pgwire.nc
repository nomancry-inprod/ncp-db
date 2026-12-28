mod pgwire

import types
import merkle
import engine
import sql

// Native Pure-NC PostgreSQL Wire Protocol v3 Server (Phase 7 — Strata v0.7.0).
// Uses binary-safe `tcp_read_exact_hex` and `tcp_write_hex` (`uses [Net.Listen]`).
// Zero external dependencies; NO Python bridge required for DBeaver / psql / TablePlus.

fn pg_hex_nib(ch: str) -> i64 {
    let p: i64 = find_char("0123456789abcdef", ch, 0)
    if p >= 0 { return p }
    let q: i64 = find_char("0123456789ABCDEF", ch, 0)
    if q >= 0 { return q }
    return 0
}

fn pg_hex_byte(h: str, byte_idx: i64) -> i64 {
    let o: i64 = byte_idx * 2
    if o + 2 > str_len(h) { return 0 }
    return pg_hex_nib(str_slice(h, o, o + 1)) * 16 + pg_hex_nib(str_slice(h, o + 1, o + 2))
}

pub fn pg_hex_i32_be(h: str, byte_off: i64) -> i64 {
    let b0: i64 = pg_hex_byte(h, byte_off)
    let b1: i64 = pg_hex_byte(h, byte_off + 1)
    let b2: i64 = pg_hex_byte(h, byte_off + 2)
    let b3: i64 = pg_hex_byte(h, byte_off + 3)
    return ((b0 * 256 + b1) * 256 + b2) * 256 + b3
}

fn pg_u8_hex(v_in: i64) -> str {
    let tbl: str = "0123456789abcdef"
    let mut v: i64 = v_in
    if v < 0 { v = 0 }
    if v > 255 { v = 255 }
    let hi: i64 = v / 16
    let lo: i64 = v - hi * 16
    return str_concat(str_slice(tbl, hi, hi + 1), str_slice(tbl, lo, lo + 1))
}

pub fn pg_u16_hex(v_in: i64) -> str {
    let mut v: i64 = v_in
    if v < 0 { v = 65536 + v }
    let b0: i64 = (v / 256) - ((v / 65536) * 256)
    let b1: i64 = v - (v / 256) * 256
    return str_concat(pg_u8_hex(b0), pg_u8_hex(b1))
}

pub fn pg_i32_hex(v_in: i64) -> str {
    if v_in == -1 { return "ffffffff" }
    let mut v: i64 = v_in
    if v < 0 { v = 0 }
    let b0: i64 = v / 16777216
    let r0: i64 = v - b0 * 16777216
    let b1: i64 = r0 / 65536
    let r1: i64 = r0 - b1 * 65536
    let b2: i64 = r1 / 256
    let b3: i64 = r1 - b2 * 256
    return str_concat(str_concat(pg_u8_hex(b0), pg_u8_hex(b1)), str_concat(pg_u8_hex(b2), pg_u8_hex(b3)))
}

pub fn pg_ascii_hex(s: str) -> str {
    let alpha: str = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
    let mut out: str = ""
    let n: i64 = str_len(s)
    let mut i: i64 = 0
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        let p: i64 = find_char(alpha, ch, 0)
        if p >= 0 {
            out = str_concat(out, pg_u8_hex(32 + p))
        } else if str_eq(ch, "\n") {
            out = str_concat(out, "0a")
        } else if str_eq(ch, "\r") {
            out = str_concat(out, "0d")
        } else if str_eq(ch, "\t") {
            out = str_concat(out, "09")
        } else {
            out = str_concat(out, "3f")
        }
        i = i + 1
    }
    return out
}

pub fn pg_hex_to_ascii(h: str, start_byte: i64, end_byte: i64) -> str {
    let alpha: str = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
    let mut out: str = ""
    let mut bi: i64 = start_byte
    while bi < end_byte {
        let b: i64 = pg_hex_byte(h, bi)
        if b == 0 {
            return out
        } else if b >= 32 && b <= 126 {
            let p: i64 = b - 32
            out = str_concat(out, str_slice(alpha, p, p + 1))
        } else if b == 10 {
            out = str_concat(out, "\n")
        } else if b == 13 {
            out = str_concat(out, "\r")
        } else if b == 9 {
            out = str_concat(out, "\t")
        }
        bi = bi + 1
    }
    return out
}

fn pg_send_frame(fd: i64, tag_hex: str, payload_hex: str, timeout_ms: i64) -> res[i64, str]
    uses [Net.Listen]
{
    let byte_len: i64 = (str_len(payload_hex) / 2) + 4
    let frame: str = str_concat(str_concat(tag_hex, pg_i32_hex(byte_len)), payload_hex)
    return tcp_write_hex(fd, frame, timeout_ms)
}

fn pg_send_param(fd: i64, name: str, val: str, timeout_ms: i64) -> res[i64, str]
    uses [Net.Listen]
{
    let pl: str = str_concat(str_concat(pg_ascii_hex(name), "00"), str_concat(pg_ascii_hex(val), "00"))
    return pg_send_frame(fd, "53", pl, timeout_ms)
}

fn pg_send_ready(fd: i64, timeout_ms: i64) -> res[i64, str]
    uses [Net.Listen]
{
    return pg_send_frame(fd, "5a", "49", timeout_ms)
}

fn pg_send_error(fd: i64, code: str, msg: str, timeout_ms: i64) -> res[i64, str]
    uses [Net.Listen]
{
    let mut pl: str = "534552524f5200" // SERROR\0
    pl = str_concat(pl, "564552524f5200") // VERROR\0
    pl = str_concat(pl, str_concat(str_concat("43", pg_ascii_hex(code)), "00"))
    pl = str_concat(pl, str_concat(str_concat("4d", pg_ascii_hex(msg)), "00"))
    pl = str_concat(pl, "00")
    return pg_send_frame(fd, "45", pl, timeout_ms)
}

fn pg_send_cmd_complete(fd: i64, cmd: str, count: i64, timeout_ms: i64) -> res[i64, str]
    uses [Net.Listen]
{
    let mut tag: str = cmd
    if str_eq(cmd, "INSERT") {
        tag = str_concat("INSERT 0 ", i64_to_str(count))
    } else if str_eq(cmd, "UPDATE") || str_eq(cmd, "DELETE") {
        tag = str_concat(str_concat(cmd, " "), i64_to_str(count))
    } else if str_eq(cmd, "SELECT") || str_eq(cmd, "SHOW") || str_eq(cmd, "STRATAQL") {
        tag = str_concat("SELECT ", i64_to_str(count))
    }
    let pl: str = str_concat(pg_ascii_hex(tag), "00")
    return pg_send_frame(fd, "43", pl, timeout_ms)
}

pub fn pg_extract_startup_db(body_hex: str) -> str {
    let total_bytes: i64 = str_len(body_hex) / 2
    let mut pos: i64 = 0
    while pos < total_bytes {
        let k: str = pg_hex_to_ascii(body_hex, pos, total_bytes)
        let kl: i64 = str_len(k)
        if kl == 0 { return "default" }
        pos = pos + kl + 1
        let v: str = pg_hex_to_ascii(body_hex, pos, total_bytes)
        let vl: i64 = str_len(v)
        pos = pos + vl + 1
        if str_eq(k, "database") {
            if str_len(v) == 0 || str_eq(v, "strata") { return "default" }
            return v
        }
    }
    return "default"
}

// Parse JSON string/array helpers for emitting RowDescription & DataRow directly in NC
fn pg_find_json_key_val(doc: str, key: str) -> str {
    let needle: str = str_concat(str_concat("\"", key), "\":")
    let nl: i64 = str_len(needle)
    let dn: i64 = str_len(doc)
    let mut i: i64 = 0
    while i + nl <= dn {
        if str_eq(str_slice(doc, i, i + nl), needle) {
            return str_trim(str_slice(doc, i + nl, dn))
        }
        i = i + 1
    }
    return ""
}

fn pg_json_extract_str_field(doc: str, key: str) -> str {
    let tail: str = pg_find_json_key_val(doc, key)
    if str_len(tail) == 0 || !str_eq(str_slice(tail, 0, 1), "\"") { return "" }
    let mut i: i64 = 1
    let tn: i64 = str_len(tail)
    let mut out: str = ""
    while i < tn {
        let ch: str = str_slice(tail, i, i + 1)
        if str_eq(ch, "\\") && i + 1 < tn {
            let nx: str = str_slice(tail, i + 1, i + 2)
            out = str_concat(out, nx)
            i = i + 2
        } else if str_eq(ch, "\"") {
            return out
        } else {
            out = str_concat(out, ch)
            i = i + 1
        }
    }
    return out
}

fn pg_json_extract_i64_field(doc: str, key: str) -> i64 {
    let tail: str = pg_find_json_key_val(doc, key)
    let tn: i64 = str_len(tail)
    let mut i: i64 = 0
    while i < tn && str_contains("0123456789-", str_slice(tail, i, i + 1)) {
        i = i + 1
    }
    if i == 0 { return 0 }
    return parse_i64(str_slice(tail, 0, i))
}

fn pg_json_extract_array(doc: str, key: str) -> str {
    let tail: str = pg_find_json_key_val(doc, key)
    if str_len(tail) == 0 || !str_eq(str_slice(tail, 0, 1), "[") { return "[]" }
    let mut depth: i64 = 0
    let mut in_s: bool = false
    let mut i: i64 = 0
    let tn: i64 = str_len(tail)
    while i < tn {
        let ch: str = str_slice(tail, i, i + 1)
        if in_s {
            if str_eq(ch, "\\") { i = i + 2 }
            else if str_eq(ch, "\"") { in_s = false; i = i + 1 }
            else { i = i + 1 }
        } else {
            if str_eq(ch, "\"") { in_s = true }
            else if str_eq(ch, "[") { depth = depth + 1 }
            else if str_eq(ch, "]") {
                depth = depth - 1
                if depth == 0 { return str_slice(tail, 0, i + 1) }
            }
            i = i + 1
        }
    }
    return "[]"
}

fn pg_send_row_desc(fd: i64, cols_json: str, timeout_ms: i64) -> res[i64, str]
    uses [Net.Listen]
{
    let n_cols: i64 = json_array_len(cols_json).unwrap_or(0)
    if n_cols <= 0 { return Ok(0) }
    let mut pl: str = pg_u16_hex(n_cols)
    let mut i: i64 = 0
    while i < n_cols {
        let elem: str = json_array_at(cols_json, i).unwrap_or("\"\"")
        let mut cname: str = elem
        let el: i64 = str_len(elem)
        if el >= 2 && str_eq(str_slice(elem, 0, 1), "\"") && str_eq(str_slice(elem, el - 1, el), "\"") {
            cname = str_slice(elem, 1, el - 1)
        }
        pl = str_concat(pl, str_concat(pg_ascii_hex(cname), "00"))
        // table_oid(0) attr_num(0) type_oid(25=text) type_size(-1=ffff) type_mod(-1=ffffffff) fmt(0=text)
        pl = str_concat(pl, "00000000000000000019ffffffffffff0000")
        i = i + 1
    }
    return pg_send_frame(fd, "54", pl, timeout_ms)
}

fn pg_send_data_row(fd: i64, row_json: str, timeout_ms: i64) -> res[i64, str]
    uses [Net.Listen]
{
    let n_cells: i64 = json_array_len(row_json).unwrap_or(0)
    let mut pl: str = pg_u16_hex(n_cells)
    let mut i: i64 = 0
    while i < n_cells {
        let elem: str = str_trim(json_array_at(row_json, i).unwrap_or("null"))
        if str_eq(elem, "null") {
            pl = str_concat(pl, "ffffffff")
        } else {
            let mut txt: str = elem
            let el: i64 = str_len(elem)
            if el >= 2 && str_eq(str_slice(elem, 0, 1), "\"") && str_eq(str_slice(elem, el - 1, el), "\"") {
                txt = str_replace(str_slice(elem, 1, el - 1), "\\\"", "\"")
            }
            let txt_h: str = pg_ascii_hex(txt)
            pl = str_concat(pl, str_concat(pg_i32_hex(str_len(txt_h) / 2), txt_h))
        }
        i = i + 1
    }
    return pg_send_frame(fd, "44", pl, timeout_ms)
}

fn pg_emit_sql_result(fd: i64, res_json: str, ok_status: i64, timeout_ms: i64) -> res[i64, str]
    uses [Net.Listen]
{
    if ok_status != 200 || str_contains(res_json, "\"ok\":false") {
        let code: str = pg_json_extract_str_field(res_json, "code")
        let err: str = pg_json_extract_str_field(res_json, "error")
        let mut c_out: str = code
        if str_len(c_out) == 0 { c_out = "42601" }
        let mut e_out: str = err
        if str_len(e_out) == 0 { e_out = "query failed" }
        return pg_send_error(fd, c_out, e_out, timeout_ms)
    }
    let cmd: str = pg_json_extract_str_field(res_json, "command")
    if str_eq(cmd, "EMPTY") {
        return pg_send_frame(fd, "49", "", timeout_ms)
    }
    let count: i64 = pg_json_extract_i64_field(res_json, "row_count")
    if str_eq(cmd, "SELECT") || str_eq(cmd, "SHOW") || str_eq(cmd, "STRATAQL") {
        let cols_j: str = pg_json_extract_array(res_json, "columns")
        let rows_j: str = pg_json_extract_array(res_json, "rows")
        if json_array_len(cols_j).unwrap_or(0) > 0 {
            let _td: res[i64, str] = pg_send_row_desc(fd, cols_j, timeout_ms)
            let n_rows: i64 = json_array_len(rows_j).unwrap_or(0)
            let mut ri: i64 = 0
            while ri < n_rows {
                let r_j: str = json_array_at(rows_j, ri).unwrap_or("[]")
                let _dr: res[i64, str] = pg_send_data_row(fd, r_j, timeout_ms)
                ri = ri + 1
            }
        }
    }
    return pg_send_cmd_complete(fd, cmd, count, timeout_ms)
}

pub fn strata_pgwire_serve(db_in: StrataDb, host: str, port: i64, max_conns: i64, timeout_ms: i64, auth_token: str) -> res[i64, str]
    uses [IO, FS.Read, FS.Write, Clock, Net.Listen]
{
    let mut db: StrataDb = db_in
    let listen_fd: i64 = tcp_listen_addr(host, port)
    if listen_fd < 0 {
        return Err("failed to bind pgwire TCP listener")
    }
    let bound_port: i64 = tcp_listen_port(listen_fd)
    print(str_concat(str_concat("Strata native pgwire v3 listening on postgresql://", host), str_concat(":", i64_to_str(bound_port))))
    let mut served: i64 = 0
    let mut running: bool = true
    while running {
        let cli_fd: i64 = tcp_accept_timeout(listen_fd, timeout_ms)
        if cli_fd >= 0 {
            let mut tenant: str = "default"
            let mut authed: bool = true
            let mut startup_done: bool = false
            while !startup_done {
                let hdr_h: str = tcp_read_exact_hex(cli_fd, 8, timeout_ms)
                if str_len(hdr_h) != 16 {
                    authed = false
                    startup_done = true
                } else {
                    let msg_len: i64 = pg_hex_i32_be(hdr_h, 0)
                    let code: i64 = pg_hex_i32_be(hdr_h, 4)
                    if code == 80877103 {
                        // SSLRequest -> reply 'N'
                        let _n: res[i64, str] = tcp_write_hex(cli_fd, "4e", timeout_ms)
                    } else if code == 196608 {
                        let body_len: i64 = msg_len - 8
                        if body_len > 0 {
                            let body_h: str = tcp_read_exact_hex(cli_fd, body_len, timeout_ms)
                            tenant = pg_extract_startup_db(body_h)
                        }
                        startup_done = true
                    } else {
                        let _e: res[i64, str] = pg_send_error(cli_fd, "0A000", "unsupported protocol version", timeout_ms)
                        authed = false
                        startup_done = true
                    }
                }
            }

            if authed && str_len(auth_token) > 0 {
                let _req_pw: res[i64, str] = pg_send_frame(cli_fd, "52", "00000003", timeout_ms)
                let p_hdr: str = tcp_read_exact_hex(cli_fd, 5, timeout_ms)
                if str_len(p_hdr) != 10 || !str_eq(str_slice(p_hdr, 0, 2), "70") {
                    let _e: res[i64, str] = pg_send_error(cli_fd, "28P01", "expected password message", timeout_ms)
                    authed = false
                } else {
                    let p_len: i64 = pg_hex_i32_be(p_hdr, 1) - 4
                    let p_body_h: str = tcp_read_exact_hex(cli_fd, p_len, timeout_ms)
                    let provided: str = pg_hex_to_ascii(p_body_h, 0, p_len)
                    if !ct_eq(provided, auth_token) {
                        let _e: res[i64, str] = pg_send_error(cli_fd, "28P01", "password authentication failed", timeout_ms)
                        authed = false
                    }
                }
            }

            if authed {
                let _ok: res[i64, str] = pg_send_frame(cli_fd, "52", "00000000", timeout_ms)
                let _p1: res[i64, str] = pg_send_param(cli_fd, "server_version", "16.0 (Strata 0.7.0 native NC)", timeout_ms)
                let _p2: res[i64, str] = pg_send_param(cli_fd, "server_encoding", "UTF8", timeout_ms)
                let _p3: res[i64, str] = pg_send_param(cli_fd, "client_encoding", "UTF8", timeout_ms)
                let _p4: res[i64, str] = pg_send_param(cli_fd, "standard_conforming_strings", "on", timeout_ms)
                let _k: res[i64, str] = pg_send_frame(cli_fd, "4b", "0000000100000539", timeout_ms)
                let _z: res[i64, str] = pg_send_ready(cli_fd, timeout_ms)

                let mut active: bool = true
                while active {
                    let fh: str = tcp_read_exact_hex(cli_fd, 5, timeout_ms)
                    if str_len(fh) != 10 {
                        active = false
                    } else {
                        let tag: str = str_slice(fh, 0, 2)
                        let plen: i64 = pg_hex_i32_be(fh, 1) - 4
                        let mut pl_h: str = ""
                        if plen > 0 {
                            pl_h = tcp_read_exact_hex(cli_fd, plen, timeout_ms)
                        }
                        if str_eq(tag, "58") {
                            // Terminate ('X')
                            active = false
                        } else if str_eq(tag, "51") {
                            // Simple Query ('Q')
                            let q_str: str = pg_hex_to_ascii(pl_h, 0, plen)
                            let res: SqlExecResult = strata_exec_sql(db, tenant, q_str)
                            db = res.db
                            let _em: res[i64, str] = pg_emit_sql_result(cli_fd, res.body_json, res.status, timeout_ms)
                            let _rz: res[i64, str] = pg_send_ready(cli_fd, timeout_ms)
                        } else if str_eq(tag, "53") {
                            // Sync ('S')
                            let _rz: res[i64, str] = pg_send_ready(cli_fd, timeout_ms)
                        } else {
                            let _ue: res[i64, str] = pg_send_error(cli_fd, "0A000", "unsupported message type", timeout_ms)
                            let _rz: res[i64, str] = pg_send_ready(cli_fd, timeout_ms)
                        }
                    }
                }
            }
            tcp_close(cli_fd)
            served = served + 1
        }
        if max_conns > 0 && served >= max_conns {
            running = false
        }
    }
    tcp_close(listen_fd)
    return Ok(served)
}
