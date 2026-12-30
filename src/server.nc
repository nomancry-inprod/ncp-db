mod server

import types
import merkle
import engine
import nql
import sql

// Strata Live HTTP/1.1 TCP Server (Phase 2).
// Zero external dependencies; supports optional constant-time Bearer Auth (`ct_eq`).

pub struct HttpDispatchResult {
    db: StrataDb,
    response: str,
}

pub fn http_extract_body(raw_req: str) -> str {
    let n: i64 = str_len(raw_req)
    let mut i: i64 = 0
    while i + 3 < n {
        if str_eq(str_slice(raw_req, i, i + 4), "\r\n\r\n") {
            return str_slice(raw_req, i + 4, n)
        }
        i = i + 1
    }
    return ""
}

pub fn http_text_resp(status: i64, content_type: str, body: str) -> str {
    let reason: str = http_status_reason(status)
    let mut r: str = "HTTP/1.1 "
    r = str_concat(r, i64_to_str(status))
    r = str_concat(r, " ")
    r = str_concat(r, reason)
    r = str_concat(r, "\r\nContent-Type: ")
    r = str_concat(r, content_type)
    r = str_concat(r, "\r\nContent-Length: ")
    r = str_concat(r, i64_to_str(str_len(body)))
    r = str_concat(r, "\r\nConnection: close\r\n\r\n")
    return str_concat(r, body)
}

pub fn http_json_resp(status: i64, body: str) -> str {
    return http_text_resp(status, "application/json", body)
}

pub fn strip_query_string(path: str) -> str {
    let q: i64 = find_char(path, "?", 0)
    if q < 0 {
        return path
    }
    return str_slice(path, 0, q)
}

pub fn http_query_param(raw_path: str, name: str, default_val: str) -> str {
    let q: i64 = find_char(raw_path, "?", 0)
    if q < 0 {
        return default_val
    }
    let qs: str = str_slice(raw_path, q + 1, str_len(raw_path))
    let prefix: str = str_concat(name, "=")
    let qlen: i64 = str_len(qs)
    let mut pos: i64 = 0
    while pos < qlen {
        let amp: i64 = find_char(qs, "&", pos)
        let mut end_p: i64 = amp
        if end_p < 0 { end_p = qlen }
        let part: str = str_slice(qs, pos, end_p)
        if str_starts_with(part, prefix) {
            return str_slice(part, str_len(prefix), str_len(part))
        }
        if amp < 0 {
            pos = qlen
        } else {
            pos = amp + 1
        }
    }
    return default_val
}

pub fn extract_tenant_param(path: str) -> str {
    let t: str = http_query_param(path, "tenant", "default")
    if str_len(t) == 0 {
        return "default"
    }
    return t
}

pub fn strata_metrics_prometheus(db: StrataDb) -> str {
    let st: DbStats = strata_stats(db)
    let mut m: str = "# HELP strata_seq Current WAL sequence number\n# TYPE strata_seq gauge\nstrata_seq "
    m = str_concat(m, i64_to_str(st.seq))
    m = str_concat(m, "\n# HELP strata_live_keys Number of live keys in memory\n# TYPE strata_live_keys gauge\nstrata_live_keys ")
    m = str_concat(m, i64_to_str(st.live_keys))
    m = str_concat(m, "\n# HELP strata_wal_frames Number of active WAL frames since last compaction\n# TYPE strata_wal_frames gauge\nstrata_wal_frames ")
    m = str_concat(m, i64_to_str(st.wal_frames))
    m = str_concat(m, "\n# HELP strata_tables_total Number of tables\n# TYPE strata_tables_total gauge\nstrata_tables_total ")
    m = str_concat(m, i64_to_str(st.tables_count))
    m = str_concat(m, "\n# HELP strata_indexes_total Number of secondary indexes\n# TYPE strata_indexes_total gauge\nstrata_indexes_total ")
    m = str_concat(m, i64_to_str(st.indexes_count))
    m = str_concat(m, "\n# HELP strata_index_hits_total Total secondary index lookup hits\n# TYPE strata_index_hits_total counter\nstrata_index_hits_total ")
    m = str_concat(m, i64_to_str(st.index_hits))
    m = str_concat(m, "\n# HELP strata_vectors_total Number of stored dense vectors\n# TYPE strata_vectors_total gauge\nstrata_vectors_total ")
    m = str_concat(m, i64_to_str(st.vectors_count))
    m = str_concat(m, "\n# HELP strata_torn_tail_repaired Whether a torn WAL tail was repaired on open\n# TYPE strata_torn_tail_repaired gauge\nstrata_torn_tail_repaired ")
    if st.torn_tail_repaired {
        m = str_concat(m, "1\n")
    } else {
        m = str_concat(m, "0\n")
    }
    return m
}

pub fn check_bearer_auth(raw_req: str, expected_token: str) -> bool {
    if str_len(expected_token) == 0 {
        return true
    }
    let auth_hdr: str = http_parse_header(raw_req, "Authorization").unwrap_or("")
    if !str_starts_with(auth_hdr, "Bearer ") {
        return false
    }
    let provided: str = str_trim(str_slice(auth_hdr, 7, str_len(auth_hdr)))
    return ct_eq(provided, expected_token)
}

pub fn strata_http_dispatch_auth(db: StrataDb, raw_req: str, auth_token: str) -> HttpDispatchResult
    uses [FS.Read, FS.Write, Clock]
{
    let method: str = http_parse_method(raw_req)
    let raw_path: str = http_parse_path(raw_req)
    if str_contains(raw_path, "..") || str_contains(raw_path, "\\") {
        return HttpDispatchResult {
            db: db,
            response: http_json_resp(400, "{\"ok\":false,\"error\":\"invalid path\"}"),
        }
    }
    let path: str = strip_query_string(raw_path)
    let tenant: str = extract_tenant_param(raw_path)
    let body: str = http_extract_body(raw_req)

    if str_eq(path, "/health") {
        if !str_eq(method, "GET") {
            return HttpDispatchResult { db: db, response: http_json_resp(405, "{\"ok\":false,\"error\":\"method not allowed\"}") }
        }
        return HttpDispatchResult {
            db: db,
            response: http_json_resp(200, "{\"ok\":true,\"engine\":\"strata\",\"version\":\"0.9.0\"}"),
        }
    }

    if !check_bearer_auth(raw_req, auth_token) {
        return HttpDispatchResult {
            db: db,
            response: http_json_resp(401, "{\"ok\":false,\"error\":\"unauthorized\"}"),
        }
    }

    if str_eq(path, "/metrics") && str_eq(method, "GET") {
        let prom: str = strata_metrics_prometheus(db)
        return HttpDispatchResult { db: db, response: http_text_resp(200, "text/plain; version=0.0.4; charset=utf-8", prom) }
    }

    if str_eq(path, "/stats") && str_eq(method, "GET") {
        let out: NqlExecResult = strata_exec_nql(db, tenant, "STATS")
        return HttpDispatchResult { db: out.db, response: http_json_resp(out.res.status, out.res.body_json) }
    }

    if str_eq(path, "/verify") && str_eq(method, "GET") {
        let out: NqlExecResult = strata_exec_nql(db, tenant, "VERIFY")
        return HttpDispatchResult { db: out.db, response: http_json_resp(out.res.status, out.res.body_json) }
    }

    if str_eq(path, "/gc") && str_eq(method, "POST") {
        let out: NqlExecResult = strata_exec_nql(db, tenant, "GC TTL")
        return HttpDispatchResult { db: out.db, response: http_json_resp(out.res.status, out.res.body_json) }
    }

    if str_eq(path, "/import") && str_eq(method, "POST") {
        let imp: ImportResult = strata_import_json(db, tenant, body)
        if !imp.ok {
            return HttpDispatchResult { db: imp.db, response: http_json_resp(400, str_concat(str_concat("{\"ok\":false,\"error\":", json_quote(imp.err)), "}")) }
        }
        let j: str = str_concat(str_concat("{\"ok\":true,\"imported\":", i64_to_str(imp.imported)), str_concat(",\"seq\":", str_concat(i64_to_str(imp.db.seq), "}")))
        return HttpDispatchResult { db: imp.db, response: http_json_resp(200, j) }
    }

    if str_eq(path, "/replicate") && str_eq(method, "GET") {
        let since_raw: str = http_query_param(raw_path, "since", "0")
        let since_seq: i64 = parse_i64(since_raw)
        let body_rep: str = strata_replicate_since_json(db, since_seq)
        return HttpDispatchResult { db: db, response: http_json_resp(200, body_rep) }
    }

    if str_eq(path, "/replicate") && str_eq(method, "POST") {
        let ap: ApplyWalResult = strata_apply_wal_chunk(db, body)
        if !ap.ok {
            return HttpDispatchResult { db: ap.db, response: http_json_resp(409, str_concat(str_concat("{\"ok\":false,\"error\":", json_quote(ap.err)), "}")) }
        }
        let j: str = str_concat(str_concat("{\"ok\":true,\"applied\":", i64_to_str(ap.applied)), str_concat(",\"seq\":", str_concat(i64_to_str(ap.db.seq), "}")))
        return HttpDispatchResult { db: ap.db, response: http_json_resp(200, j) }
    }

    if str_eq(path, "/export") && str_eq(method, "GET") {
        let out: NqlExecResult = strata_exec_nql(db, tenant, "EXPORT")
        return HttpDispatchResult { db: out.db, response: http_json_resp(out.res.status, out.res.body_json) }
    }

    if str_eq(path, "/compact") && str_eq(method, "POST") {
        let out: NqlExecResult = strata_exec_nql(db, tenant, "COMPACT")
        return HttpDispatchResult { db: out.db, response: http_json_resp(out.res.status, out.res.body_json) }
    }

    if str_eq(path, "/query") && str_eq(method, "POST") {
        let out: NqlExecResult = strata_exec_nql(db, tenant, body)
        return HttpDispatchResult { db: out.db, response: http_json_resp(out.res.status, out.res.body_json) }
    }

    if str_eq(path, "/sql") && str_eq(method, "POST") {
        let out: SqlExecResult = strata_exec_sql(db, tenant, body)
        return HttpDispatchResult { db: out.db, response: http_json_resp(out.status, out.body_json) }
    }

    if str_starts_with(path, "/kv/") {
        let key: str = str_slice(path, 4, str_len(path))
        if str_len(key) == 0 {
            return HttpDispatchResult { db: db, response: http_json_resp(400, "{\"ok\":false,\"error\":\"missing key\"}") }
        }
        if str_eq(method, "GET") {
            let out: NqlExecResult = strata_exec_nql(db, tenant, str_concat("GET ", key))
            return HttpDispatchResult { db: out.db, response: http_json_resp(out.res.status, out.res.body_json) }
        }
        if str_eq(method, "PUT") {
            let out: NqlExecResult = strata_exec_nql(db, tenant, str_concat(str_concat("PUT ", key), str_concat(" ", body)))
            return HttpDispatchResult { db: out.db, response: http_json_resp(out.res.status, out.res.body_json) }
        }
        if str_eq(method, "DELETE") {
            let out: NqlExecResult = strata_exec_nql(db, tenant, str_concat("DEL ", key))
            return HttpDispatchResult { db: out.db, response: http_json_resp(out.res.status, out.res.body_json) }
        }
        return HttpDispatchResult { db: db, response: http_json_resp(405, "{\"ok\":false,\"error\":\"method not allowed\"}") }
    }

    return HttpDispatchResult {
        db: db,
        response: http_json_resp(404, "{\"ok\":false,\"error\":\"route not found\"}"),
    }
}


fn http_find_hdr_end(buf: str) -> i64 {
    let n: i64 = str_len(buf)
    let mut i: i64 = 0
    while i + 3 < n {
        if str_eq(str_slice(buf, i, i + 4), "\r\n\r\n") {
            return i + 4
        }
        i = i + 1
    }
    return -1
}

fn http_read_full_request(cli_fd: i64) -> str
    uses [Net.Listen]
{
    let max_bytes: i64 = 16777216
    let mut buf: str = reactor_recv_nb(cli_fd, 65536)
    if str_len(buf) == 0 {
        return ""
    }
    let mut hdr_end: i64 = http_find_hdr_end(buf)
    let mut empty_reads: i64 = 0
    while hdr_end < 0 && str_len(buf) < 65536 && empty_reads < 8 {
        let chunk: str = reactor_recv_nb(cli_fd, 65536)
        if str_len(chunk) == 0 {
            empty_reads = empty_reads + 1
        } else {
            empty_reads = 0
            buf = str_concat(buf, chunk)
            hdr_end = http_find_hdr_end(buf)
        }
    }
    if hdr_end < 0 {
        return buf
    }
    let cl_str: str = str_trim(http_parse_header(buf, "Content-Length").unwrap_or("0"))
    let cl: i64 = parse_i64(cl_str)
    if cl <= 0 {
        return buf
    }
    let mut target_len: i64 = hdr_end + cl
    if target_len > max_bytes {
        target_len = max_bytes
    }
    empty_reads = 0
    while str_len(buf) < target_len && empty_reads < 32 {
        let chunk: str = reactor_recv_nb(cli_fd, 65536)
        if str_len(chunk) == 0 {
            empty_reads = empty_reads + 1
        } else {
            empty_reads = 0
            buf = str_concat(buf, chunk)
        }
    }
    return buf
}

pub fn strata_serve(db_in: StrataDb, host: str, port: i64, max_reqs: i64, timeout_ms: i64, auth_token: str) -> res[i64, str]
    uses [IO, FS.Read, FS.Write, Clock, Net.Listen]
{
    let mut db: StrataDb = db_in
    let listen_fd: i64 = tcp_listen_addr(host, port)
    if listen_fd < 0 {
        return Err("failed to bind TCP listener")
    }
    let bound_port: i64 = tcp_listen_port(listen_fd)
    print(str_concat(str_concat("Strata HTTP/1.1 listening on http://", host), str_concat(":", i64_to_str(bound_port))))
    let mut served: i64 = 0
    let mut running: bool = true
    while running {
        let cli_fd: i64 = tcp_accept_timeout(listen_fd, timeout_ms)
        if cli_fd >= 0 {
            let _rc: i64 = http_set_sock_timeouts(cli_fd, timeout_ms, timeout_ms)
            let raw_req: str = http_read_full_request(cli_fd)
            if str_len(raw_req) > 0 {
                let disp: HttpDispatchResult = strata_http_dispatch_auth(db, raw_req, auth_token)
                db = disp.db
                let _wr: res[i64, str] = tcp_write_all_timeout(cli_fd, disp.response, timeout_ms)
                served = served + 1
            }
            tcp_close(cli_fd)
        }
        if max_reqs > 0 && served >= max_reqs {
            running = false
        }
    }
    tcp_close(listen_fd)
    return Ok(served)
}
