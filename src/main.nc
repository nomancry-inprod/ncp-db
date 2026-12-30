mod main

import types
import merkle
import wal_codec
import vector
import crypto_at_rest
import engine
import nql
import server
import sql
import pgwire
import reflex_filter

// ncp-db v0.9.0 — Zero-Panic, Capability-Bounded, Linear-Transaction Multi-Model DB in Pure NC.
//
// CLI Usage:
//   ncp-db init    --dir <path>
//   ncp-db exec    --dir <path> [--tenant <id>] --q "<NcpDbQL>"
//   ncp-db stats   --dir <path>
//   ncp-db verify  --dir <path>
//   ncp-db export  --dir <path> [--tenant <id>]
//   ncp-db compact --dir <path>
//   ncp-db bench   --dir <path> [--n 500] [--batch]
//   ncp-db serve   --dir <path> [--port 7432] [--max-reqs 0] [--auth-token <tok>]

pub fn print_usage() uses [IO] {
    print("ncp-db v0.9.0 — Multi-Model Verifiable Database Engine (Pure NC)")
    print("Commands:")
    print("  init    --dir <path>                       Initialize a ncp-db data directory")
    print("  exec    --dir <path> --q \"<NcpDbQL>\"      Execute a NcpDbQL query")
    print("  stats   --dir <path>                       Show live DB, index & Merkle stats")
    print("  verify  --dir <path>                       Cryptographically verify WAL on disk")
    print("  export  --dir <path> [--tenant <id>]       Export deterministic JSON backup")
    print("  compact --dir <path>                       Compact WAL into an atomic snapshot")
    print("  bench   --dir <path> [--n 500] [--batch]   Run durable WAL write + read benchmark")
    print("  serve   --dir <path> [--port 7432]         Start live HTTP/1.1 JSON API server")
}

pub fn run_bench(dir: str, count: i64, use_batch: bool) -> i64
    uses [IO, FS.Read, FS.Write, Clock]
{
    let opened: res[NcpDb, str] = ncp_db_open(dir)
    match opened {
        Err(e) => {
            print(str_concat("bench error: ", e))
            return 1
        }
        Ok(db_in) => {
            let mut db: NcpDb = db_in
            let t0: i64 = clock_now_ms()
            if use_batch {
                let cr: res[NcpDb, str] = ncp_db_batch_put_bench(db, "bench", count)
                match cr {
                    Ok(next_db) => { db = next_db }
                    Err(e) => {
                        print(str_concat("batch write failed: ", e))
                        return 1
                    }
                }
            } else {
                let mut i: i64 = 0
                while i < count {
                    let k: str = str_concat("bench:k:", i64_to_str(i))
                    let v: str = str_concat("{\"i\":", str_concat(i64_to_str(i), ",\"engine\":\"ncp-db\"}"))
                    let wr: res[NcpDb, str] = ncp_db_put(db, "bench", k, v, 0)
                    match wr {
                        Ok(next_db) => { db = next_db }
                        Err(e) => {
                            print(str_concat("write failed: ", e))
                            return 1
                        }
                    }
                    i = i + 1
                }
            }
            let t1: i64 = clock_now_ms()
            let mut hits: i64 = 0
            let mut j: i64 = 0
            while j < count {
                let k: str = str_concat("bench:k:", i64_to_str(j))
                if ncp_db_get(db, "bench", k).is_some() {
                    hits = hits + 1
                }
                j = j + 1
            }
            let t2: i64 = clock_now_ms()
            let w_ms: i64 = t1 - t0
            let r_ms: i64 = t2 - t1
            let vr: VerifyResult = ncp_db_verify_on_disk(db)
            let mut mode_str: str = "per_op"
            if use_batch { mode_str = "group_commit" }
            let mut out: str = "{\"ok\":"
            out = str_concat(out, json_encode_bool(vr.ok))
            out = str_concat(out, ",\"mode\":")
            out = str_concat(out, json_quote(mode_str))
            out = str_concat(out, ",\"ops\":")
            out = str_concat(out, i64_to_str(count))
            out = str_concat(out, ",\"write_ms\":")
            out = str_concat(out, i64_to_str(w_ms))
            out = str_concat(out, ",\"read_ms\":")
            out = str_concat(out, i64_to_str(r_ms))
            out = str_concat(out, ",\"hits\":")
            out = str_concat(out, i64_to_str(hits))
            out = str_concat(out, ",\"merkle_root\":")
            out = str_concat(out, json_quote(vr.merkle_root))
            out = str_concat(out, "}")
            print(out)
            return 0
        }
    }
    return 0
}

pub fn main() -> i64
    uses [IO, FS.Read, FS.Write, Clock, CLI, Net.Listen]
{
    if args_len() < 2 {
        print_usage()
        return 0
    }
    let cmd: str = args_get(1).unwrap_or("")
    let dir: str = cli_flag("--dir").unwrap_or("./ncp_db_data")
    let tenant: str = cli_flag("--tenant").unwrap_or("default")

    if str_eq(cmd, "init") {
        let opened: res[NcpDb, str] = ncp_db_open(dir)
        match opened {
            Ok(db) => {
                let st: DbStats = ncp_db_stats(db)
                print(str_concat(str_concat("{\"ok\":true,\"dir\":", json_quote(dir)), str_concat(",\"seq\":", str_concat(i64_to_str(st.seq), "}"))))
                return 0
            }
            Err(e) => {
                print(str_concat("error: ", e))
                return 1
            }
        }
    }

    if str_eq(cmd, "exec") {
        let q: str = cli_flag("--q").unwrap_or("")
        let opened: res[NcpDb, str] = ncp_db_open(dir)
        match opened {
            Ok(db) => {
                let res_nql: NqlExecResult = ncp_db_exec_nql(db, tenant, q)
                print(res_nql.res.body_json)
                if res_nql.res.ok { return 0 }
                return 1
            }
            Err(e) => {
                print(str_concat("error: ", e))
                return 1
            }
        }
    }

    if str_eq(cmd, "stats") || str_eq(cmd, "verify") || str_eq(cmd, "compact") || str_eq(cmd, "export") {
        let mut q: str = "STATS"
        if str_eq(cmd, "verify") { q = "VERIFY" }
        if str_eq(cmd, "compact") { q = "COMPACT" }
        if str_eq(cmd, "export") { q = "EXPORT" }
        let opened: res[NcpDb, str] = ncp_db_open(dir)
        match opened {
            Ok(db) => {
                let res_nql: NqlExecResult = ncp_db_exec_nql(db, tenant, q)
                print(res_nql.res.body_json)
                if res_nql.res.ok { return 0 }
                return 1
            }
            Err(e) => {
                print(str_concat("error: ", e))
                return 1
            }
        }
    }

    if str_eq(cmd, "gc") {
        let opened: res[NcpDb, str] = ncp_db_open(dir)
        match opened {
            Ok(db) => {
                let res_nql: NqlExecResult = ncp_db_exec_nql(db, tenant, "GC TTL")
                print(res_nql.res.body_json)
                if res_nql.res.ok { return 0 }
                return 1
            }
            Err(e) => {
                print(str_concat("error: ", e))
                return 1
            }
        }
    }

    if str_eq(cmd, "replicate") {
        let since_seq: i64 = parse_i64(cli_flag("--since").unwrap_or("0"))
        let opened: res[NcpDb, str] = ncp_db_open(dir)
        match opened {
            Ok(db) => {
                print(ncp_db_replicate_since_json(db, since_seq))
                return 0
            }
            Err(e) => {
                print(str_concat("error: ", e))
                return 1
            }
        }
    }

    if str_eq(cmd, "bench") {
        let n_str: str = cli_flag("--n").unwrap_or("200")
        let n: i64 = parse_i64(n_str)
        let use_batch: bool = cli_has_flag("--batch")
        return run_bench(dir, n, use_batch)
    }

    if str_eq(cmd, "pgwire") {
        let host: str = cli_flag("--host").unwrap_or("127.0.0.1")
        let mut port: i64 = 5433
        match parse_listen_port(cli_flag("--port").unwrap_or("5433")) {
            Ok(p) => { port = p.raw() }
            Err(e) => { print(str_concat("error: invalid --port: ", e)) return 1 }
        }
        let mut max_conns: i64 = 0
        match parse_non_neg_count(cli_flag("--max-conns").unwrap_or("0")) {
            Ok(c) => { max_conns = c.raw() }
            Err(e) => { print(str_concat("error: invalid --max-conns: ", e)) return 1 }
        }
        let auth_token: str = cli_flag("--auth-token").unwrap_or("")
        let opened: res[NcpDb, str] = ncp_db_open(dir)
        match opened {
            Ok(db) => {
                let sr: res[i64, str] = ncp_db_pgwire_serve(db, host, port, max_conns, 5000, auth_token)
                match sr {
                    Ok(_n) => return 0,
                    Err(e) => {
                        print(str_concat("pgwire error: ", e))
                        return 1
                    }
                }
            }
            Err(e) => {
                print(str_concat("open error: ", e))
                return 1
            }
        }
    }

    if str_eq(cmd, "serve") {
        let host: str = cli_flag("--host").unwrap_or("127.0.0.1")
        let mut port: i64 = 7432
        match parse_listen_port(cli_flag("--port").unwrap_or("7432")) {
            Ok(p) => { port = p.raw() }
            Err(e) => { print(str_concat("error: invalid --port: ", e)) return 1 }
        }
        let mut max_reqs: i64 = 0
        match parse_non_neg_count(cli_flag("--max-reqs").unwrap_or("0")) {
            Ok(c) => { max_reqs = c.raw() }
            Err(e) => { print(str_concat("error: invalid --max-reqs: ", e)) return 1 }
        }
        let auth_token: str = cli_flag("--auth-token").unwrap_or("")
        let opened: res[NcpDb, str] = ncp_db_open(dir)
        match opened {
            Ok(db) => {
                let sr: res[i64, str] = ncp_db_serve(db, host, port, max_reqs, 5000, auth_token)
                match sr {
                    Ok(_) => return 0,
                    Err(e) => {
                        print(str_concat("server error: ", e))
                        return 1
                    }
                }
            }
            Err(e) => {
                print(str_concat("error: ", e))
                return 1
            }
        }
    }

    print_usage()
    return 0
}

// ============================================================================
// Comprehensive Verification Test Suite (`nc test`)
// ============================================================================

pub fn test_merkle_tree_and_proof() {
    let l0: str = ncp_db_merkle_leaf("alpha")
    let l1: str = ncp_db_merkle_leaf("beta")
    let l2: str = ncp_db_merkle_leaf("gamma")
    let leaves: str = nl_append(nl_append(l0, l1), l2)
    let root: str = ncp_db_merkle_root(leaves)
    assert(str_len(root) == 64)

    let p0: str = ncp_db_merkle_proof(leaves, 0)
    let p2: str = ncp_db_merkle_proof(leaves, 2)
    assert(ncp_db_merkle_verify(root, l0, p0))
    assert(ncp_db_merkle_verify(root, l2, p2))
    assert(!ncp_db_merkle_verify(root, ncp_db_merkle_leaf("tampered"), p0))
}

pub fn test_wal_codec_roundtrip() {
    let raw: str = wal_encode_frame(1, 1700000000, "PUT", "acme", "k|1\nx", "val|with\nnewlines", 0, ncp_db_zero_hash())
    let dec: WalDecodeResult = wal_decode_frame(raw, 0)
    assert(dec.ok)
    assert(dec.frame.seq == 1)
    assert(str_eq(dec.frame.tenant, "acme"))
    assert(str_eq(dec.frame.key, "k|1\nx"))
    assert(str_eq(dec.frame.value, "val|with\nnewlines"))

    let bad: str = str_replace(raw, "newlines", "newlined")
    let dec_bad: WalDecodeResult = wal_decode_frame(bad, 0)
    assert(!dec_bad.ok)
}

pub fn test_vector_cosine_and_topk() {
    let s_same: f64 = vec_cosine_csv("1.0,0.0,0.0", "1.0,0.0,0.0")
    assert(s_same > 0.999)
    let s_orth: f64 = vec_cosine_csv("1.0,0.0,0.0", "0.0,1.0,0.0")
    assert(f64_abs(s_orth) < 0.001)

    let mut vm: map[str, str] = map[str, str]()
    vm.set("doc1", vec_pack_record("0.9,0.1,0.0", "{\"topic\":\"db\"}"))
    vm.set("doc2", vec_pack_record("0.0,1.0,0.0", "{\"topic\":\"ui\"}"))
    vm.set("doc3", vec_pack_record("1.0,0.0,0.0", "{\"topic\":\"ncp-db\"}"))
    let ids: str = nl_append(nl_append("doc1", "doc2"), "doc3")
    let hits: str = vec_search_top_k_json("1.0,0.0,0.0", ids, vm, 2)
    assert(str_contains(hits, "\"id\":\"doc3\""))
    assert(str_contains(hits, "\"id\":\"doc1\""))
    assert(!str_contains(hits, "\"id\":\"doc2\""))
}

pub fn test_linear_tx_and_mvcc_time_travel()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_tx_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))

    // Linear transaction atomic group-commit (single fsync)
    let tx0: TxLease = ncp_db_tx_begin("org1")
    let tx1: TxLease = ncp_db_tx_put(tx0, "balance", "100", 0)
    let tx2: TxLease = ncp_db_tx_put(tx1, "status", "active", 0)
    db = ncp_db_tx_commit(db, tx2).unwrap_or(db)
    assert(db.seq == 2)

    // Linear transaction rollback (consumed without mutating DB)
    let rtx0: TxLease = ncp_db_tx_begin("org1")
    let rtx1: TxLease = ncp_db_tx_put(rtx0, "balance", "999999", 0)
    assert(ncp_db_tx_rollback(rtx1))
    assert(str_eq(ncp_db_get(db, "org1", "balance").unwrap_or(""), "100"))

    // Update balance at seq 3 -> MVCC time-travel AS OF 1 still sees 100
    db = ncp_db_put(db, "org1", "balance", "250", 0).unwrap_or(db)
    assert(str_eq(ncp_db_get(db, "org1", "balance").unwrap_or(""), "250"))
    assert(str_eq(ncp_db_get_as_of(db, "org1", "balance", 1).unwrap_or(""), "100"))
    assert(str_eq(ncp_db_get_as_of(db, "org1", "balance", 3).unwrap_or(""), "250"))

    // Verify persistence across cold reopen
    let db2: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    assert(db2.seq == 3)
    assert(str_eq(ncp_db_get(db2, "org1", "balance").unwrap_or(""), "250"))
    assert(str_eq(ncp_db_get_as_of(db2, "org1", "balance", 1).unwrap_or(""), "100"))

    let vr: VerifyResult = ncp_db_verify_on_disk(db2)
    assert(vr.ok)
    assert(vr.checked_frames == 3)
}

pub fn test_nql_tables_vectors_and_tenants()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_nql_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))

    let r1: NqlExecResult = ncp_db_exec_nql(db, "t1", "CREATE TABLE users")
    assert(r1.res.ok)
    db = r1.db

    let r2: NqlExecResult = ncp_db_exec_nql(db, "t1", "INSERT INTO users ID u1 VALUE {\"name\":\"Natt\",\"role\":\"admin\",\"score\":95}")
    assert(r2.res.ok)
    db = r2.db

    let r3: NqlExecResult = ncp_db_exec_nql(db, "t1", "INSERT INTO users ID u2 VALUE {\"name\":\"Ada\",\"role\":\"dev\",\"score\":80}")
    assert(r3.res.ok)
    db = r3.db

    let sel: NqlExecResult = ncp_db_exec_nql(db, "t1", "SELECT FROM users WHERE role = admin")
    assert(sel.res.ok)
    assert(str_contains(sel.res.body_json, "\"Natt\""))
    assert(!str_contains(sel.res.body_json, "\"Ada\""))
    db = sel.db

    let sel_t2: NqlExecResult = ncp_db_exec_nql(db, "t2", "SELECT FROM users")
    assert(str_contains(sel_t2.res.body_json, "\"rows\":[]"))
    db = sel_t2.db

    let v1: NqlExecResult = ncp_db_exec_nql(db, "t1", "VEC PUT e1 1.0,0.0,0.0 META {\"label\":\"kernel\"}")
    assert(v1.res.ok)
    db = v1.db
    let v2: NqlExecResult = ncp_db_exec_nql(db, "t1", "VEC PUT e2 0.0,1.0,0.0 META {\"label\":\"frontend\"}")
    assert(v2.res.ok)
    db = v2.db

    let vs: NqlExecResult = ncp_db_exec_nql(db, "t1", "VEC SEARCH 0.99,0.05,0.0 TOP 1")
    assert(vs.res.ok)
    assert(str_contains(vs.res.body_json, "\"id\":\"e1\""))
}

pub fn test_secondary_indexes_and_compaction_reload()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_idx_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))

    let t: NqlExecResult = ncp_db_exec_nql(db, "app", "CREATE TABLE orders")
    assert(t.res.ok)
    db = t.db

    let i1: NqlExecResult = ncp_db_exec_nql(db, "app", "INSERT INTO orders ID o1 VALUE {\"status\":\"paid\",\"total\":500}")
    db = i1.db
    let i2: NqlExecResult = ncp_db_exec_nql(db, "app", "INSERT INTO orders ID o2 VALUE {\"status\":\"pending\",\"total\":120}")
    db = i2.db

    // Create secondary index after rows already exist -> backfills existing rows
    let ci: NqlExecResult = ncp_db_exec_nql(db, "app", "CREATE INDEX orders status")
    assert(ci.res.ok)
    db = ci.db

    let sel: NqlExecResult = ncp_db_exec_nql(db, "app", "SELECT FROM orders WHERE status = paid")
    assert(str_contains(sel.res.body_json, "\"used_index\":true"))
    assert(str_contains(sel.res.body_json, "\"o1\""))
    assert(!str_contains(sel.res.body_json, "\"o2\""))
    db = sel.db
    assert(db.index_hits == 1)

    // Update row o2 from pending -> paid; index must stay consistent
    let upd: NqlExecResult = ncp_db_exec_nql(db, "app", "INSERT INTO orders ID o2 VALUE {\"status\":\"paid\",\"total\":150}")
    db = upd.db
    let sel_pend: NqlExecResult = ncp_db_exec_nql(db, "app", "SELECT FROM orders WHERE status = pending")
    assert(str_contains(sel_pend.res.body_json, "\"total\":0"))
    db = sel_pend.db

    // Compact to snapshot & cold reopen -> index must survive and still serve O(1) lookups
    db = ncp_db_compact(db).unwrap_or(db)
    let mut db2: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    let sel_after: NqlExecResult = ncp_db_exec_nql(db2, "app", "SELECT FROM orders WHERE status = paid")
    assert(str_contains(sel_after.res.body_json, "\"used_index\":true"))
    assert(str_contains(sel_after.res.body_json, "\"total\":2"))
    db2 = sel_after.db

    // Drop index -> query falls back to scan
    let di: NqlExecResult = ncp_db_exec_nql(db2, "app", "DROP INDEX orders status")
    assert(di.res.ok)
    db2 = di.db
    let sel_drop: NqlExecResult = ncp_db_exec_nql(db2, "app", "SELECT FROM orders WHERE status = paid")
    assert(str_contains(sel_drop.res.body_json, "\"used_index\":false"))
}

pub fn test_range_operators_count_and_pagination()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_rng_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    db = ncp_db_exec_nql(db, "s", "CREATE TABLE items").db
    db = ncp_db_exec_nql(db, "s", "INSERT INTO items ID i1 VALUE {\"name\":\"a\",\"price\":10}").db
    db = ncp_db_exec_nql(db, "s", "INSERT INTO items ID i2 VALUE {\"name\":\"b\",\"price\":50}").db
    db = ncp_db_exec_nql(db, "s", "INSERT INTO items ID i3 VALUE {\"name\":\"c\",\"price\":100}").db
    db = ncp_db_exec_nql(db, "s", "INSERT INTO items ID i4 VALUE {\"name\":\"d\",\"price\":200}").db

    let gt: NqlExecResult = ncp_db_exec_nql(db, "s", "SELECT FROM items WHERE price >= 50 LIMIT 2 OFFSET 1")
    assert(str_contains(gt.res.body_json, "\"total\":3"))
    assert(str_contains(gt.res.body_json, "\"i3\""))
    assert(str_contains(gt.res.body_json, "\"i4\""))
    assert(!str_contains(gt.res.body_json, "\"i1\""))
    db = gt.db

    let cnt: NqlExecResult = ncp_db_exec_nql(db, "s", "COUNT FROM items WHERE price > 50")
    assert(str_contains(cnt.res.body_json, "\"count\":2"))
    db = cnt.db

    let exp: NqlExecResult = ncp_db_exec_nql(db, "s", "EXPORT")
    assert(str_contains(exp.res.body_json, "\"merkle_root\""))
    assert(str_contains(exp.res.body_json, "\"entries\""))
}

pub fn test_torn_wal_recovery_compaction_and_tamper()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_crash_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    db = ncp_db_put(db, "default", "k1", "v1", 0).unwrap_or(db)
    db = ncp_db_put(db, "default", "k2", "v2", 0).unwrap_or(db)

    let _torn: res[i64, str] = fs_append(db.wal_path, "F|3|1700|PUT|7|default|2|k3|99|partial")
    let mut rec: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    assert(rec.torn_tail)
    assert(rec.seq == 2)
    assert(str_eq(ncp_db_get(rec, "default", "k2").unwrap_or(""), "v2"))

    rec = ncp_db_put(rec, "default", "k3", "v3", 0).unwrap_or(rec)
    assert(!rec.torn_tail)
    assert(rec.seq == 3)
    assert(ncp_db_verify_on_disk(rec).ok)

    rec = ncp_db_compact(rec).unwrap_or(rec)
    let after_compact: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    assert(after_compact.seq == 3)
    assert(str_eq(ncp_db_get(after_compact, "default", "k1").unwrap_or(""), "v1"))
    assert(str_eq(ncp_db_get(after_compact, "default", "k3").unwrap_or(""), "v3"))

    let db_t: NcpDb = ncp_db_put(after_compact, "default", "k4", "safe", 0).unwrap_or(after_compact)
    let wal_orig: str = fs_read(db_t.wal_path).unwrap_or("")
    let wal_evil: str = str_replace(wal_orig, "safe", "evil")
    let _w: res[i64, str] = fs_write_atomic(db_t.wal_path, wal_evil)
    let vr_bad: VerifyResult = ncp_db_verify_on_disk(db_t)
    assert(!vr_bad.ok)
}

pub fn test_http_bearer_auth_and_export()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_http_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))

    // /health stays open even when auth token is enabled
    let h: HttpDispatchResult = ncp_db_http_dispatch_auth(db, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", "secret123")
    assert(str_starts_with(h.response, "HTTP/1.1 200 OK"))
    assert(str_contains(h.response, "\"version\":\"0.9.0\""))
    db = h.db

    // Missing or wrong token rejected with 401
    let u1: HttpDispatchResult = ncp_db_http_dispatch_auth(db, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n", "secret123")
    assert(str_starts_with(u1.response, "HTTP/1.1 401"))
    db = u1.db

    // Valid Bearer token succeeds
    let p: HttpDispatchResult = ncp_db_http_dispatch_auth(db, "PUT /kv/greeting HTTP/1.1\r\nAuthorization: Bearer secret123\r\n\r\nsawasdee", "secret123")
    assert(str_starts_with(p.response, "HTTP/1.1 200 OK"))
    db = p.db

    let exp: HttpDispatchResult = ncp_db_http_dispatch_auth(db, "GET /export HTTP/1.1\r\nAuthorization: Bearer secret123\r\n\r\n", "secret123")
    assert(str_starts_with(exp.response, "HTTP/1.1 200 OK"))
    assert(str_contains(exp.response, "sawasdee"))
    db = exp.db

    let bad: HttpDispatchResult = ncp_db_http_dispatch_auth(db, "GET /kv/../../etc/passwd HTTP/1.1\r\nAuthorization: Bearer secret123\r\n\r\n", "secret123")
    assert(str_starts_with(bad.response, "HTTP/1.1 400"))
}

pub fn test_replication_apply_and_tamper_reject()
    uses [FS.Read, FS.Write, Clock]
{
    let dir_p: str = str_concat("/tmp/ncp_db_test_prim_", i64_to_str(clock_now_ns()))
    let dir_f: str = str_concat("/tmp/ncp_db_test_foll_", i64_to_str(clock_now_ns()))
    let mut primary: NcpDb = ncp_db_open(dir_p).unwrap_or(ncp_db_empty_db(dir_p))
    let mut follower: NcpDb = ncp_db_open(dir_f).unwrap_or(ncp_db_empty_db(dir_f))

    primary = ncp_db_put(primary, "acme", "k1", "v1", 0).unwrap_or(primary)
    primary = ncp_db_put(primary, "acme", "k2", "v2", 0).unwrap_or(primary)
    let raw_delta: str = ncp_db_replicate_raw_since(primary, 0)
    assert(str_len(raw_delta) > 0)

    // Tampered chunk must be rejected with zero mutation to follower
    let evil_delta: str = str_replace(raw_delta, "v2", "v9")
    let ap_bad: ApplyWalResult = ncp_db_apply_wal_chunk(follower, evil_delta)
    assert(!ap_bad.ok)
    follower = ap_bad.db
    assert(follower.seq == 0)

    // Valid chunk replicates cleanly and matches primary Merkle root
    let ap_ok: ApplyWalResult = ncp_db_apply_wal_chunk(follower, raw_delta)
    assert(ap_ok.ok)
    assert(ap_ok.applied == 2)
    follower = ap_ok.db
    assert(follower.seq == 2)
    assert(str_eq(ncp_db_get(follower, "acme", "k1").unwrap_or(""), "v1"))
    assert(str_eq(ncp_db_get(follower, "acme", "k2").unwrap_or(""), "v2"))
    assert(ct_eq(ncp_db_merkle_root_of(primary), ncp_db_merkle_root_of(follower)))
}

pub fn test_backup_export_import_and_ttl_gc()
    uses [FS.Read, FS.Write, Clock]
{
    let dir_src: str = str_concat("/tmp/ncp_db_test_esrc_", i64_to_str(clock_now_ns()))
    let dir_dst: str = str_concat("/tmp/ncp_db_test_edst_", i64_to_str(clock_now_ns()))
    let mut src: NcpDb = ncp_db_open(dir_src).unwrap_or(ncp_db_empty_db(dir_src))
    src = ncp_db_put(src, "bk", "user", "Natt", 0).unwrap_or(src)
    src = ncp_db_put(src, "bk", "role", "architect", 0).unwrap_or(src)
    // Write a key already expired (ttl_ms = 1, checked with sleep or direct past timestamp)
    let exp_json: str = ncp_db_export_json(src, "bk")
    assert(str_contains(exp_json, "\"user\""))

    let mut dst: NcpDb = ncp_db_open(dir_dst).unwrap_or(ncp_db_empty_db(dir_dst))
    let imp: ImportResult = ncp_db_import_json(dst, "bk", exp_json)
    assert(imp.ok)
    assert(imp.imported == 2)
    dst = imp.db
    assert(str_eq(ncp_db_get(dst, "bk", "user").unwrap_or(""), "Natt"))
    assert(str_eq(ncp_db_get(dst, "bk", "role").unwrap_or(""), "architect"))

    // Verify GC TTL runs cleanly on non-expired store
    let g: GcResult = ncp_db_gc_ttl(dst)
    assert(str_len(g.err) == 0)
    assert(g.evicted == 0)
}

pub fn test_aead_encrypt_at_rest_and_context_binding()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_aead_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))

    let good_key: secret[bytes[32]] = ncp_db_derive_key(secret("nomancry-master-passphrase"), dir)
    let wrong_key: secret[bytes[32]] = ncp_db_derive_key(secret("attacker-wrong-passphrase"), dir)

    // Store sensitive value encrypted-at-rest
    db = ncp_db_put_encrypted(db, good_key, "hospital", "patient:001", "{\"name\":\"Somchai\",\"secret\":\"rx-991\"}", 0).unwrap_or(db)

    // Raw WAL on disk MUST NOT contain plaintext; must contain ENC1| envelope
    let raw_wal: str = fs_read(db.wal_path).unwrap_or("")
    assert(str_contains(raw_wal, "ENC1|"))
    assert(!str_contains(raw_wal, "Somchai"))
    assert(!str_contains(raw_wal, "rx-991"))

    // Decrypt with correct key succeeds
    let ok_pt: res[opt[str], str] = ncp_db_get_decrypted(db, good_key, "hospital", "patient:001")
    assert(ok_pt.is_ok())
    let pt_val: str = ok_pt.unwrap_or(None).unwrap_or("")
    assert(str_contains(pt_val, "Somchai"))
    assert(str_contains(pt_val, "rx-991"))

    // Decrypt with wrong key MUST fail authentication
    let bad_pt: res[opt[str], str] = ncp_db_get_decrypted(db, wrong_key, "hospital", "patient:001")
    assert(bad_pt.is_err())

    // Cross-key / cross-tenant ciphertext swap MUST fail Keyed BLAKE2b-256 context MAC
    let stolen_env: str = ncp_db_get(db, "hospital", "patient:001").unwrap_or("")
    let swap_res: res[str, str] = ncp_db_aead_open(good_key, "other_tenant", "patient:001", stolen_env)
    assert(swap_res.is_err())

    // Keyed BLAKE2b-256 root authentication tag differs across keys
    let tag_good: str = ncp_db_keyed_root_tag(db, good_key)
    let tag_wrong: str = ncp_db_keyed_root_tag(db, wrong_key)
    assert(str_len(tag_good) == 64)
    assert(!ct_eq(tag_good, tag_wrong))
}

pub fn test_aead_survives_compaction_and_reopen()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_aead_cmp_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    let k: secret[bytes[32]] = ncp_db_derive_key(secret("ncp-db-compact-key"), dir)
    db = ncp_db_put_encrypted(db, k, "vault", "api_key", "sk_live_secret_value_42", 0).unwrap_or(db)
    db = ncp_db_compact(db).unwrap_or(db)

    // Raw snapshot on disk must still be encrypted
    let raw_snap: str = fs_read(db.snap_path).unwrap_or("")
    assert(str_contains(raw_snap, "ENC1|"))
    assert(!str_contains(raw_snap, "sk_live_secret_value_42"))

    // Reopen cold and decrypt cleanly
    let db2: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    let got: res[opt[str], str] = ncp_db_get_decrypted(db2, k, "vault", "api_key")
    assert(got.is_ok())
    assert(str_eq(got.unwrap_or(None).unwrap_or(""), "sk_live_secret_value_42"))
}


pub fn test_sql_introspection_and_crud()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_sql_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))

    let v: SqlExecResult = ncp_db_exec_sql(db, "default", "SELECT version();")
    assert(v.status == 200)
    assert(str_contains(v.body_json, "ncp-db 0.9.0"))
    db = v.db

    let d: SqlExecResult = ncp_db_exec_sql(db, "default", "SELECT current_database();")
    assert(str_contains(d.body_json, "ncp-db"))
    db = d.db

    let ins1: SqlExecResult = ncp_db_exec_sql(db, "default", "INSERT INTO users (id, name, age) VALUES ('u1', 'Somchai', 34);")
    assert(ins1.status == 200)
    assert(str_contains(ins1.body_json, "INSERT"))
    db = ins1.db

    let ins2: SqlExecResult = ncp_db_exec_sql(db, "default", "INSERT INTO users (id, name, age) VALUES ('u2', 'Niran', 28);")
    assert(ins2.status == 200)
    db = ins2.db

    let idx: SqlExecResult = ncp_db_exec_sql(db, "default", "CREATE INDEX idx_users_name ON users (name);")
    assert(idx.status == 200)
    db = idx.db

    let tbls: SqlExecResult = ncp_db_exec_sql(db, "default", "SELECT schemaname, tablename FROM pg_catalog.pg_tables;")
    assert(tbls.status == 200)
    assert(str_contains(tbls.body_json, "users"))
    db = tbls.db

    let cnt: SqlExecResult = ncp_db_exec_sql(db, "default", "SELECT COUNT(*) FROM users;")
    assert(cnt.status == 200)
    assert(str_contains(cnt.body_json, "\"2\""))
    db = cnt.db

    let sel: SqlExecResult = ncp_db_exec_sql(db, "default", "SELECT * FROM users WHERE name = 'Somchai';")
    assert(sel.status == 200)
    assert(str_contains(sel.body_json, "Somchai"))
    db = sel.db

    // NcpDbQL pass-through inside DBeaver SQL editor
    let putq: SqlExecResult = ncp_db_exec_sql(db, "default", "PUT greeting sawasdee")
    assert(putq.status == 200)
    db = putq.db
    let getq: SqlExecResult = ncp_db_exec_sql(db, "default", "GET greeting")
    assert(str_contains(getq.body_json, "sawasdee"))
}

pub fn test_http_sql_endpoint()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_http_sql_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))

    let req_health: str = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    let r_h: HttpDispatchResult = ncp_db_http_dispatch_auth(db, req_health, "pg-secret")
    assert(str_contains(r_h.response, "0.9.0"))
    db = r_h.db

    let req_unauth: str = "POST /sql HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nSELECT 1;"
    let r_u: HttpDispatchResult = ncp_db_http_dispatch_auth(db, req_unauth, "pg-secret")
    assert(str_contains(r_u.response, "401 Unauthorized"))
    db = r_u.db

    let req_ok: str = "POST /sql HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer pg-secret\r\n\r\nSELECT version();"
    let r_ok: HttpDispatchResult = ncp_db_http_dispatch_auth(db, req_ok, "pg-secret")
    assert(str_contains(r_ok.response, "200 OK"))
    assert(str_contains(r_ok.response, "ncp-db 0.9.0"))
}


pub fn test_sql_crud_ddl_order_projection()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_sql_v06_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))

    let ct: SqlExecResult = ncp_db_exec_sql(db, "default", "CREATE TABLE users (id TEXT, name TEXT, age INT, city TEXT);")
    assert(ct.status == 200)
    db = ct.db

    let ct2: SqlExecResult = ncp_db_exec_sql(db, "default", "CREATE TABLE IF NOT EXISTS users (id TEXT);")
    assert(ct2.status == 200)
    db = ct2.db

    let i1: SqlExecResult = ncp_db_exec_sql(db, "default", "INSERT INTO users (id, name, age, city) VALUES ('u1', 'Ada', 9, 'BKK');")
    db = i1.db
    let i2: SqlExecResult = ncp_db_exec_sql(db, "default", "INSERT INTO users (id, name, age, city) VALUES ('u2', 'Bob', 34, 'CNX');")
    db = i2.db
    let i3: SqlExecResult = ncp_db_exec_sql(db, "default", "INSERT INTO users (id, name, age) VALUES ('u3', 'Chai', 20);")
    db = i3.db

    // Real named columns grid (sparse doc -> null for missing city)
    let sel_all: SqlExecResult = ncp_db_exec_sql(db, "default", "SELECT * FROM users ORDER BY age ASC;")
    assert(sel_all.status == 200)
    assert(str_contains(sel_all.body_json, "\"columns\":[\"id\",\"name\",\"age\",\"city\"]"))
    assert(str_contains(sel_all.body_json, "null"))
    // Numeric sort: 9 (Ada) < 20 (Chai) < 34 (Bob)
    let p_ada: i64 = find_char(sel_all.body_json, "A", 0)
    let p_bob: i64 = find_char(sel_all.body_json, "B", 0)
    assert(p_ada >= 0 && p_bob >= 0 && p_ada < p_bob)
    db = sel_all.db

    // Projection + ORDER BY DESC + LIMIT/OFFSET (sort before slice!)
    let sel_p: SqlExecResult = ncp_db_exec_sql(db, "default", "SELECT name, age FROM users ORDER BY age DESC LIMIT 1 OFFSET 1;")
    assert(sel_p.status == 200)
    assert(str_contains(sel_p.body_json, "\"columns\":[\"name\",\"age\"]"))
    assert(str_contains(sel_p.body_json, "Chai"))
    db = sel_p.db

    // UPDATE with quoted keyword inside string literal
    let up: SqlExecResult = ncp_db_exec_sql(db, "default", "UPDATE users SET name = 'Ada WHERE L', age = 31 WHERE id = 'u1';")
    assert(up.status == 200)
    db = up.db
    let chk_up: SqlExecResult = ncp_db_exec_sql(db, "default", "SELECT name, age FROM users WHERE id = 'u1';")
    assert(str_contains(chk_up.body_json, "Ada WHERE L"))
    assert(str_contains(chk_up.body_json, "31"))
    db = chk_up.db

    // CREATE INDEX + DROP INDEX by idx_<table>_<field> convention
    let ci: SqlExecResult = ncp_db_exec_sql(db, "default", "CREATE INDEX idx_users_name ON users (name);")
    assert(ci.status == 200)
    db = ci.db
    let di: SqlExecResult = ncp_db_exec_sql(db, "default", "DROP INDEX idx_users_name;")
    assert(di.status == 200)
    db = di.db

    // DELETE FROM ... WHERE predicate
    let del: SqlExecResult = ncp_db_exec_sql(db, "default", "DELETE FROM users WHERE age < 25;")
    assert(del.status == 200)
    db = del.db
    let cnt: SqlExecResult = ncp_db_exec_sql(db, "default", "SELECT COUNT(*) FROM users;")
    assert(str_contains(cnt.body_json, "\"2\""))
    db = cnt.db

    // DROP TABLE persists across reopen (TDROP WAL frame)
    let dt: SqlExecResult = ncp_db_exec_sql(db, "default", "DROP TABLE users;")
    assert(dt.status == 200)
    db = dt.db
    let miss: SqlExecResult = ncp_db_exec_sql(db, "default", "SELECT * FROM users;")
    assert(miss.status == 404)
    let db2: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    let miss2: SqlExecResult = ncp_db_exec_sql(db2, "default", "SELECT * FROM users;")
    assert(miss2.status == 404)
}

pub fn test_sql_dbeaver_sidebar_and_tenant_isolation()
    uses [FS.Read, FS.Write, Clock]
{
    let dir: str = str_concat("/tmp/ncp_db_test_sql_iso_", i64_to_str(clock_now_ns()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))

    db = ncp_db_exec_sql(db, "alpha", "INSERT INTO orders (id, total, paid) VALUES ('o1', 500, true);").db
    db = ncp_db_exec_sql(db, "beta", "INSERT INTO secrets (id, note) VALUES ('s1', 'hidden');").db

    // Tenant alpha MUST NOT see beta's table in pg_tables or information_schema.columns
    let tbls_a: SqlExecResult = ncp_db_exec_sql(db, "alpha", "SELECT schemaname, tablename FROM pg_catalog.pg_tables;")
    assert(str_contains(tbls_a.body_json, "orders"))
    assert(!str_contains(tbls_a.body_json, "secrets"))
    assert(!str_contains(tbls_a.body_json, "alpha::"))

    let cols_a: SqlExecResult = ncp_db_exec_sql(db, "alpha", "SELECT * FROM information_schema.columns;")
    assert(str_contains(cols_a.body_json, "orders"))
    assert(str_contains(cols_a.body_json, "total"))
    assert(str_contains(cols_a.body_json, "bigint"))
    assert(str_contains(cols_a.body_json, "boolean"))
    assert(!str_contains(cols_a.body_json, "secrets"))

    // pg_attribute JOIN pg_class MUST NOT be hijacked by PG_CLASS branch
    let attr_a: SqlExecResult = ncp_db_exec_sql(db, "alpha", "SELECT a.attname FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON a.attrelid = c.oid;")
    assert(str_contains(attr_a.body_json, "attrelid"))
    assert(str_contains(attr_a.body_json, "total"))
    assert(!str_contains(attr_a.body_json, "secrets"))

    let pt: SqlExecResult = ncp_db_exec_sql(db, "alpha", "SELECT * FROM pg_catalog.pg_type;")
    assert(str_contains(pt.body_json, "int8"))
    assert(str_contains(pt.body_json, "text"))
}


pub fn test_native_pgwire_codecs() {
    assert(str_eq(pg_i32_hex(8), "00000008"))
    assert(str_eq(pg_i32_hex(-1), "ffffffff"))
    assert(pg_hex_i32_be("0000000800030000", 0) == 8)
    assert(pg_hex_i32_be("0000000800030000", 4) == 196608)
    assert(str_eq(pg_u16_hex(3), "0003"))
    let hx: str = pg_ascii_hex("SELECT 1;")
    assert(str_eq(pg_hex_to_ascii(hx, 0, str_len(hx) / 2), "SELECT 1;"))
    assert(str_eq(pg_extract_startup_db(str_concat(pg_ascii_hex("database"), str_concat("00", str_concat(pg_ascii_hex("hospital"), "0000")))), "hospital"))
    assert(str_eq(pg_extract_startup_db(str_concat(pg_ascii_hex("database"), str_concat("00", str_concat(pg_ascii_hex("ncp-db"), "0000")))), "default"))
}


pub fn test_native_pgwire_extended_params() {
    assert(pg_hex_i16_signed("fffe", 0) == -2)
    assert(pg_hex_i32_signed("0000002a", 0) == 42)
    assert(pg_hex_i32_signed("ffffffff", 0) == -1)
    assert(pg_hex_i64_signed("00000000000001c2", 0) == 450)
    assert(pg_max_param_idx("SELECT $1, $10, '$20'") == 10)
    let mut lits: vec[str] = vec[str]()
    lits.push("'$2'")
    lits.push("'secret'")
    assert(str_eq(pg_substitute_params("SELECT $1, $2, '$1'", lits), "SELECT '$2', 'secret', '$1'"))
    // SQL injection test vector via text literal formatting
    let inj_h: str = pg_ascii_hex("x' OR '1'='1")
    assert(str_eq(pg_format_param_literal(inj_h, 0, str_len(inj_h) / 2, 0, 25), "'x'' OR ''1''=''1'"))
    assert(str_eq(pg_format_param_literal("0000002a", 0, 4, 1, 23), "42"))
    assert(str_eq(pg_format_param_literal("01", 0, 1, 1, 16), "TRUE"))
    assert(str_eq(pg_format_param_literal("", 0, -1, 0, 25), "NULL"))
}


pub fn test_sql_tx_commit_rollback() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/ncp_db_test_sql_tx_", i64_to_str(clock_now_ms()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    let mut sess: SqlTxSession = sql_session_new(db)
    assert(str_eq(sql_session_tx_status(sess), "49"))

    sess = sql_session_exec(sess, "t1", "CREATE TABLE accounts (id TEXT, balance INT);").session
    sess = sql_session_exec(sess, "t1", "INSERT INTO accounts (id, balance) VALUES ('a1', 100);").session

    // BEGIN -> write -> read-your-own-writes -> ROLLBACK
    sess = sql_session_exec(sess, "t1", "BEGIN;").session
    assert(str_eq(sql_session_tx_status(sess), "54"))
    sess = sql_session_exec(sess, "t1", "UPDATE accounts SET balance = 999 WHERE id = 'a1';").session
    sess = sql_session_exec(sess, "t1", "INSERT INTO accounts (id, balance) VALUES ('a2', 500);").session
    let mid: SqlSessionExecResult = sql_session_exec(sess, "t1", "SELECT COUNT(*) AS c FROM accounts;")
    sess = mid.session
    assert(str_contains(mid.body_json, "\"2\""))

    sess = sql_session_exec(sess, "t1", "ROLLBACK;").session
    assert(str_eq(sql_session_tx_status(sess), "49"))
    let after_rb: SqlSessionExecResult = sql_session_exec(sess, "t1", "SELECT balance FROM accounts WHERE id = 'a1';")
    sess = after_rb.session
    assert(str_contains(after_rb.body_json, "100"))
    let after_rb_cnt: SqlSessionExecResult = sql_session_exec(sess, "t1", "SELECT COUNT(*) AS c FROM accounts;")
    sess = after_rb_cnt.session
    assert(str_contains(after_rb_cnt.body_json, "\"1\""))

    // Error inside tx switches status to 'E' (0x45) and ignores subsequent commands until ROLLBACK
    sess = sql_session_exec(sess, "t1", "BEGIN;").session
    sess = sql_session_exec(sess, "t1", "SELECT * FROM nonexistent_table;").session
    assert(str_eq(sql_session_tx_status(sess), "45"))
    let ignored: SqlSessionExecResult = sql_session_exec(sess, "t1", "SELECT 1;")
    sess = ignored.session
    assert(ignored.status == 400 && str_contains(ignored.body_json, "25P02"))
    sess = sql_session_exec(sess, "t1", "ROLLBACK;").session
    assert(str_eq(sql_session_tx_status(sess), "49"))

    // COMMIT persists across reopen
    sess = sql_session_exec(sess, "t1", "BEGIN;").session
    sess = sql_session_exec(sess, "t1", "INSERT INTO accounts (id, balance) VALUES ('a3', 250);").session
    sess = sql_session_exec(sess, "t1", "COMMIT;").session
    assert(str_eq(sql_session_tx_status(sess), "49"))

    let reopened: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    let check_reopen: SqlExecResult = ncp_db_exec_sql(reopened, "t1", "SELECT COUNT(*) AS c FROM accounts;")
    assert(str_contains(check_reopen.body_json, "\"2\""))
}


pub fn test_sql_join_inner_and_left() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/ncp_db_test_sql_join_", i64_to_str(clock_now_ms()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO users (id, name) VALUES ('u1', 'Alice');").db
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO users (id, name) VALUES ('u2', 'Bob');").db
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO orders (id, user_id, total) VALUES ('o1', 'u1', 120);").db
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO orders (id, user_id, total) VALUES ('o2', 'u1', 80);").db

    let ij: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT u.name, o.total FROM users u JOIN orders o ON u.id = o.user_id ORDER BY o.total DESC;")
    assert(ij.status == 200)
    assert(str_contains(ij.body_json, "\"row_count\":2"))
    assert(str_contains(ij.body_json, "Alice"))
    assert(!str_contains(ij.body_json, "Bob"))
    assert(str_contains(ij.body_json, "[\"name\",\"total\"]"))

    let lj: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT u.name, o.total FROM users u LEFT JOIN orders o ON u.id = o.user_id ORDER BY u.name ASC;")
    assert(lj.status == 200)
    assert(str_contains(lj.body_json, "\"row_count\":3"))
    assert(str_contains(lj.body_json, "[\"Bob\",null]"))
}


pub fn test_sql_group_by_aggregates() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/ncp_db_test_sql_grp_", i64_to_str(clock_now_ms()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO sales (id, dept, amount) VALUES ('s1', 'eng', 100);").db
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO sales (id, dept, amount) VALUES ('s2', 'eng', 200);").db
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO sales (id, dept, amount) VALUES ('s3', 'ops', 50);").db

    let g: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT dept, COUNT(*) AS cnt, SUM(amount) AS total, AVG(amount) AS avg_amt, MIN(amount) AS min_amt, MAX(amount) AS max_amt FROM sales GROUP BY dept ORDER BY total DESC;")
    assert(g.status == 200)
    assert(str_contains(g.body_json, "\"row_count\":2"))
    assert(str_contains(g.body_json, "[\"eng\",\"2\",\"300\",\"150\",\"100\",\"200\"]"))
    assert(str_contains(g.body_json, "[\"ops\",\"1\",\"50\",\"50\",\"50\",\"50\"]"))

    // Global aggregate without GROUP BY
    let ga: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT COUNT(*) AS cnt, SUM(amount) AS total FROM sales;")
    assert(ga.status == 200)
    assert(str_contains(ga.body_json, "[\"3\",\"350\"]"))

    // JOIN + GROUP BY combined
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO users (id, name) VALUES ('u1', 'Alice');").db
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO users (id, name) VALUES ('u2', 'Bob');").db
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO orders (id, user_id, total) VALUES ('o1', 'u1', 120);").db
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO orders (id, user_id, total) VALUES ('o2', 'u1', 80);").db
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO orders (id, user_id, total) VALUES ('o3', 'u2', 40);").db
    let jg: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT u.name, COUNT(*) AS orders, SUM(o.total) AS spent FROM users u JOIN orders o ON u.id = o.user_id GROUP BY u.name ORDER BY spent DESC;")
    assert(jg.status == 200)
    assert(str_contains(jg.body_json, "[\"Alice\",\"2\",\"200\"]"))
    assert(str_contains(jg.body_json, "[\"Bob\",\"1\",\"40\"]"))
}


pub fn test_sql_complex_where_operators() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/ncp_db_test_sql_cwhere_", i64_to_str(clock_now_ms()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO items (id, name, cat, price, note) VALUES ('i1', 'Alpha Pro', 'hw', 100, 'ok'), ('i2', 'Beta Lite', 'sw', 50, NULL), ('i3', 'Gamma Pro', 'hw', 250, 'vip'), ('i4', 'Delta', 'svc', 150, 'ok');").db

    let r_and_or: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT id FROM items WHERE (cat = 'hw' AND price >= 100) OR name = 'Delta' ORDER BY id ASC;")
    assert(r_and_or.status == 200)
    assert(str_contains(r_and_or.body_json, "\"row_count\":3"))
    assert(str_contains(r_and_or.body_json, "i1"))
    assert(str_contains(r_and_or.body_json, "i3"))
    assert(str_contains(r_and_or.body_json, "i4"))

    let r_in: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT id FROM items WHERE cat IN ('sw', 'svc') ORDER BY id ASC;")
    assert(r_in.status == 200)
    assert(str_contains(r_in.body_json, "\"row_count\":2"))
    assert(str_contains(r_in.body_json, "i2"))
    assert(str_contains(r_in.body_json, "i4"))

    let r_like: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT id FROM items WHERE name LIKE '%Pro' ORDER BY id ASC;")
    assert(r_like.status == 200)
    assert(str_contains(r_like.body_json, "\"row_count\":2"))
    assert(str_contains(r_like.body_json, "i1"))
    assert(str_contains(r_like.body_json, "i3"))

    let r_null: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT id FROM items WHERE note IS NULL;")
    assert(r_null.status == 200)
    assert(str_contains(r_null.body_json, "\"row_count\":1"))
    assert(str_contains(r_null.body_json, "i2"))

    let r_nnull: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT id FROM items WHERE note IS NOT NULL;")
    assert(r_nnull.status == 200)
    assert(str_contains(r_nnull.body_json, "\"row_count\":3"))

    let r_btw: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT id FROM items WHERE price BETWEEN 100 AND 200 ORDER BY id ASC;")
    assert(r_btw.status == 200)
    assert(str_contains(r_btw.body_json, "\"row_count\":2"))
    assert(str_contains(r_btw.body_json, "i1"))
    assert(str_contains(r_btw.body_json, "i4"))
}


pub fn test_sql_distinct_having_upsert_multirow() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/ncp_db_test_sql_upsert_", i64_to_str(clock_now_ms()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))

    let ins: SqlExecResult = ncp_db_exec_sql(db, "t1", "INSERT INTO orders (id, dept, amount) VALUES ('o1', 'eng', 100), ('o2', 'eng', 200), ('o3', 'ops', 40), ('o4', 'hr', 30);")
    db = ins.db
    assert(ins.status == 200)
    assert(str_contains(ins.body_json, "\"row_count\":4"))

    // DISTINCT
    let d: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT DISTINCT dept FROM orders ORDER BY dept ASC;")
    assert(d.status == 200)
    assert(str_contains(d.body_json, "\"row_count\":3"))

    // HAVING
    let h: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT dept, SUM(amount) AS total FROM orders GROUP BY dept HAVING total >= 100;")
    assert(h.status == 200)
    assert(str_contains(h.body_json, "\"row_count\":1"))
    assert(str_contains(h.body_json, "eng"))
    assert(!str_contains(h.body_json, "ops"))

    // UPSERT DO NOTHING
    let u1: SqlExecResult = ncp_db_exec_sql(db, "t1", "INSERT INTO orders (id, dept, amount) VALUES ('o1', 'eng', 999) ON CONFLICT (id) DO NOTHING;")
    db = u1.db
    assert(u1.status == 200)
    let c1: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT amount FROM orders WHERE id = 'o1';")
    assert(str_contains(c1.body_json, "100"))

    // UPSERT DO UPDATE SET ... EXCLUDED.amount
    let u2: SqlExecResult = ncp_db_exec_sql(db, "t1", "INSERT INTO orders (id, dept, amount) VALUES ('o1', 'eng', 555) ON CONFLICT (id) DO UPDATE SET amount = EXCLUDED.amount;")
    db = u2.db
    assert(u2.status == 200)
    let c2: SqlExecResult = ncp_db_exec_sql(db, "t1", "SELECT amount FROM orders WHERE id = 'o1';")
    assert(str_contains(c2.body_json, "555"))
}


pub fn test_sql_buffered_tx_rollback_preserves_wal() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/ncp_db_test_buf_tx_", i64_to_str(clock_now_ms()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    db = ncp_db_exec_sql(db, "t1", "INSERT INTO ledger (id, val) VALUES ('k1', 10);").db
    let wal_before: str = fs_read(db.wal_path).unwrap_or("")
    assert(str_len(wal_before) > 0)

    let mut sess: SqlTxSession = sql_session_new(db)
    sess = sql_session_exec(sess, "t1", "BEGIN;").session
    sess = sql_session_exec(sess, "t1", "INSERT INTO ledger (id, val) VALUES ('k2', 99);").session
    // Main WAL on disk must be completely untouched while transaction is uncommitted
    let wal_mid: str = fs_read(db.wal_path).unwrap_or("")
    assert(str_eq(wal_before, wal_mid))

    sess = sql_session_exec(sess, "t1", "ROLLBACK;").session
    let wal_after_rb: str = fs_read(db.wal_path).unwrap_or("")
    assert(str_eq(wal_before, wal_after_rb))
    let vr_rb: VerifyResult = ncp_db_verify_on_disk(sess.db)
    assert(vr_rb.ok)

    sess = sql_session_exec(sess, "t1", "BEGIN;").session
    sess = sql_session_exec(sess, "t1", "INSERT INTO ledger (id, val) VALUES ('k3', 77);").session
    sess = sql_session_exec(sess, "t1", "COMMIT;").session
    let vr_c: VerifyResult = ncp_db_verify_on_disk(sess.db)
    assert(vr_c.ok)
    let reopened: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    let check: SqlExecResult = ncp_db_exec_sql(reopened, "t1", "SELECT id FROM ledger ORDER BY id ASC;")
    assert(str_contains(check.body_json, "\"row_count\":2"))
    assert(str_contains(check.body_json, "k3"))
    assert(!str_contains(check.body_json, "k2"))
}


pub fn test_vector_cache_and_metadata_filter() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/ncp_db_test_vec_filter_", i64_to_str(clock_now_ms()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    db = ncp_db_vec_put(db, "t1", "v1", "1.0,0.0,0.0", "{\"tag\":\"alpha\"}").unwrap_or(db)
    db = ncp_db_vec_put(db, "t1", "v2", "0.95,0.05,0.0", "{\"tag\":\"beta\"}").unwrap_or(db)
    db = ncp_db_vec_put(db, "t1", "v3", "0.8,0.2,0.0", "{\"tag\":\"alpha\"}").unwrap_or(db)

    let unfiltered: NqlExecResult = ncp_db_exec_nql(db, "t1", "VEC SEARCH 1.0,0.0,0.0 TOP 2")
    assert(unfiltered.res.ok)
    assert(str_contains(unfiltered.res.body_json, "v1"))
    assert(str_contains(unfiltered.res.body_json, "v2"))

    let filtered: NqlExecResult = ncp_db_exec_nql(db, "t1", "VEC SEARCH 1.0,0.0,0.0 TOP 2 WHERE tag = alpha")
    assert(filtered.res.ok)
    assert(str_contains(filtered.res.body_json, "v1"))
    assert(str_contains(filtered.res.body_json, "v3"))
    assert(!str_contains(filtered.res.body_json, "v2"))

    // Verify vector cache survives compaction + reopen
    db = ncp_db_compact(db).unwrap_or(db)
    let reopened: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    let f2: NqlExecResult = ncp_db_exec_nql(reopened, "t1", "VEC SEARCH 1.0,0.0,0.0 TOP 1 WHERE tag = beta")
    assert(f2.res.ok)
    assert(str_contains(f2.res.body_json, "v2"))
}


pub fn test_http_metrics_and_multi_query_params() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/ncp_db_test_http_metrics_", i64_to_str(clock_now_ms()))
    let mut db: NcpDb = ncp_db_open(dir).unwrap_or(ncp_db_empty_db(dir))
    db = ncp_db_put(db, "org2", "hello", "world", 0).unwrap_or(db)

    let m_unauth: HttpDispatchResult = ncp_db_http_dispatch_auth(db, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n", "secret")
    assert(str_contains(m_unauth.response, "401"))

    let m_ok: HttpDispatchResult = ncp_db_http_dispatch_auth(db, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret\r\n\r\n", "secret")
    assert(str_contains(m_ok.response, "200"))
    assert(str_contains(m_ok.response, "text/plain"))
    assert(str_contains(m_ok.response, "ncp_db_seq 1"))
    assert(str_contains(m_ok.response, "ncp_db_live_keys 1"))

    // Multi-param query string (order independent)
    assert(str_eq(http_query_param("/replicate?since=5&tenant=org2", "tenant", "default"), "org2"))
    assert(str_eq(http_query_param("/replicate?since=5&tenant=org2", "since", "0"), "5"))

    // Edge-case malformed SQL inputs should return error JSON without panicking
    let bad1: SqlExecResult = ncp_db_exec_sql(db, "org2", "   ; ;  ")
    assert(bad1.status == 200)
    let bad2: SqlExecResult = ncp_db_exec_sql(db, "org2", "SELECT FROM")
    assert(bad2.status == 400)
    let bad3: SqlExecResult = ncp_db_exec_sql(db, "org2", "INSERT INTO t VALUES")
    assert(bad3.status == 400)
}

pub fn test_ncp_db_validated_cli_boundaries() {
    let fixed: ListenPort = ListenPort(7432)
    assert_eq(fixed.raw(), 7432)
    let pg: ListenPort = ListenPort(5433)
    assert_eq(pg.raw(), 5433)
    match parse_listen_port("0") {
        Ok(p) => assert_eq(p.raw(), 0),
        Err(_) => assert(false),
    }
    match parse_listen_port("65535") {
        Ok(p) => assert_eq(p.raw(), 65535),
        Err(_) => assert(false),
    }
    match parse_listen_port("-1") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("65536") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("secret-bad-port-sentinel") {
        Ok(_) => assert(false),
        Err(msg) => assert(!str_contains(msg, "secret-bad-port-sentinel")),
    }
    match parse_non_neg_count("0") {
        Ok(c) => assert_eq(c.raw(), 0),
        Err(_) => assert(false),
    }
    match parse_non_neg_count("-5") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
}

pub fn test_http_keep_alive_headers() {
    assert(http_should_keep_alive("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"))
    assert(!http_should_keep_alive("GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"))
    assert(!http_should_keep_alive("GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n"))
    assert(http_should_keep_alive("GET /health HTTP/1.0\r\nHost: localhost\r\nConnection: Keep-Alive\r\n\r\n"))
    let base: str = http_json_resp(200, "{\"ok\":true}")
    let kept: str = http_apply_connection_header(base, true)
    let closed: str = http_apply_connection_header(base, false)
    assert(str_contains(kept, "Connection: keep-alive"))
    assert(str_contains(kept, "Keep-Alive: timeout=1, max=64"))
    assert(str_contains(closed, "Connection: close"))
}
