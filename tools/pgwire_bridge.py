#!/usr/bin/env python3
"""
Strata PostgreSQL Wire Protocol v3 Bridge v0.6.0 (zero external dependencies).

Connects DBeaver, DataGrip, TablePlus, psql, psycopg, node-pg, or pgx to a
running Strata HTTP/1.1 server (`POST /sql`) with:
- SSLRequest ('N') & constant-time CleartextPassword auth (`--auth-token`)
- Simple Query ('Q') with multi-statement support
- Full Extended Query ('P','B','D','E','C','S','H') with safe single-pass
  `$1`, `$2`, ... substitution (text & binary int2/int4/int8/bool/float4/float8/NULL)
- Proper Describe/NoData handling, EMPTY response, and Sync error recovery
"""

import argparse
import hmac
import json
import math
import re
import socket
import struct
import threading
import urllib.parse

PG_SSL_REQUEST = 80877103
PG_PROTO_V3 = 196608

PG_OID_BOOL = 16
PG_OID_INT8 = 20
PG_OID_INT2 = 21
PG_OID_INT4 = 23
PG_OID_TEXT = 25
PG_OID_FLOAT4 = 700
PG_OID_FLOAT8 = 701
PG_OID_VARCHAR = 1043

_NUM_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")


def recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return b""
        buf.extend(chunk)
    return bytes(buf)


def send_msg(conn: socket.socket, msg_type: bytes, payload: bytes) -> None:
    conn.sendall(msg_type + struct.pack("!I", len(payload) + 4) + payload)


def send_auth_ok(conn: socket.socket) -> None:
    send_msg(conn, b"R", struct.pack("!I", 0))


def send_auth_cleartext(conn: socket.socket) -> None:
    send_msg(conn, b"R", struct.pack("!I", 3))


def send_param_status(conn: socket.socket, name: str, value: str) -> None:
    send_msg(conn, b"S", name.encode("utf-8") + b"\x00" + value.encode("utf-8") + b"\x00")


def send_backend_key(conn: socket.socket, pid: int, secret_key: int) -> None:
    send_msg(conn, b"K", struct.pack("!II", pid, secret_key))


def send_ready(conn: socket.socket, status: bytes = b"I") -> None:
    send_msg(conn, b"Z", status)


def send_error(conn: socket.socket, code: str, message: str) -> None:
    payload = (
        b"SERROR\x00"
        + b"VERROR\x00"
        + b"C" + code.encode("utf-8") + b"\x00"
        + b"M" + message.encode("utf-8") + b"\x00"
        + b"\x00"
    )
    send_msg(conn, b"E", payload)


def send_row_description(conn: socket.socket, columns: list[str]) -> None:
    parts = [struct.pack("!H", len(columns))]
    for col in columns:
        parts.append(col.encode("utf-8") + b"\x00")
        parts.append(struct.pack("!IHIHiH", 0, 0, PG_OID_TEXT, 0xFFFF, -1, 0))
    send_msg(conn, b"T", b"".join(parts))


def send_data_row(conn: socket.socket, row: list) -> None:
    parts = [struct.pack("!H", len(row))]
    for val in row:
        if val is None:
            parts.append(struct.pack("!i", -1))
        else:
            raw = str(val).encode("utf-8")
            parts.append(struct.pack("!i", len(raw)) + raw)
    send_msg(conn, b"D", b"".join(parts))


def send_command_complete(conn: socket.socket, cmd: str, count: int) -> None:
    if cmd == "INSERT":
        tag = f"INSERT 0 {count}"
    elif cmd in ("UPDATE", "DELETE"):
        tag = f"{cmd} {count}"
    elif cmd in ("SELECT", "SHOW", "STRATAQL"):
        tag = f"SELECT {count}"
    else:
        tag = cmd
    send_msg(conn, b"C", tag.encode("utf-8") + b"\x00")


def read_cstring(buf: bytes, pos: int) -> tuple[str, int]:
    end = buf.find(b"\x00", pos)
    if end < 0:
        raise ValueError("unterminated cstring")
    return buf[pos:end].decode("utf-8", errors="replace"), end + 1


def parse_parse_msg(payload: bytes) -> tuple[str, str, list[int]]:
    pos = 0
    stmt_name, pos = read_cstring(payload, pos)
    query, pos = read_cstring(payload, pos)
    param_oids: list[int] = []
    if pos + 2 <= len(payload):
        (n_oids,) = struct.unpack_from("!H", payload, pos)
        pos += 2
        if pos + 4 * n_oids > len(payload):
            raise ValueError("truncated Parse parameter OIDs")
        if n_oids > 0:
            param_oids = list(struct.unpack_from(f"!{n_oids}I", payload, pos))
    return stmt_name, query, param_oids


def parse_bind_msg(payload: bytes) -> tuple[str, str, list[int], list[bytes | None], list[int]]:
    pos = 0
    portal_name, pos = read_cstring(payload, pos)
    stmt_name, pos = read_cstring(payload, pos)

    (n_fmts,) = struct.unpack_from("!H", payload, pos)
    pos += 2
    param_fmts = list(struct.unpack_from(f"!{n_fmts}H", payload, pos)) if n_fmts > 0 else []
    pos += 2 * n_fmts

    (n_params,) = struct.unpack_from("!H", payload, pos)
    pos += 2
    params: list[bytes | None] = []
    for _ in range(n_params):
        (val_len,) = struct.unpack_from("!i", payload, pos)
        pos += 4
        if val_len == -1:
            params.append(None)
        elif val_len < -1 or pos + val_len > len(payload):
            raise ValueError(f"invalid Bind parameter length {val_len}")
        else:
            params.append(payload[pos:pos + val_len])
            pos += val_len

    result_fmts: list[int] = []
    if pos + 2 <= len(payload):
        (n_res_fmts,) = struct.unpack_from("!H", payload, pos)
        pos += 2
        if n_res_fmts > 0:
            result_fmts = list(struct.unpack_from(f"!{n_res_fmts}H", payload, pos))
    return portal_name, stmt_name, param_fmts, params, result_fmts


def format_sql_literal(raw: bytes | None, fmt: int, oid: int) -> str:
    if raw is None:
        return "NULL"
    if fmt == 1:
        if oid == PG_OID_INT2 and len(raw) == 2:
            return str(struct.unpack("!h", raw)[0])
        if oid == PG_OID_INT4 and len(raw) == 4:
            return str(struct.unpack("!i", raw)[0])
        if oid == PG_OID_INT8 and len(raw) == 8:
            return str(struct.unpack("!q", raw)[0])
        if oid == PG_OID_BOOL and len(raw) == 1:
            return "TRUE" if raw[0] != 0 else "FALSE"
        if oid == PG_OID_FLOAT4 and len(raw) == 4:
            v = struct.unpack("!f", raw)[0]
            return f"'{v}'" if not math.isfinite(v) else repr(v)
        if oid == PG_OID_FLOAT8 and len(raw) == 8:
            v = struct.unpack("!d", raw)[0]
            return f"'{v}'" if not math.isfinite(v) else repr(v)
        text = raw.decode("utf-8", errors="replace").replace("\x00", "")
        return "'" + text.replace("'", "''") + "'"

    text = raw.decode("utf-8", errors="replace").replace("\x00", "")
    if oid == PG_OID_BOOL:
        low = text.strip().lower()
        if low in ("t", "true", "1", "yes", "on"):
            return "TRUE"
        if low in ("f", "false", "0", "no", "off"):
            return "FALSE"
    if oid in (PG_OID_INT2, PG_OID_INT4, PG_OID_INT8, PG_OID_FLOAT4, PG_OID_FLOAT8):
        if _NUM_RE.match(text.strip()):
            return text.strip()
    return "'" + text.replace("'", "''") + "'"


def find_max_param_index(sql: str) -> int:
    max_idx = 0
    i, n = 0, len(sql)
    in_sq = False
    in_dq = False
    while i < n:
        ch = sql[i]
        if ch == "'" and not in_dq:
            if in_sq and i + 1 < n and sql[i + 1] == "'":
                i += 2
                continue
            in_sq = not in_sq
            i += 1
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            i += 1
        elif ch == "$" and not in_sq and not in_dq:
            j = i + 1
            while j < n and "0" <= sql[j] <= "9":
                j += 1
            if j > i + 1:
                max_idx = max(max_idx, int(sql[i + 1:j]))
                i = j
                continue
            i += 1
        else:
            i += 1
    return max_idx


def substitute_params(sql: str, literals: list[str]) -> str:
    if not literals:
        return sql
    out: list[str] = []
    i, n = 0, len(sql)
    in_sq = False
    in_dq = False
    while i < n:
        ch = sql[i]
        if ch == "'" and not in_dq:
            out.append(ch)
            if in_sq and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_sq = not in_sq
            i += 1
        elif ch == '"' and not in_sq:
            out.append(ch)
            if in_dq and i + 1 < n and sql[i + 1] == '"':
                out.append('"')
                i += 2
                continue
            in_dq = not in_dq
            i += 1
        elif ch == "$" and not in_sq and not in_dq:
            j = i + 1
            while j < n and "0" <= sql[j] <= "9":
                j += 1
            if j > i + 1:
                idx = int(sql[i + 1:j])
                if 1 <= idx <= len(literals):
                    out.append(literals[idx - 1])
                    i = j
                    continue
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def split_statements(sql: str) -> list[str]:
    stmts = []
    cur = []
    in_sq = False
    in_dq = False
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'" and not in_dq:
            cur.append(ch)
            if in_sq and i + 1 < n and sql[i + 1] == "'":
                cur.append("'")
                i += 2
                continue
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            cur.append(ch)
        elif ch == ";" and not in_sq and not in_dq:
            s = "".join(cur).strip()
            if s:
                stmts.append(s)
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        stmts.append(tail)
    return stmts


def call_strata_sql(strata_url: str, tenant: str, auth_token: str, query: str) -> dict:
    parsed = urllib.parse.urlparse(strata_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 7432
    path = f"/sql?tenant={urllib.parse.quote(tenant)}"
    body = query.encode("utf-8")
    hdrs = [
        f"POST {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Content-Type: text/plain; charset=utf-8",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if auth_token:
        hdrs.append(f"Authorization: Bearer {auth_token}")
    req_bytes = ("\r\n".join(hdrs) + "\r\n\r\n").encode("utf-8") + body
    try:
        with socket.create_connection((host, port), timeout=15) as sock:
            sock.sendall(req_bytes)
            chunks = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        raw = b"".join(chunks).decode("utf-8", errors="replace")
        sep = raw.find("\r\n\r\n")
        resp_body = raw[sep + 4:] if sep >= 0 else raw
        return json.loads(resp_body)
    except Exception as e:
        return {"ok": False, "code": "08006", "error": str(e)}


def is_row_command(cmd: str) -> bool:
    return cmd in ("SELECT", "SHOW", "STRATAQL")


def emit_sql_result(conn: socket.socket, res: dict) -> None:
    if not res.get("ok"):
        send_error(conn, res.get("code", "42601"), res.get("error", "query failed"))
        return
    cmd = res.get("command", "SELECT")
    if cmd == "EMPTY":
        send_msg(conn, b"I", b"")
        return
    cols = res.get("columns", [])
    rows = res.get("rows", [])
    count = int(res.get("row_count", len(rows)))
    if is_row_command(cmd) and cols:
        send_row_description(conn, cols)
        for row in rows:
            send_data_row(conn, row)
    send_command_complete(conn, cmd, count)


def parse_startup_params(payload: bytes) -> dict[str, str]:
    params: dict[str, str] = {}
    parts = payload.split(b"\x00")
    i = 0
    while i + 1 < len(parts):
        k = parts[i].decode("utf-8", errors="replace")
        if not k:
            break
        v = parts[i + 1].decode("utf-8", errors="replace")
        params[k] = v
        i += 2
    return params


def handle_client(conn: socket.socket, addr, strata_url: str, auth_token: str, default_tenant: str) -> None:
    try:
        params: dict[str, str] = {}
        while True:
            hdr = recv_exact(conn, 8)
            if not hdr:
                return
            length, code = struct.unpack("!II", hdr)
            if code == PG_SSL_REQUEST:
                conn.sendall(b"N")
                continue
            if code != PG_PROTO_V3:
                send_error(conn, "0A000", f"unsupported protocol version {code}")
                return
            body = recv_exact(conn, length - 8) if length > 8 else b""
            params = parse_startup_params(body)
            break

        tenant = params.get("database", default_tenant) or default_tenant
        if tenant == "strata":
            tenant = default_tenant

        if auth_token:
            send_auth_cleartext(conn)
            p_type = recv_exact(conn, 1)
            if p_type != b"p":
                send_error(conn, "28P01", "expected password message")
                return
            p_len_raw = recv_exact(conn, 4)
            if not p_len_raw:
                return
            p_len = struct.unpack("!I", p_len_raw)[0]
            p_body = recv_exact(conn, p_len - 4)
            provided = p_body.rstrip(b"\x00").decode("utf-8", errors="replace")
            if not hmac.compare_digest(provided, auth_token):
                send_error(conn, "28P01", "password authentication failed")
                return

        send_auth_ok(conn)
        send_param_status(conn, "server_version", "16.0 (Strata 0.6.0)")
        send_param_status(conn, "server_encoding", "UTF8")
        send_param_status(conn, "client_encoding", "UTF8")
        send_param_status(conn, "DateStyle", "ISO, MDY")
        send_param_status(conn, "integer_datetimes", "on")
        send_param_status(conn, "standard_conforming_strings", "on")
        send_param_status(conn, "TimeZone", "UTC")
        send_backend_key(conn, 1, 1337)
        send_ready(conn, b"I")

        statements: dict[str, dict] = {}
        portals: dict[str, dict] = {}
        portal_results: dict[str, dict] = {}
        in_error = False

        while True:
            msg_type = recv_exact(conn, 1)
            if not msg_type:
                break
            len_raw = recv_exact(conn, 4)
            if not len_raw:
                break
            msg_len = struct.unpack("!I", len_raw)[0]
            payload = recv_exact(conn, max(0, msg_len - 4))

            if msg_type == b"X":
                break
            if msg_type == b"S":
                in_error = False
                send_ready(conn, b"I")
                continue
            if in_error:
                continue

            if msg_type == b"Q":
                sql = payload.rstrip(b"\x00").decode("utf-8", errors="replace")
                stmts = split_statements(sql)
                if not stmts:
                    send_msg(conn, b"I", b"")
                else:
                    for stmt in stmts:
                        res = call_strata_sql(strata_url, tenant, auth_token, stmt)
                        emit_sql_result(conn, res)
                send_ready(conn, b"I")
            elif msg_type == b"P":
                try:
                    stmt_name, query, param_oids = parse_parse_msg(payload)
                except ValueError as e:
                    send_error(conn, "08P01", str(e))
                    in_error = True
                    continue
                statements[stmt_name] = {"query": query, "param_oids": param_oids}
                send_msg(conn, b"1", b"")
            elif msg_type == b"B":
                try:
                    portal_name, stmt_name, param_fmts, raw_params, result_fmts = parse_bind_msg(payload)
                except ValueError as e:
                    send_error(conn, "08P01", str(e))
                    in_error = True
                    continue
                stmt_obj = statements.get(stmt_name)
                if stmt_obj is None:
                    send_error(conn, "26000", f'prepared statement "{stmt_name}" does not exist')
                    in_error = True
                    continue
                query = stmt_obj["query"]
                oids = stmt_obj["param_oids"]
                max_ref = find_max_param_index(query)
                if max_ref > len(raw_params):
                    send_error(conn, "08P01", f"bind message supplies {len(raw_params)} parameters, but query requires {max_ref}")
                    in_error = True
                    continue
                if any(f == 1 for f in result_fmts):
                    send_error(conn, "0A000", "binary result format not supported")
                    in_error = True
                    continue
                literals: list[str] = []
                for idx, raw_val in enumerate(raw_params):
                    if len(param_fmts) == 0:
                        fmt = 0
                    elif len(param_fmts) == 1:
                        fmt = param_fmts[0]
                    else:
                        fmt = param_fmts[idx] if idx < len(param_fmts) else 0
                    oid = oids[idx] if idx < len(oids) else 0
                    literals.append(format_sql_literal(raw_val, fmt, oid))
                bound_sql = substitute_params(query, literals)
                portals[portal_name] = {"query": bound_sql, "result_fmts": result_fmts}
                portal_results.pop(portal_name, None)
                send_msg(conn, b"2", b"")
            elif msg_type == b"D":
                desc_kind = payload[:1]
                name = payload[1:].rstrip(b"\x00").decode("utf-8", errors="replace")
                if desc_kind == b"S":
                    stmt_obj = statements.get(name)
                    if stmt_obj is None:
                        send_error(conn, "26000", f'prepared statement "{name}" does not exist')
                        in_error = True
                        continue
                    oids = stmt_obj["param_oids"]
                    if not oids:
                        arity = find_max_param_index(stmt_obj["query"])
                        oids = [0] * arity
                    p_desc = struct.pack("!H", len(oids)) + (
                        struct.pack(f"!{len(oids)}I", *oids) if oids else b""
                    )
                    send_msg(conn, b"t", p_desc)
                    send_msg(conn, b"n", b"")
                else:
                    portal = portals.get(name)
                    if portal is None:
                        send_error(conn, "34000", f'portal "{name}" does not exist')
                        in_error = True
                        continue
                    res = call_strata_sql(strata_url, tenant, auth_token, portal["query"])
                    portal_results[name] = res
                    cmd = res.get("command", "SELECT")
                    if res.get("ok") and is_row_command(cmd) and res.get("columns"):
                        send_row_description(conn, res["columns"])
                    else:
                        send_msg(conn, b"n", b"")
            elif msg_type == b"E":
                portal_name, _ = read_cstring(payload, 0)
                if portal_name in portal_results:
                    res = portal_results.pop(portal_name)
                else:
                    portal = portals.get(portal_name)
                    if portal is None:
                        send_error(conn, "34000", f'portal "{portal_name}" does not exist')
                        in_error = True
                        continue
                    res = call_strata_sql(strata_url, tenant, auth_token, portal["query"])
                if not res.get("ok"):
                    send_error(conn, res.get("code", "42601"), res.get("error", "query failed"))
                    in_error = True
                    continue
                cmd = res.get("command", "SELECT")
                if cmd == "EMPTY":
                    send_msg(conn, b"I", b"")
                    continue
                rows = res.get("rows", [])
                count = int(res.get("row_count", len(rows)))
                if is_row_command(cmd):
                    for row in rows:
                        send_data_row(conn, row)
                send_command_complete(conn, cmd, count)
            elif msg_type == b"C":
                close_kind = payload[:1]
                close_name = payload[1:].rstrip(b"\x00").decode("utf-8", errors="replace")
                if close_kind == b"S":
                    statements.pop(close_name, None)
                elif close_kind == b"P":
                    portals.pop(close_name, None)
                    portal_results.pop(close_name, None)
                send_msg(conn, b"3", b"")
            elif msg_type == b"H":
                continue
            else:
                send_error(conn, "0A000", f"unsupported message type {msg_type!r}")
                in_error = True
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    ap = argparse.ArgumentParser(description="Strata PostgreSQL Wire Protocol v3 Bridge")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5433)
    ap.add_argument("--strata-url", default="http://127.0.0.1:7432")
    ap.add_argument("--auth-token", default="")
    ap.add_argument("--default-tenant", default="default")
    args = ap.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(32)
    print(f"Strata pgwire v3 bridge listening on {args.host}:{args.port} -> {args.strata_url}", flush=True)
    try:
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(
                target=handle_client,
                args=(conn, addr, args.strata_url, args.auth_token, args.default_tenant),
                daemon=True,
            )
            t.start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()


if __name__ == "__main__":
    main()
