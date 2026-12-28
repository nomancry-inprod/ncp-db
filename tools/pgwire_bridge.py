#!/usr/bin/env python3
"""
Strata PostgreSQL Wire Protocol v3 Bridge (zero external dependencies).

Connects DBeaver, DataGrip, TablePlus, psql, or any PostgreSQL v3 client to a
running Strata HTTP/1.1 server (`POST /sql`) without extra JDBC/ODBC drivers.

Usage:
    python3 tools/pgwire_bridge.py --port 5433 --strata-url http://127.0.0.1:7432
    python3 tools/pgwire_bridge.py --port 5433 --strata-url http://127.0.0.1:7432 --auth-token SECRET
"""

import argparse
import hmac
import json
import socket
import struct
import threading
import urllib.error
import urllib.parse
import urllib.request

PG_SSL_REQUEST = 80877103
PG_PROTO_V3 = 196608
PG_OID_TEXT = 25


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
    payload = name.encode("utf-8") + b"\x00" + value.encode("utf-8") + b"\x00"
    send_msg(conn, b"S", payload)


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
        # table_oid, attr_num, type_oid (text=25), type_size (-1), type_mod (-1), fmt (text=0)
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


def send_command_complete(conn: socket.socket, tag: str) -> None:
    send_msg(conn, b"C", tag.encode("utf-8") + b"\x00")


def split_statements(sql: str) -> list[str]:
    stmts = []
    cur = []
    in_sq = False
    in_dq = False
    for ch in sql:
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        if ch == ";" and not in_sq and not in_dq:
            s = "".join(cur).strip()
            if s:
                stmts.append(s)
            cur = []
        else:
            cur.append(ch)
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
    if cols:
        send_row_description(conn, cols)
        for row in rows:
            send_data_row(conn, row)
    if cmd in ("INSERT",):
        send_command_complete(conn, f"INSERT 0 {count}")
    elif cmd in ("SELECT", "SHOW", "STRATAQL"):
        send_command_complete(conn, f"SELECT {count}")
    else:
        send_command_complete(conn, cmd)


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
        # Handle optional SSLRequest followed by StartupMessage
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
        send_param_status(conn, "server_version", "16.0 (Strata 0.5.0)")
        send_param_status(conn, "server_encoding", "UTF8")
        send_param_status(conn, "client_encoding", "UTF8")
        send_param_status(conn, "DateStyle", "ISO, MDY")
        send_param_status(conn, "integer_datetimes", "on")
        send_param_status(conn, "standard_conforming_strings", "on")
        send_param_status(conn, "TimeZone", "UTC")
        send_backend_key(conn, 1, 1337)
        send_ready(conn, b"I")

        # Track prepared statements for minimal Extended Query support (JDBC/DBeaver)
        statements: dict[str, str] = {}
        portals: dict[str, str] = {}
        last_result: dict | None = None

        while True:
            msg_type = recv_exact(conn, 1)
            if not msg_type:
                break
            len_raw = recv_exact(conn, 4)
            if not len_raw:
                break
            msg_len = struct.unpack("!I", len_raw)[0]
            payload = recv_exact(conn, max(0, msg_len - 4))

            if msg_type == b"X":  # Terminate
                break
            elif msg_type == b"Q":  # Simple Query
                sql = payload.rstrip(b"\x00").decode("utf-8", errors="replace")
                stmts = split_statements(sql)
                if not stmts:
                    send_msg(conn, b"I", b"")
                else:
                    for stmt in stmts:
                        res = call_strata_sql(strata_url, tenant, auth_token, stmt)
                        emit_sql_result(conn, res)
                send_ready(conn, b"I")
            elif msg_type == b"P":  # Parse
                parts = payload.split(b"\x00", 2)
                stmt_name = parts[0].decode("utf-8", errors="replace")
                query = parts[1].decode("utf-8", errors="replace") if len(parts) > 1 else ""
                statements[stmt_name] = query
                send_msg(conn, b"1", b"")  # ParseComplete
            elif msg_type == b"B":  # Bind
                parts = payload.split(b"\x00", 2)
                portal_name = parts[0].decode("utf-8", errors="replace")
                stmt_name = parts[1].decode("utf-8", errors="replace") if len(parts) > 1 else ""
                portals[portal_name] = statements.get(stmt_name, "")
                send_msg(conn, b"2", b"")  # BindComplete
            elif msg_type == b"D":  # Describe
                desc_kind = payload[:1]
                name = payload[1:].rstrip(b"\x00").decode("utf-8", errors="replace")
                if desc_kind == b"S":
                    send_msg(conn, b"t", struct.pack("!H", 0))  # ParameterDescription
                    send_msg(conn, b"n", b"")  # NoData (resolved at Execute)
                else:
                    query = portals.get(name, "")
                    if query:
                        last_result = call_strata_sql(strata_url, tenant, auth_token, query)
                        if last_result.get("ok") and last_result.get("columns"):
                            send_row_description(conn, last_result["columns"])
                        else:
                            send_msg(conn, b"n", b"")
                    else:
                        send_msg(conn, b"n", b"")
            elif msg_type == b"E":  # Execute
                portal_name = payload.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                if last_result is not None:
                    res = last_result
                    last_result = None
                else:
                    query = portals.get(portal_name, "")
                    res = call_strata_sql(strata_url, tenant, auth_token, query)
                if not res.get("ok"):
                    send_error(conn, res.get("code", "42601"), res.get("error", "query failed"))
                else:
                    cmd = res.get("command", "SELECT")
                    rows = res.get("rows", [])
                    count = int(res.get("row_count", len(rows)))
                    for row in rows:
                        send_data_row(conn, row)
                    if cmd == "INSERT":
                        send_command_complete(conn, f"INSERT 0 {count}")
                    elif cmd in ("SELECT", "SHOW", "STRATAQL"):
                        send_command_complete(conn, f"SELECT {count}")
                    else:
                        send_command_complete(conn, cmd)
            elif msg_type == b"C":  # Close
                send_msg(conn, b"3", b"")  # CloseComplete
            elif msg_type == b"S":  # Sync
                send_ready(conn, b"I")
            elif msg_type == b"H":  # Flush
                continue
            else:
                send_error(conn, "0A000", f"unsupported message type {msg_type!r}")
                send_ready(conn, b"I")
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
