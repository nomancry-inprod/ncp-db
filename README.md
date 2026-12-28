# Strata

**Zero-panic, capability-bounded, linear-transaction multi-model database engine written in pure [NC (Nomancry)](https://github.com/nomancry-inprod/nc).**

![Strata Architecture](assets/architecture.svg)

## Why Strata?

Strata is designed from first principles around NC's compile-time safety guarantees rather than wrapping legacy C databases:

- **Compile-Time Linear ACID Transactions (`linear struct TxLease`)**: Opening a transaction returns a linear value that the NC move-checker forces every code path to terminate in either `strata_tx_commit` or `strata_tx_rollback`. Leaking or double-using a transaction fails at compile time (`E219_USE_AFTER_MOVE`).
- **Static Capability Isolation**: Pure query parsing, Merkle proof verification, WAL framing, and dense vector cosine search declare zero capabilities (`uses []`). Storage is strictly scoped to `[FS.Read, FS.Write, Clock]` with `Proc`, `FFI`, and outbound `Net.Http`/`Net.Https` denied in `nc.toml`.
- **Multi-Model on One Bedrock**: Key-Value with millisecond TTL, JSON Document Tables with `WHERE` filtering, Dense Vector Top-K cosine search for AI/RAG agents, and tenant namespace isolation (`tenant::<id>::<key>`).
- **MVCC Time-Travel & Cryptographic Integrity**: Every WAL frame chains `prev_hex -> leaf_hex = BLAKE2b-256(...)`, enabling point-in-time `AS OF <seq>` queries, full key lineage (`HISTORY`), Merkle inclusion proofs (`PROOF <seq>`), torn-tail crash recovery, and atomic snapshot compaction (`fs_write_atomic`).
- **598 KB Zero-Dependency Native Binary**: Compiles via `nc` to a standalone ISO C99 executable with an embedded library API, CLI, and live HTTP/1.1 server.

## Quick Start

```bash
# Type-check, verify capability policy, and run the 7-suite test harness
nc check --manifest nc.toml
nc test src/main.nc

# Build native release binary (598 KB)
nc build --release src/main.nc -o strata

# Run StrataQL from CLI
./strata init --dir ./my_db
./strata exec --dir ./my_db --q "PUT greeting Sawasdee_Nomancry"
./strata exec --dir ./my_db --q "PUT greeting Sawasdee_Strata_v2"
./strata exec --dir ./my_db --q "AS OF 1 GET greeting"
./strata exec --dir ./my_db --q "CREATE TABLE agents"
./strata exec --dir ./my_db --q 'INSERT INTO agents ID a1 VALUE {"name":"seabox","status":"online"}'
./strata exec --dir ./my_db --q "SELECT FROM agents WHERE status = online"
./strata exec --dir ./my_db --q 'VEC PUT v1 0.9,0.1,0.0 META {"doc":"strata"}'
./strata exec --dir ./my_db --q "VEC SEARCH 1.0,0.0,0.0 TOP 1"
./strata verify --dir ./my_db
./strata compact --dir ./my_db

# Start live HTTP/1.1 JSON server
./strata serve --dir ./my_db --port 7432
```

## Linear Transaction API (Embedded `.nc`)

```nc
let tx0: TxLease = strata_tx_begin("org1")
let tx1: TxLease = strata_tx_put(tx0, "balance", "100", 0)
let tx2: TxLease = strata_tx_put(tx1, "status", "active", 0)
db = strata_tx_commit(db, tx2).unwrap_or(db)
// Omitting commit/rollback or reusing tx0/tx1/tx2 is a compile-time error.
```

## StrataQL Reference

| Category | Command |
| :--- | :--- |
| **KV & TTL** | `PUT <key> <value>`, `PUTEX <key> <ttl_ms> <value>`, `GET <key>`, `DEL <key>`, `SCAN [prefix] [LIMIT <n>] [OFFSET <m>]` |
| **Tables & Indexes** | `CREATE TABLE <name>`, `CREATE INDEX <table> <field>`, `DROP INDEX <table> <field>`, `INDEXES`, `INSERT INTO <table> ID <id> VALUE <json>`, `SELECT FROM <table> [WHERE <field> (=\|!=\|>\|<\|>=\|<=) <val>] [LIMIT <n>] [OFFSET <m>]`, `COUNT FROM <table> [WHERE ...]`, `DELETE FROM <table> ID <id>` |
| **Vectors** | `VEC PUT <id> <v1,v2,...> [META <json>]`, `VEC SEARCH <v1,v2,...> TOP <k>` |
| **Time-Travel** | `AS OF <seq> GET <key>`, `HISTORY <key>` |
| **Integrity & Ops** | `VERIFY`, `PROOF <seq>`, `REPLICATE FROM <seq>`, `EXPORT`, `IMPORT <json>`, `GC TTL`, `COMPACT`, `STATS` |

## HTTP/1.1 API (`strata serve`)

| Method & Route | Description |
| :--- | :--- |
| `GET /health` | Liveness check (`{"ok":true,"engine":"strata","version":"0.4.0"}`) — always public |
| `GET /stats` | Live key, table, vector, WAL frame counts & Merkle root |
| `GET /verify` | Full on-disk BLAKE2b-256 WAL hash-chain verification |
| `POST /query` | Execute any StrataQL statement in request body (supports `?tenant=<id>`) |
| `GET` / `PUT` / `DELETE /kv/<key>` | Direct tenant-scoped KV operations (`..` traversal rejected with `400`) |
| `GET /replicate?since=<seq>` | Incremental verified WAL replication delta feed |
| `POST /replicate` | Verify BLAKE2b hash chain & apply incoming WAL frames atomically (`409` on tamper/mismatch) |
| `POST /gc` | Active TTL expiration sweep with durable `DEL` tombstones |
| `GET /export` | Deterministic JSON backup export (supports `?tenant=<id>`, `Bearer` auth) |
| `POST /import` | Restore KV entries from an `EXPORT` JSON bundle in a single atomic batch WAL write |
| `POST /compact` | Atomically write `snapshot.strata` and reset `wal.strata` |

## Architecture & Module Map

| Module | Capabilities (`uses`) | Responsibility |
| :--- | :--- | :--- |
| `src/types.nc` | `[]` (Pure) | `linear struct TxLease`, `StrataDb`, WAL/Stats/Query structs |
| `src/merkle.nc` | `[]` (Pure) | BLAKE2b-256 Merkle tree, inclusion proofs, constant-time `ct_eq` verification |
| `src/crypto_at_rest.nc` | `[]` (Pure) | `crypto_kdf`, XChaCha20-Poly1305 AEAD (`crypto_aead_encrypt`/`decrypt`), Keyed BLAKE2b-256 Encrypt-then-MAC (`ENC1\|...`) bound to `(tenant, key)` |
| `src/wal_codec.nc` | `[]` (Pure) | Length-prefixed binary-safe WAL & snapshot encoder/decoder |
| `src/vector.nc` | `[]` (Pure) | Deterministic Newton-Raphson `sqrt`, cosine similarity, exact Top-K search |
| `src/engine.nc` | `[FS.Read, FS.Write, Clock]` | Crash-safe WAL, torn-tail repair, MVCC time-travel, tables, vectors, linear TX, atomic compaction |
| `src/nql.nc` | `[FS.Read, FS.Write, Clock]` | StrataQL parser and dispatcher |
| `src/server.nc` | `[IO, FS.Read, FS.Write, Clock, Net.Listen]` | Zero-dependency HTTP/1.1 TCP server |
| `src/main.nc` | `[IO, FS.Read, FS.Write, Clock, CLI, Net.Listen]` | CLI entry point, benchmark runner, and 7-suite test harness |

## Performance (Linux x86_64, Release Native Binary)

| Workload | Before (v0.1.0) | After (v0.3.0) | Speedup |
| :--- | ---: | ---: | ---: |
| 500 durable BLAKE2b WAL writes (`--batch` group-commit) | 27,667 ms | **98 ms** | **282x** |
| 500 in-memory key lookups | < 1 ms | **0 ms** | — |
| Native binary size | 598 KB | **697 KB** | — |

## License

Apache-2.0

## Connect with DBeaver / `psql` / TablePlus (PostgreSQL Wire Protocol v3)

Strata v0.5.0 adds a pure NC SQL compatibility layer (`src/sql.nc`, `POST /sql`) and a zero-dependency PostgreSQL Wire Protocol v3 bridge (`tools/pgwire_bridge.py`) supporting Simple Query and Extended Query flows (including DBeaver/PostgreSQL introspection for `pg_catalog.pg_tables`, `pg_catalog.pg_indexes`, `SELECT version()`, `INSERT INTO`, `SELECT * FROM`, `SELECT COUNT(*)`, `CREATE INDEX`, and transparent StrataQL pass-through).

```bash
# 1. Start Strata HTTP/1.1 server
./strata serve --dir ./data --port 7432 --auth-token YOUR_TOKEN

# 2. Start PostgreSQL v3 bridge (no extra dependencies)
python3 tools/pgwire_bridge.py --port 5433 --strata-url http://127.0.0.1:7432 --auth-token YOUR_TOKEN
```

**DBeaver connection settings** (New Connection → **PostgreSQL**):
- **Host:** `127.0.0.1`
- **Port:** `5433`
- **Database:** `strata` (or a tenant name)
- **Username:** `strata`
- **Password:** `YOUR_TOKEN` (leave blank if `--auth-token` is omitted)
- **SSL:** Disabled
