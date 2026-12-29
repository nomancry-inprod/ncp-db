<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/y2k-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/y2k-light.png">
    <img src="assets/brand/y2k-light.png" width="280" alt="ncp-db logo">
  </picture>
</p>

# ncp-db

**Zero-panic, capability-bounded, linear-transaction multi-model database engine written in pure [NC (Nomancry)](https://github.com/nomancry-inprod/nomancry).**

*Current version: `0.9.0`*

![Strata Architecture](assets/architecture.svg)

## Why Strata?

Strata is designed from first principles around NC's compile-time safety guarantees rather than wrapping legacy C databases:

- **Compile-Time Linear ACID Transactions (`linear struct TxLease`)**: Opening a transaction returns a linear value that the NC move-checker forces every code path to terminate in either `strata_tx_commit` or `strata_tx_rollback`. Leaking or double-using a transaction fails at compile time (`E219_USE_AFTER_MOVE`).
- **Static Capability Isolation**: Pure query parsing, Merkle proof verification, encryption-at-rest primitives, WAL framing, and dense vector cosine search declare zero capabilities (`uses []`). Storage is strictly scoped to `[FS.Read, FS.Write, Clock]` with `Proc`, `FFI`, and outbound `Net.Http`/`Net.Https` denied in `nc.toml`.
- **Multi-Model on One Bedrock**: Key-Value with millisecond TTL, JSON Document Tables with secondary indexes and `WHERE` filtering, Dense Vector Top-K cosine search for AI/RAG agents, and tenant namespace isolation (`tenant::<id>::<key>`).
- **MVCC Time-Travel, Encryption-at-Rest & Cryptographic Integrity**: Every WAL frame chains `prev_hex -> leaf_hex = BLAKE2b-256(...)`, enabling point-in-time `AS OF <seq>` queries, full key lineage (`HISTORY`), Merkle inclusion proofs (`PROOF <seq>`), torn-tail crash recovery, atomic snapshot compaction (`fs_write_atomic`), and XChaCha20-Poly1305 + Keyed BLAKE2b-256 AEAD encryption-at-rest (`ENC1|`).
- **Native Pure-NC SQL & PostgreSQL Wire Protocol v3**: Ships with a built-in SQL CRUD/DDL layer (`src/sql.nc`, `POST /sql`) and a native pure-NC PostgreSQL Wire Protocol v3 server (`src/pgwire.nc`, `strata pgwire`) supporting Simple and Extended Query (`Parse`/`Bind`/`Describe`/`Execute`/`Close` with `$1`/`$2` parameters) for DBeaver, `psql`, and TablePlus, no external bridge required.

## Quick Start

```bash
# Type-check, verify capability policy, and run the 19-test suite
nc check --manifest nc.toml
nc test src/main.nc

# Build native release binary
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

# Start native pure-NC PostgreSQL Wire Protocol v3 server (DBeaver / psql / TablePlus)
./strata pgwire --dir ./my_db --port 5433
```

## CLI Commands

| Command | Description |
| :--- | :--- |
| `strata init --dir <path>` | Initialize a Strata data directory |
| `strata exec --dir <path> [--tenant <id>] --q "<StrataQL>"` | Execute a StrataQL query |
| `strata stats --dir <path>` | Show live DB, table, index, vector & Merkle stats |
| `strata verify --dir <path>` | Cryptographically verify WAL hash chain on disk |
| `strata export --dir <path> [--tenant <id>]` | Export deterministic JSON backup |
| `strata compact --dir <path>` | Compact WAL into an atomic snapshot (`snapshot.strata`) |
| `strata gc --dir <path>` | Evict expired TTL keys with durable `DEL` tombstones |
| `strata replicate --dir <path> [--since <seq>]` | Emit incremental WAL replication delta JSON |
| `strata bench --dir <path> [--n 200] [--batch]` | Run durable WAL write + read benchmark |
| `strata serve --dir <path> [--host 127.0.0.1] [--port 7432] [--max-reqs 0] [--auth-token <tok>]` | Start live HTTP/1.1 JSON & SQL API server |
| `strata pgwire --dir <path> [--host 127.0.0.1] [--port 5433] [--max-conns 0] [--auth-token <tok>]` | Start native pure-NC PostgreSQL Wire Protocol v3 server |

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
| `GET /health` | Liveness check (`{"ok":true,"engine":"strata","version":"0.9.0"}`), always public |
| `GET /stats` | Live key, table, vector, WAL frame counts & Merkle root |
| `GET /verify` | Full on-disk BLAKE2b-256 WAL hash-chain verification |
| `POST /query` | Execute any StrataQL statement in request body (supports `?tenant=<id>`) |
| `POST /sql` | Execute SQL CRUD/DDL, catalog introspection, or StrataQL pass-through (supports `?tenant=<id>`) |
| `GET` / `PUT` / `DELETE /kv/<key>` | Direct tenant-scoped KV operations (`..` and `\` traversal rejected with `400`) |
| `GET /replicate?since=<seq>` | Incremental verified WAL replication delta feed |
| `POST /replicate` | Verify BLAKE2b hash chain & apply incoming WAL frames atomically (`409` on tamper/mismatch) |
| `POST /gc` | Active TTL expiration sweep with durable `DEL` tombstones |
| `GET /export` | Deterministic JSON backup export (supports `?tenant=<id>`, `Bearer` auth) |
| `POST /import` | Restore KV entries from an `EXPORT` JSON bundle in a single atomic batch WAL write |
| `POST /compact` | Atomically write `snapshot.strata` and reset `wal.strata` |

## Connect with DBeaver / `psql` / TablePlus (Native PostgreSQL Wire Protocol v3)

As of v0.7.0/v0.9.0, Strata includes a native pure-NC PostgreSQL Wire Protocol v3 server (`src/pgwire.nc`) with zero external dependencies:

- **Simple Query (`Q`)** and **Extended Query (`Parse` / `Bind` / `Describe` / `Execute` / `Close`)**
- **Parameterized Queries** (`$1`, `$2`, ...) with safe literal escaping and binary/text format decoding
- **Full SQL CRUD/DDL** (`CREATE TABLE [IF NOT EXISTS]`, `DROP TABLE [IF EXISTS]`, `INSERT INTO`, `SELECT ... [WHERE ...] [ORDER BY ... [ASC|DESC]] [LIMIT n] [OFFSET m]`, `UPDATE ... SET ... [WHERE ...]`, `DELETE FROM ... WHERE ...`, `CREATE INDEX`, `DROP INDEX`)
- **Tenant-Isolated Introspection**: `pg_catalog.pg_tables`, `pg_catalog.pg_indexes`, `pg_catalog.pg_namespace`, `pg_catalog.pg_database`, `pg_catalog.pg_type`, `pg_catalog.pg_attribute`, `information_schema.tables`, `information_schema.columns`, `information_schema.schemata`
- **StrataQL Pass-Through** directly inside any SQL client editor

```bash
# Start native pure-NC PostgreSQL v3 server directly (no Python bridge required)
./strata pgwire --dir ./data --host 127.0.0.1 --port 5433 --auth-token YOUR_TOKEN
```

**DBeaver / client connection settings** (New Connection → **PostgreSQL**):
- **Host:** `127.0.0.1`
- **Port:** `5433`
- **Database:** `strata` (maps to `default` tenant, or specify any tenant name)
- **Username:** `strata`
- **Password:** `YOUR_TOKEN` (leave blank if `--auth-token` is omitted)
- **SSL:** Disabled

*Optional legacy HTTP bridge*: `tools/pgwire_bridge.py` remains in the repository for bridging PostgreSQL v3 to `strata serve`'s `POST /sql` endpoint:

```bash
./strata serve --dir ./data --port 7432 --auth-token YOUR_TOKEN
python3 tools/pgwire_bridge.py --port 5433 --strata-url http://127.0.0.1:7432 --auth-token YOUR_TOKEN
```

## Architecture & Module Map

| Module | Capabilities (`uses`) | Responsibility |
| :--- | :--- | :--- |
| `src/types.nc` | `[]` (Pure) | `linear struct TxLease`, `StrataDb`, WAL/Stats/Query structs |
| `src/merkle.nc` | `[]` (Pure) | BLAKE2b-256 Merkle tree, inclusion proofs, constant-time `ct_eq` verification |
| `src/crypto_at_rest.nc` | `[]` (Pure) | `crypto_kdf`, XChaCha20-Poly1305 AEAD (`crypto_aead_encrypt`/`decrypt`), Keyed BLAKE2b-256 Encrypt-then-MAC (`ENC1\|...`) bound to `(tenant, key)` |
| `src/wal_codec.nc` | `[]` (Pure) | Length-prefixed binary-safe WAL & snapshot encoder/decoder |
| `src/vector.nc` | `[]` (Pure) | Deterministic Newton-Raphson `sqrt`, cosine similarity, exact Top-K search |
| `src/engine.nc` | `[FS.Read, FS.Write, Clock]` | Crash-safe WAL, torn-tail repair, MVCC time-travel, tables, secondary indexes, vectors, linear TX, atomic compaction, replication, TTL GC, backup/import, AEAD storage |
| `src/nql.nc` | `[FS.Read, FS.Write, Clock]` | StrataQL parser and dispatcher |
| `src/sql.nc` | `[FS.Read, FS.Write, Clock]` | SQL CRUD/DDL layer, named columns matrix, tenant-isolated `pg_catalog`/`information_schema` introspection, StrataQL pass-through |
| `src/server.nc` | `[IO, FS.Read, FS.Write, Clock, Net.Listen]` | Zero-dependency HTTP/1.1 TCP server with optional constant-time Bearer auth |
| `src/pgwire.nc` | `[IO, FS.Read, FS.Write, Clock, Net.Listen]` | Native pure-NC PostgreSQL Wire Protocol v3 server (Simple & Extended Query, `$1`/`$2` params) |
| `src/main.nc` | `[IO, FS.Read, FS.Write, Clock, CLI, Net.Listen]` | CLI entry point, benchmark runner, and 19-test verification suite |

## Performance (Linux x86_64, Release Native Binary)

| Workload | Before (v0.1.0) | After (v0.3.0) | Speedup |
| :--- | ---: | ---: | ---: |
| 500 durable BLAKE2b WAL writes (`--batch` group-commit) | 27,667 ms | **98 ms** | **282x** |
| 500 in-memory key lookups | < 1 ms | **0 ms** |: |
| Native binary size (v0.1.0 → v0.3.0) | 598 KB | **697 KB** |, |

## License

Apache-2.0

## Connect with DBeaver / `psql` / TablePlus (Native Pure-NC PostgreSQL v3)

Strata v0.9.0 includes a built-in pure NC PostgreSQL Wire Protocol v3 server (`src/pgwire.nc`) supporting both Simple Query and Extended Query (`Parse`/`Bind`/`Describe`/`Execute`/`Close`/`Flush`/`Sync` with `$1`/`$2` parameters, binary `int2`/`int4`/`int8`/`bool`/`NULL`, real named columns grid, and DBeaver sidebar introspection via `pg_catalog.pg_tables`, `pg_catalog.pg_attribute`, `pg_catalog.pg_type`, `information_schema.columns`). No Python bridge or extra drivers required.

```bash
./strata pgwire --dir ./data --host 127.0.0.1 --port 5433 --auth-token YOUR_TOKEN
```

**DBeaver connection settings** (New Connection → **PostgreSQL**):
- **Host:** `127.0.0.1`
- **Port:** `5433`
- **Database:** `strata` (or a tenant name)
- **Username:** `strata`
- **Password:** `YOUR_TOKEN` (leave blank if `--auth-token` is omitted)
- **SSL:** Disabled
