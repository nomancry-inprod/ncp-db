# AGENTS.md — Strata

Guidance for AI coding agents and contributors working in `nomancry-inprod/strata`.

## Overview

- **Repository**: `nomancry-inprod/strata`
- **Current Version**: `0.8.0` (source of truth: `nc.toml` `[package].version`)
- **Entry Point**: `src/main.nc`
- **Description**: Zero-panic, capability-bounded, linear-transaction multi-model database engine written in pure NC (Nomancry). Combines Key-Value (with millisecond TTL), JSON document tables with secondary indexes, dense vector Top-K cosine search, MVCC time-travel (`AS OF <seq>`, `HISTORY`), BLAKE2b-256 Merkle proofs, AEAD encryption-at-rest (`ENC1|`), incremental WAL replication, an HTTP/1.1 JSON server (`strata serve`), an SQL compatibility layer (`POST /sql`), and a native pure-NC PostgreSQL Wire Protocol v3 server (`strata pgwire`, Simple & Extended Query with `$1`/`$2` parameters).

## Core Architectural Invariants & Capability Boundaries

Grounded in `nc.toml` and `src/`:

- **Manifest Policy (`nc.toml`)**:
  - `allow = ["IO", "FS.Read", "FS.Write", "Clock", "CLI", "Net.Listen"]`
  - `deny = ["Proc", "Net.Http", "Net.Https", "FFI"]`
  - `allow_hosts = ["127.0.0.1", "localhost"]`
  - Never add `Proc`, `FFI`, or outbound network capabilities to `nc.toml`.
- **Compile-Time Linear Transactions (`src/types.nc`)**:
  - `pub linear struct TxLease` must be consumed on every path by `strata_tx_commit` or `strata_tx_rollback`. Dropping or reusing a moved `TxLease` is a compile-time error enforced by `nc check`.
- **Pure Core Modules (zero capabilities / `uses []`)**:
  - `src/types.nc`, `src/merkle.nc`, `src/crypto_at_rest.nc`, `src/wal_codec.nc`, `src/vector.nc` declare no capabilities. Keep them pure; do not introduce I/O, FS, Clock, or network calls in these modules.
- **Tenant Isolation & Cryptographic Context Binding**:
  - Keys are namespaced per tenant (`tenant::<id>::<key>`). SQL catalog introspection (`pg_catalog.*`, `information_schema.*`) must stay tenant-isolated and never leak other tenants' tables or schemas.
  - Encryption-at-rest (`src/crypto_at_rest.nc`) uses `ENC1|` envelopes with `crypto_kdf`, XChaCha20-Poly1305 AEAD, and Keyed BLAKE2b-256 Encrypt-then-MAC bound to `(tenant, key)`. Raw WAL and snapshot files must never store plaintext for encrypted writes.
- **Crash Safety & Integrity**:
  - Every WAL frame chains `prev_hex -> leaf_hex = BLAKE2b-256(...)`. Torn tails are detected and repaired on open. Compaction writes atomically to `snapshot.strata` (`fs_write_atomic`) and resets `wal.strata`.
  - Replication apply (`POST /replicate` / `strata_apply_wal_chunk`) verifies the BLAKE2b-256 chain before mutating state and rejects tampered chunks with HTTP `409`.
- **Security Checks**:
  - HTTP path traversal (`..`, `\`) is rejected with `400`.
  - Bearer token authentication uses constant-time comparison (`ct_eq`). `GET /health` remains public; all other HTTP routes require auth when `--auth-token` is set.
  - Native `pgwire` Extended Query parameter substitution must escape SQL string literals safely (e.g., doubling single quotes) to prevent injection.

## Repository Map

| Path | Capabilities (`uses`) | Lines | Responsibility |
| :--- | :--- | ---: | :--- |
| `nc.toml` | — | 9 | Package manifest (`version = "0.8.0"`, entry, capability policy) |
| `src/main.nc` | `[IO, FS.Read, FS.Write, Clock, CLI, Net.Listen]` | 866 | CLI dispatcher (`init`, `exec`, `stats`, `verify`, `export`, `compact`, `gc`, `replicate`, `bench`, `serve`, `pgwire`), benchmark runner, and 19-function `test_*` suite |
| `src/types.nc` | Pure (`[]`) | 87 | `linear struct TxLease`, `StrataDb`, `WalFrame`, `DbStats`, `CommitResult`, `VerifyResult`, `QueryResult` |
| `src/merkle.nc` | Pure (`[]`) | 270 | BLAKE2b-256 Merkle tree, inclusion proofs, constant-time `ct_eq` verification |
| `src/crypto_at_rest.nc` | Pure (`[]`) | 164 | `crypto_kdf`, XChaCha20-Poly1305 AEAD, Keyed BLAKE2b-256 Encrypt-then-MAC (`ENC1|`) bound to `(tenant, key)` |
| `src/wal_codec.nc` | Pure (`[]`) | 190 | Length-prefixed binary-safe WAL and snapshot frame encoder/decoder |
| `src/vector.nc` | Pure (`[]`) | 204 | Deterministic Newton-Raphson `sqrt`, cosine similarity, exact Top-K vector search |
| `src/engine.nc` | `[FS.Read, FS.Write, Clock]` (subset per fn) | 1,780 | Crash-safe WAL, torn-tail repair, MVCC time-travel, tables, secondary indexes, vectors, linear TX, atomic compaction, replication, TTL GC, import/export, AEAD storage |
| `src/nql.nc` | `[FS.Read, FS.Write, Clock]` | 575 | StrataQL parser and dispatcher |
| `src/sql.nc` | `[FS.Read, FS.Write, Clock]` (subset per fn) | 1,273 | SQL CRUD/DDL layer, named columns grid, tenant-isolated `pg_catalog`/`information_schema` introspection, StrataQL pass-through |
| `src/server.nc` | `[IO, FS.Read, FS.Write, Clock, Net.Listen]` (dispatch uses `[FS.Read, FS.Write, Clock]`) | 239 | Zero-dependency HTTP/1.1 TCP server with optional constant-time Bearer auth |
| `src/pgwire.nc` | `[IO, FS.Read, FS.Write, Clock, Net.Listen]` (`pg_send_*` uses `[Net.Listen]`) | 874 | Native pure-NC PostgreSQL Wire Protocol v3 server (Simple & Extended Query: `Parse`/`Bind`/`Describe`/`Execute`/`Close`, `$1`/`$2` params) |
| `tools/pgwire_bridge.py` | — | 614 | Legacy optional zero-dependency Python PostgreSQL v3 HTTP bridge (superseded by native `strata pgwire`) |
| `assets/architecture.svg` | — | 63 | Architecture diagram rendered in `README.md` |
| `README.md` | — | — | Public project documentation |
| `LICENSE` | — | — | Apache-2.0 license |

## Local Verification Commands

Run these from the repository root before opening or merging code PRs:

```bash
# Type-check and verify capability policy in nc.toml
nc check --manifest nc.toml

# Run all 19 unit & integration tests in src/main.nc
nc test src/main.nc

# Build native release binary
nc build --release src/main.nc -o strata
```

> Note: When `nc` is not installed in a docs-only environment, clearly report it as unverified rather than claiming checks passed.

## Versioning Rule

- Strictly **`MAJOR.FEATURE.HOTFIX` (`X.Y.Z`)**:
  - `MAJOR` (`X`): breaking changes or major architectural shifts.
  - `FEATURE` (`Y`): backward-compatible new features.
  - `HOTFIX` (`Z`): bug fixes and security fixes.
- **Never** bump `nc.toml` version strings or cut release tags autonomously unless explicitly asked by the user.

## Brand & File Extension Rule

- Strictly use **`nc` / Nomancry**, GitHub organization **`nomancry-inprod`**, and **`.nc`** file extensions everywhere in code, docs, comments, and links.
- Do **not** introduce legacy names (`isurus`, `yant`, `yantna`, `benthica`) or the legacy `.isr` extension.

## Git & PR Workflow

- **Never push directly to `main`.**
- Workflow:
  1. Create a feature/docs branch (e.g., `docs/<topic>`, `feat/<topic>`, `fix/<topic>`).
  2. Review `git diff` locally before committing.
  3. Commit changes (include `[skip ci]` in commit messages for docs-only updates).
  4. Push branch and open a PR with `gh pr create --base main --head <branch>`.
  5. Self-review the PR diff (`gh pr diff`).
  6. Merge with `gh pr merge --squash --delete-branch`.
- When editing code, keep version references consistent across `nc.toml`, `src/server.nc` (`/health`), `src/sql.nc` (`version()`), and `src/main.nc` usage/tests only when a version bump is explicitly requested.
