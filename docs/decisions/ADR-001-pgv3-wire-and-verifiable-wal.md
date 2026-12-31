# ADR-001: Native Pure-NC PostgreSQL v3 Wire Server and Verifiable WAL

- **Status:** Accepted
- **Date:** 2026-12-30
- **Scope:** `ncp-db` (`:7432`, `v0.9.0`)

## Context

Applications need to adopt a verifiable, zero-FFI database without rewriting every client driver. Shipping a proprietary-only binary protocol blocks standard tooling such as `psql` and existing SQL libraries.

## Decision

Implement a native pure-`.nc` PostgreSQL v3 wire protocol server (`src/pgwire.nc`) over `:7432` alongside the Merkle-authenticated WAL (`src/merkle.nc`, `src/wal_codec.nc`), SQL engine (`src/sql.nc`), NQL query layer (`src/nql.nc`), vector index (`src/vector.nc`), and `nc_reflex` Bloom filter (`src/reflex_filter.nc`).

## Alternatives Considered

| Option | Pros | Cons | Reason Rejected |
| :--- | :--- | :--- | :--- |
| Proprietary HTTP/JSON-only API | Simpler framing | Cannot connect with `psql` or standard PG drivers | Blocks drop-in ecosystem adoption. |
| Linking C `libpq` / SQLite via FFI | Reuses mature C code | Violates pure-`.nc` zero-`FFI` capability invariant | Expands trusted computing base and breaks capability guarantees. |

## Consequences

- **Positive:** Standard PG v3 clients connect directly to `:7432`; writes carry cryptographic Merkle auditability with zero `FFI`.
- **Negative / Trade-offs:** SQL grammar coverage in `v0.9.0` is an explicit subset rather than full PostgreSQL parity.
- **Follow-up / Verification:** Verified on `nc v0.0.44` via `nc check`, `nc test`, and `nc build --release`.
