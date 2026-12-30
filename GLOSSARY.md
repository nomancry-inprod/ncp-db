# GLOSSARY.md — Domain Vocabulary for `ncp-db`

Pure domain definitions for `ncp-db` (`:7432`, `v0.9.0`).

| Term | Domain Definition | Invariants & Edge Cases | Not to Be Confused With |
| :--- | :--- | :--- | :--- |
| **Verifiable WAL** | Append-only write-ahead log chained with cryptographic Merkle hashes so history tampering is detectable. | Every committed record extends the Merkle chain deterministically. | Mutable heap tables without integrity proofs. |
| **PG v3 Wire Server** | Network listener speaking the PostgreSQL v3 frontend/backend message protocol on `:7432`. | Supports standard connection startup, queries, transactions, and structured errors. | Full PostgreSQL server runtime or C `libpq` wrapper. |
| **NQL** | Native query interface complementing SQL and vector operations. | Executes inside pure-`.nc` capability boundaries. | External query proxy engines. |
| **Reflex Filter** | Deterministic Bloom filter backed by `nc_reflex` to skip disk lookups for absent keys. | Zero false negatives; deterministic with no ML training phase. | Learned neural indexes. |
