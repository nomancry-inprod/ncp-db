# Contributing

Contributions to `nomancry-inprod/strata` are licensed under Apache-2.0 (`LICENSE`).

## Local verification

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc -o strata
```

## Architectural rules

- Do not add `Proc`, `Net.Http`, `Net.Https`, or `FFI` to `nc.toml`.
- Keep `src/types.nc`, `src/merkle.nc`, `src/crypto_at_rest.nc`, `src/wal_codec.nc`, and `src/vector.nc` pure (`uses []`).
- Consume every `linear struct TxLease` via `strata_tx_commit` or `strata_tx_rollback`.
- Compare tokens and MACs with `ct_eq`, and reject `..` and `\` in HTTP request paths with `400`.
- Follow `MAJOR.FEATURE.HOTFIX` (`X.Y.Z`) versioning and squash-merge pull requests with `--delete-branch`.
