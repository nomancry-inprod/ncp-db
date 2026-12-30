# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| `0.9.x` | Yes |
| `< 0.9.0` | No |

## Reporting a vulnerability

Report security bugs privately through GitHub private vulnerability reporting on `nomancry-inprod/ncp-db`. Do not open public issues for suspected vulnerabilities.

## Security model and operational caveats

- Capability policy (`nc.toml`): allows `IO`, `FS.Read`, `FS.Write`, `Clock`, `CLI`, and `Net.Listen`; denies `Proc`, `Net.Http`, `Net.Https`, and `FFI`.
- Pure core modules (`uses []`): `src/types.nc`, `src/merkle.nc`, `src/crypto_at_rest.nc`, `src/wal_codec.nc`, and `src/vector.nc`.
- Authentication is disabled when `--auth-token` is omitted. Always pass `--auth-token` outside isolated local development.
- Both `ncp-db serve` (`127.0.0.1:7432`) and `ncp-db pgwire` (`127.0.0.1:5433`) speak plaintext TCP with no built-in TLS. Place them behind a TLS-terminating proxy before exposing them across a network.
