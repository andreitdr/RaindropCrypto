# Dependency advisories

What the RustSec / OSV databases report against `Cargo.lock` that has **not** been fixed, because no fix is reachable
without an upstream release. Everything else they reported was fixed by updating.

Re-check this list on every dependency update, and delete an entry as soon as its fix is reachable.

Last audited 2026-11-15: every locked crate against [OSV.dev](https://osv.dev), which mirrors RustSec. Crates added
since are not covered by that audit. The main one is `snow` 0.10.3, added in December 2026 for
[device sync](device-sync.md#the-encrypted-connection-channelrs).

## Open advisories

| Advisory | Crate (locked) | Fixed in | Compiled in? |
|---|---|---|---|
| [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459) | `libsqlite3-sys` 0.35.0 | 0.39.0 (`rusqlite` 0.41) | Yes |
| [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387) | `crypto-bigint` 0.5.5 | 0.7.6 | Yes, for curves this core does not use |
| [RUSTSEC-2026-0330](https://rustsec.org/advisories/RUSTSEC-2026-0330), [-0331](https://rustsec.org/advisories/RUSTSEC-2026-0331) | `libcrux-kem` 0.0.9 | 0.0.10 | No |
| [RUSTSEC-2026-0173](https://rustsec.org/advisories/RUSTSEC-2026-0173) (unmaintained) | `proc-macro-error2` 2.0.1 | No fix | At compile time only |

The way out of the first three is the next OpenMLS release line: `openmls_sqlite_storage` on a newer `rusqlite`, and
`openmls_rust_crypto` on `p256` 0.14 / `hpke-rs` 0.8.

## Why each is still here

### `libsqlite3-sys`

`openmls_sqlite_storage` 0.3.0, the latest release at the audit, requires `rusqlite ^0.37`, and only one
`libsqlite3-sys` may be linked. The bundled SQLCipher is SQLite 3.46.1. The bug is that SQLite before 3.54.0 returns
stale page-cache memory when it opens a database together with a crafted `-wal` file of a different page size. An
attacker would have to be able to plant both files in the app's own data folder.

### `crypto-bigint`

Version 0.5.5 is pulled in by `p256` / `p384` 0.13, through `openmls_rust_crypto` and `openmls_basic_credential` 0.6.0
(the latest at the audit), which need `elliptic-curve` 0.13. The timing issues are in the NIST-curve arithmetic.
`CIPHERSUITE` is X25519 + Ed25519, so this core never signs or derives with those curves.

`Cargo.lock` also holds `crypto-bigint` 0.7.12, which `snow` brings in through `p256` 0.14. That is past the fixed
version.

### `libcrux-kem`

It is in `Cargo.lock` only. It belongs to `hpke-rs-libcrux`, an optional backend of `hpke-rs` that nothing enables, so
it is never compiled: `cargo tree -i libcrux-kem --target all` prints nothing.

### `proc-macro-error2`

A compile-time proc-macro under `hax-lib`, used by the `libcrux` crates `hpke-rs` depends on. The advisory says it is
unmaintained, not that it is vulnerable.
