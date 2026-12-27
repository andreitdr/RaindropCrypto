# RaindropCrypto

Raindrop's end-to-end encryption core, in Rust: **MLS** (RFC 9420) through OpenMLS. It runs entirely on clients and does
no networking. A device's private keys never leave it; the root secret behind a person's accounts leaves only sealed, to
be recovered or passed to a device they pair.

The workspace also holds the client's camera effects, which share its build and nothing else.

## The four Raindrop projects

They are checked out side by side in one folder:

| Project | What it is |
|---|---|
| **RaindropCrypto** (this repo) | The encryption core, its Flutter binding, and the camera effects |
| [RaindropClient](../RaindropClient/README.md) | The Flutter app and the only caller of this code, which it compiles into itself |
| [RaindropServer](../RaindropServer/README.md) | The self-hosted .NET backend. It never links this code, and holds only bytes it cannot read |
| [RaindropProto](../RaindropProto/README.md) | The gRPC services and protobuf messages the client and server share |

## Crates

| Crate | Role |
|---|---|
| `crates/raindrop_crypto` | The encryption core |
| `crates/raindrop_crypto_ffi` | The flutter_rust_bridge API over the core and the camera effects, in `src/api/`. `src/frb_generated.rs` is generated |
| `crates/raindrop_video` | [Camera effects](docs/video-effects.md): background blur and replacement for a call's camera. It uses neither of the other two crates |

In `raindrop_crypto`, a `Session` is one device's state on one server. The crate covers:

- MLS groups (OpenMLS, ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`)
- user identity keys, device certificates, credential validation with identity pinning, and session-binding signatures
- the root secret, with the per-server accounts, sealed root and vault derived from it, and the 24-word recovery key
- replacing the identity with those words after a device is stolen (`authority.rs`)
- pairing a device (`pairing.rs`), comparing two of a person's stores (`sync.rs`), and the Noise channel their devices talk
  over (`channel.rs`)
- a local store encrypted with SQLCipher, which includes the decrypted message cache

## Commands

If you installed `rustup` with Homebrew, it is keg-only, so put it on `PATH` first:

```bash
export PATH=/opt/homebrew/opt/rustup/bin:$PATH
```

From this folder:

```bash
cargo test                           # unit + multi-device integration tests
cargo clippy --all-targets
cargo fmt --all
cargo build -p raindrop_crypto_ffi   # the library the client's Dart bridge test loads
```

`cargo fmt --all` also reformats the generated `frb_generated.rs`. Leave that file as the codegen wrote it: drop the change to
it before you commit.

After changing `crates/raindrop_crypto_ffi/src/api/`, regenerate the Dart bindings. Run this from `RaindropClient/`, which
holds `flutter_rust_bridge.yaml`:

```bash
flutter_rust_bridge_codegen generate
```

The Flutter app builds the bridge crate by itself through `RaindropClient/native/raindrop_crypto_builder`, a Dart build
hook that uses the toolchain pinned in `crates/raindrop_crypto_ffi/rust-toolchain.toml`. See the client's
[crypto page](../RaindropClient/docs/crypto.md).

## Notes

- **SQLCipher's crypto library** is CommonCrypto on Apple targets and a vendored OpenSSL elsewhere, chosen in
  `crates/raindrop_crypto/Cargo.toml`. rusqlite stays on the same major version as `openmls_sqlite_storage`, so both use
  the one SQLCipher build.
- **Extension point.** `validation::CredentialValidator` decides whether a group member is who they claim to be, and
  `PinnedIdentityValidator` is the default. A plugin cannot supply stricter rules yet, because the seam to inject them
  [is not built](docs/identity-and-trust.md#the-validator-seam).
- **CI** builds and tests every push to `main` and `internal`. A `vYY.M.P` tag, or a `vYY.M.P-beta.N` pre-release tag,
  publishes prebuilt libraries. The client does not use them; it builds from source. See
  [CI & releases](docs/ci-and-releases.md).

## Documentation

The [documentation index](docs/README.md) lists every page by topic. Start with the
[Architecture overview](docs/architecture-overview.md), the [Roadmap](docs/roadmap.md) for what is and is not built, and
[Wire contracts](docs/wire-contracts.md) for the formats the client and server have to agree on.
