# Architecture overview

RaindropCrypto is a Cargo workspace (`Cargo.toml`, `resolver = "3"`, edition 2024) of two crates. It
sits beside the Flutter client and the .NET server as its own top-level folder, and is not part of
either tree.

```
RaindropCrypto/
  Cargo.toml              workspace; release profile is LTO + one codegen unit
  rustfmt.toml            max_width = 120
  crates/
    raindrop_crypto/      the core (plain Rust, no Flutter)
      src/                session, identity, validation, recovery, root, authority, profile, pairing, store, sync, channel, provider, error, random
      tests/              session.rs (multi-device), device_sync.rs (history between a person's devices)
    raindrop_crypto_ffi/  the flutter_rust_bridge layer
      src/api/            hand-written: what Dart can call
      src/frb_generated.rs  generated, never edited
  docs/                   this wiki
```

## What the core does, and does not do

| It does | It does not |
|---|---|
| Make and check identity keys, device certificates and safety numbers | Talk to a server, or to another device. It never opens a socket; the caller carries the bytes, even the ones two of a person's devices exchange ([Device sync](device-sync.md)) |
| Run MLS groups: create, add, remove, rekey, join, merge commits | Decide *when* a commit is accepted. The delivery service orders commits; the caller reports the outcome |
| Encrypt and decrypt group messages, and keep the plaintext | Encode what is inside a message. The payload is opaque bytes; the client owns its format |
| Seal and open the root, the vault, the pairing approval and the recovery authority | Store them. The server holds the sealed blobs and cannot open them |
| Keep every private key in an encrypted local database | Choose or hold the database key. The client keeps the 32-byte key in the platform keystore |

The client is the only caller of the code. What it needs from the server is described in the server's
[E2EE doc](../../RaindropServer/docs/e2ee.md); the Dart side is in the client's
[crypto doc](../../RaindropClient/docs/crypto.md).

## Modules (`raindrop_crypto/src/`)

| Module | Holds |
|---|---|
| `lib.rs` | Re-exports `Session`, `DeviceIdentity`, `GroupMember`, `Incoming`, `PendingCommit`, `CIPHERSUITE`, `CryptoError`, `Result` |
| `session.rs` | `Session`, the entry point. See [Groups & messages](groups-and-messages.md) and [Identity & trust](identity-and-trust.md) |
| `identity.rs` | `UserIdentity`, `DeviceCertificate`, `safety_number`. See [Identity & trust](identity-and-trust.md) |
| `validation.rs` | `CredentialValidator`, `PinnedIdentityValidator`, `certificate_of` |
| `recovery.rs` | `RecoveryKey`, the 24 BIP-39 words. See [Root identity, vault & pairing](root-identity.md) |
| `authority.rs` | The recovery authority: `RecoveryRecipient`, `RecoveryAuthority`, `Replacement`, `Rotation` and `RecoveryKey::sign_replacement` / `sign_rotation`. See [Root identity](root-identity.md#replacing-the-identity) |
| `profile.rs` | `RootSecret::profile_key`, `seal_profile`, `open_profile`, and the `Store` methods `remember_profile_key` and `profile_key`. See [Root identity](root-identity.md#profiles) |
| `store.rs` | `Store`, `PinnedIdentity`, `CachedMessage`, `open_connection`. See [Local store](local-store.md) |
| `search.rs` | The search index over the message cache: `SearchEntry`, `SearchHit`, and the `Store` methods `search_pending`, `index_for_search`, `search`. See [Local store](local-store.md#the-search-index) |
| `expiry.rs` | Forgetting on time: `Store::set_message_expiry`, `forget_expired`, `forget_sent_before`, `has_messages`. See [Local store](local-store.md#forgetting-on-time) |
| `sync.rs` | Keeping the caches of one person's devices the same: `SyncOffer`, `SyncApplied`, `SyncLimits`, the `Store::sync_*` methods and `last_received`. See [Device sync](device-sync.md) |
| `channel.rs` | `Channel`, the Noise connection two of those devices talk over, and the keys, tag and ticket it uses. See [Device sync](device-sync.md#the-encrypted-connection-channelrs) |
| `provider.rs` | `RaindropProvider`, the OpenMLS provider, and `JsonCodec` for its stored values |
| `error.rs` | `CryptoError` and the crate's `Result` |
| `random.rs` | `bytes::<N>()`, the one place keys come from (the OS CSPRNG), crate-private |

## How a `Session` is used

A `Session` is one device's state on one server. The client opens one per signed-in server, with the
path of that server's store and its 32-byte key:

```rust
let mut session = Session::open(path, &key)?;      // creates the store on first use
session.create_identity(user_id, device_id)?;      // the identity comes from the root secret
let welcome = ...;                                  // bytes the delivery service handed over
session.join_from_welcome(&welcome)?;
let ciphertext = session.encrypt(&group_id, b"hello")?;
```

`Session` methods fall into the same groups the docs do:

| Group | Methods |
|---|---|
| Identity | `create_identity`, `device`, and for replacing it `stage_identity_from_root_for`, `staged_identity`, `sign_auth_challenge_staged`, `commit_staged_identity`, `discard_staged_identity`, `retired_members` |
| Session binding | `sign_session_challenge` |
| Message attestations | `sign_message_attestation` (v1), `sign_message_attestation_v2` (a message carrying files), `sender_certificates`; the free function `verify_message_attestation` |
| Key packages | `generate_key_packages` |
| Groups | `create_group`, `has_group`, `epoch`, `members`, `group_info`, `add_members`, `remove_members`, `self_update`, `join_by_external_commit`, `join_from_welcome`, `merge_pending_commit`, `discard_pending_commit`, `reset_group`, `delete_group` |
| Messages | `encrypt`, `process`, `receive_message`, `remember_sent`, `export_secret` |
| Trust decisions | `accept_changed_identity`, `pending_identity_changes` |
| Files (module `attachment`, not on `Session`) | `encrypt_file`, `decrypt_file`, `encrypt_bytes`, `decrypt_bytes`, `ciphertext_length` — see [Attachments](attachments.md) |

A few things hold across all of them:

- **Only one identity per store.** `create_identity` refuses a store that already holds a device identity.
- **Bytes in, bytes out.** Anything that leaves the device (`PendingCommit`, a welcome, a group info, a
  key package, an offer) is `Vec<u8>` for the caller to deliver. Anything that arrives is a slice.
- **Everything that arrives is validated** before it changes state. Certificates are checked for every
  device a call meets; see [Identity & trust](identity-and-trust.md).
- **Secrets are zeroized** (`Zeroizing`, `ZeroizeOnDrop`) wherever they are held in memory.

## Errors

`CryptoError` (`error.rs`) is deliberately coarse; callers branch on the kind, and the detail is for
logs only.

| Variant | Meaning |
|---|---|
| `StoreLocked` | The database could not be opened with that key, or the file is not a Raindrop store |
| `Store(String)` | Any other local database failure |
| `Malformed(String)` | Input from the network or the user was not well formed |
| `Verification(String)` | A signature, certificate or credential did not verify |
| `IdentityChanged { user_id, pinned_key, presented_key }` | A user's identity key differs from the pinned one; both keys are carried. A trust decision for the user; never resolved silently |
| `BackupLocked` | Wrong recovery words or PIN, or a damaged sealed root, vault or PIN lock |
| `NotFound(String)` | No group, key or identity with that name exists locally |
| `ResyncRequired` | `process` was given a commit claiming to be this device's own that is not the one it holds as pending (discarded after the server took it, or forged). `reset_group` (keeps the cached messages) and rejoin; see [Groups & messages](groups-and-messages.md#commits-and-epochs) |
| `Mls(String)` | An OpenMLS operation failed (the OpenMLS error type is wrapped as text) |

The bridge maps these onto `CryptoFailureKind`; see [Flutter bridge](flutter-bridge.md#errors).

## Extension points

The core is meant to be opened to third-party plugins along with the rest of Raindrop, so the places
where behaviour may vary are types rather than branches:

- **`CredentialValidator`** (`validation.rs`) is the trait deciding whether a group member is who they
  claim to be. `PinnedIdentityValidator` is the default. It is not yet injectable into a `Session`; see
  [Identity & trust](identity-and-trust.md#the-validator-seam).
- **`RaindropProvider`** is a separate type behind `Session`, so the crypto primitives or MLS storage
  can change without touching the group logic.
- **`CIPHERSUITE`** is a single constant, so a post-quantum suite can be introduced as a new group
  parameter later.
