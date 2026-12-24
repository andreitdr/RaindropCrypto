# Flutter bridge

`raindrop_crypto_ffi` is the only way anything outside this workspace reaches `raindrop_crypto`. It is a
thin layer: plain data in and out, one error type Dart can switch on, and a mutex so the one session per
server can be shared across the isolate's calls (flutter_rust_bridge runs them on a thread pool). Code:
`crates/raindrop_crypto_ffi/src/api/session.rs` (hand-written) and `src/frb_generated.rs` (generated —
never edit it).

It also carries the [camera effects](video-effects.md), which are not crypto and not a session: one
build hook and one library for both cores. Those have **three** surfaces rather
than one, because frames must not cross this bridge — `api/video.rs` over flutter_rust_bridge for
control, `c_api.rs` as plain C for Apple's capture pipeline, and `jni_api.rs` for Android's. See
[Camera effects → The three surfaces](video-effects.md#the-three-surfaces); the rest of this file is
about the encryption core.

## `CryptoSession`

`#[frb(opaque)] pub struct CryptoSession { inner: Mutex<Session> }` wraps one `raindrop_crypto::Session`.
`open(path, key)` builds it; every other method locks the mutex, calls the matching `Session` method, and
converts the result. A panic while the lock is held does not poison future calls — `session()` recovers
the guard from a `PoisonError` rather than propagating it, since a panic mid-call leaves nothing
half-written that SQLite's own transactions did not already roll back.

The method surface mirrors `Session` one-for-one; see [Architecture overview](architecture-overview.md#how-a-session-is-used)
for what each group does. Two free functions sit outside `CryptoSession` and do not touch the store: `safety_number`
(`#[frb(sync)]`) and `verify_message_attestation(certificate, canonical, signature, with_files)`
([Wire contracts](wire-contracts.md#message-attestation)). Every `CachedMessage` carries the `sender_certificate` to
pass to the latter, `None` when it is not known.

The member profile functions are in `api/identity.rs` (`derive_profile_key`, `seal_profile`, `open_profile`,
plain functions over bytes) and `api/session.rs` (`CryptoSession::remember_profile_key` and `profile_key`,
which read and write the store). See [Root identity](root-identity.md#profiles).

The identity replacement ([Root identity](root-identity.md#replacing-the-identity)) has two parts. In
`api/identity.rs`, plain functions: `recovery_recipient_from_words`, `recovery_authority_lookup_id`,
`new_recovery_authority`, `sign_identity_replacement` (the words, the authority the server holds and
the new identity's fields in; the Ed25519 signature out; `BackupLocked` for words that do not open it)
and `sign_authority_rotation` (the current words, the authority the server holds, the server key, the
account id and the next authority in; the signature out),
with `NewRecovery` gaining `recipient` and a flat `RecoveryAuthority { lookup_id, public_key, sealed_key }`.
In `api/session.rs`, on `CryptoSession`: `stage_identity_from_root_for`, `staged_identity`,
`sign_auth_challenge_staged`, `commit_staged_identity`, `discard_staged_identity` and
`retired_members`.

Device sync ([Device sync](device-sync.md#the-bridge)) is in `api/device_sync.rs`: the encrypted `SyncChannel`
and the plain functions `new_sync_key`, `new_sync_ticket` and `sync_tag`. On `CryptoSession` in
`api/session.rs` are `sync_store_id`, `sync_head`, `sync_received`, `sync_restart`, `sync_offer`, `sync_want`,
`sync_records`, `sync_apply` (flat `SyncOffer` and `SyncApplied` back) and `last_received`. `sync_received` and
`sync_apply` take the peer's 32-byte sync key (`peer_key`) first, and `remember_sent` the exact MLS bytes sent
(`message`) before the payload. The client's
`CryptoEngine` and `SyncedStore` map to them.

The changed-identity decision has two more calls besides `accept_changed_identity`:
`pending_identity_changes()` returns the `PendingIdentityChange` list straight from the encrypted store, so
it is complete after a restart (what [Identity & trust](identity-and-trust.md#pending-changes-survive-a-restart)
describes), and the `IdentityChanged` failure carries the pinned and presented keys, so the client can show
both safety numbers (`safety_number`) and pass the presented key back. `accept_changed_identity` clears the
record of the groups the device left for that key, so the client reads `left_group_ids` before calling it.
The client's `CryptoEngine.pendingIdentityChanges` / `acceptChangedIdentity` map to them.

Forgetting on time has three calls, described in [Local store](local-store.md#forgetting-on-time):
`set_message_expiry(group_id, message_id, expires_at_unix_ms)`, `forget_expired_messages(now_unix_ms)` and
`forget_messages_sent_before(sent_before_unix_ms)`; the last two return how many messages they erased. The
client's `CryptoEngine.setMessageExpiry` / `forgetExpiredMessages` / `forgetMessagesSentBefore` map to them.
`has_messages()` (`CryptoEngine.hasMessages`) says whether the store holds any message, cached or held, so a
device with none can take a shorter "Keep messages" without asking the person.

Two methods drop a group and differ in what survives: `reset_group` keeps the decrypted message cache
(for a group the device will rejoin), `delete_group` clears it too (the channel or this device's membership
is gone). The client's `CryptoEngine.resetGroup` / `deleteGroup` map to them; see
[Groups & messages](groups-and-messages.md#resetting-and-deleting).

Searching has three calls, described in [Local store](local-store.md#the-search-index):
`search_pending(limit)` returns the queued `CachedMessage` list, `index_for_search(entries)` takes the
client's `SearchEntry` values (`group_id`, `message_id`, `text`, `files`, `edit_of`; `text` is `None` for
a message with nothing to find, `edit_of` is set for an edit) and `search(query, channels, limit, offset)`
returns `SearchHit` values (`group_id`, `message_id`, `sender_user_id`, `sent_at_unix_ms`, `snippet`). The
client's `CryptoEngine.searchPending` / `indexForSearch` / `search` map to them.

`api/attachment.rs` holds the [attachment](attachments.md) functions, also free-standing because a
file's key is its own rather than the session's: `encrypt_attachment_file`, `decrypt_attachment_file`,
`encrypt_attachment_bytes`, `decrypt_attachment_bytes` (async, on the bridge's thread pool, since they do
file and crypto work) and `attachment_ciphertext_length` (`sync`). They return the flat
`SealedAttachment { key, ciphertext_sha256, ciphertext_length }` and `SealedAttachmentBytes { sealed,
ciphertext }`.

## Why the bridge types are flat

The generated Dart avoids `freezed`, so there is no `build_runner` step in the client. That means bridge
types cannot be data-carrying enums (`enum Foo { A(x), B(y) }`); instead they are **plain structs with a
`kind` discriminant** and optional fields, and the Dart facade (`MlsCryptoEngine` in the client) turns
them into sealed classes for the rest of the app to match on.

| Type | `kind` field | Payload |
|---|---|---|
| `CryptoFailure` | `CryptoFailureKind` | `message`, and `user_id`, `pinned_key` and `presented_key` when `kind` is `IdentityChanged` |
| `PendingIdentityChange` | — | A plain record, no `kind`: `user_id`, `pinned_key` (optional), `presented_key`, `held_messages`, `held_group_ids`, `left_group_ids` |
| `ProcessedMessage` | `ProcessedKind` | `sender`/`payload` for `Application`, `added`/`removed`/`removed_self` for `Commit`; `epoch` on both |

Keep this shape for new bridge types: a `kind` enum plus fields that are meaningful only for some of its
values, documented per-field like the two above, rather than a Rust enum with data.

## Errors

`CryptoFailure { kind: CryptoFailureKind, message: String, user_id: Option<String>, pinned_key:
Option<Vec<u8>>, presented_key: Option<Vec<u8>> }` is built with `From<CryptoError>`:

| `CryptoError` | `CryptoFailureKind` | `user_id`, `presented_key` | `pinned_key` |
|---|---|---|---|
| `StoreLocked` | `StoreLocked` | — | — |
| `IdentityChanged { user_id, pinned_key, presented_key }` | `IdentityChanged` | set | set unless the device has no pin |
| `BackupLocked` | `BackupLocked` | — | — |
| `Verification(_)` | `Verification` | — | — |
| `NotFound(_)` | `NotFound` | — | — |
| `Malformed(_)` | `Malformed` | — | — |
| `ResyncRequired` | `ResyncRequired` | — | — |
| `Store(_)`, `Io(_)`, `Mls(_)` | `Other` | — | — |

`message` is always `error.to_string()` — for logs, never for the UI to parse (same rule as
`CryptoError` itself). The client's `CryptoEngine` turns this into `CryptoException` with a
`CryptoErrorKind`; see its [crypto doc](../../RaindropClient/docs/crypto.md#the-dart-api).

## Building and regenerating

- **The Rust crate is compiled by the client**, not built standalone for the app: `RaindropClient/native/
  raindrop_crypto_builder` (a Dart build hook, `flutter_rust_bridge_hooks`) compiles
  `raindrop_crypto_ffi` during `flutter build` / `run` / `test`, on every platform the client targets,
  and Flutter bundles the library it reports. The hook needs the toolchain pinned in
  `crates/raindrop_crypto_ffi/rust-toolchain.toml`: run `rustup toolchain install` in that folder. `cargo build -p raindrop_crypto_ffi` in this repo is only
  for running the Dart bridge test directly (see [Testing & building](testing.md)).
- **After changing anything under `src/api/`, regenerate the Dart bindings** from `RaindropClient/`
  (`flutter_rust_bridge.yaml` lives there and points `rust_root` back at this crate):

  ```bash
  flutter_rust_bridge_codegen generate
  ```

- **The version pin.** `flutter_rust_bridge` must be exactly **2.13.0** in three places at once: this
  crate's `Cargo.toml` (`=2.13.0`), `RaindropClient/pubspec.yaml`, and the installed
  `flutter_rust_bridge_codegen`. A mismatch is a build error, not a subtle bug, so keep the three moving
  together.
- `#[flutter_rust_bridge::frb(init)]` on `api::init_app` (called once from Dart) runs
  `setup_default_user_utils()`; nothing in this crate depends on Flutter beyond that.
