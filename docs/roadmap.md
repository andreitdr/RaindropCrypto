# Roadmap

What RaindropCrypto does today, what it does not do yet, and what it will not do.

The server and the client keep their own lists: the [server's](../../RaindropServer/docs/roadmap.md) and the
[client's](../../RaindropClient/docs/roadmap.md). Nothing here is visible to a user until the client drives it and the
server carries it.

When something here ships, move it from *Not implemented yet* into *Implemented* in the same change, and update the doc
it points at.

## Contents

- [Implemented](#implemented)
  - [Identity and trust](#identity-and-trust)
  - [Groups and messages](#groups-and-messages)
  - [On the device](#on-the-device)
  - [Camera effects](#camera-effects)
  - [The workspace](#the-workspace)
- [Not implemented yet](#not-implemented-yet)
  - [The core](#the-core)
  - [Device sync limits](#device-sync-limits)
  - [Packaging and bindings](#packaging-and-bindings)
- [Deliberately not planned](#deliberately-not-planned)

## Implemented

Everything below is in use end to end today. The client drives each channel's group through the server's delivery
service, so encrypted text messages, files and calls reach users; see its
[crypto doc](../../RaindropClient/docs/crypto.md).

### Identity and trust

| Area | What works | Doc |
|---|---|---|
| Identity | Ed25519 user identity keys, device certificates signed by them, `safety_number` (60 digits) | [Identity & trust](identity-and-trust.md) |
| Trust | `PinnedIdentityValidator` verifies every credential in every group and pins it on first use. `IdentityChanged` is surfaced as a user decision, with `accept_changed_identity` / `mark_verified` | [Identity & trust](identity-and-trust.md) |
| Session binding | `sign_session_challenge`, which ties a server session to a device key | [Identity & trust](identity-and-trust.md) |
| Root identity | `RootSecret` and the per-server account derived from it (`create_identity_from_root`), and the `sign_auth_challenge` sign-in signature | [Root identity](root-identity.md) |
| Recovery | `RecoveryKey` (24 BIP-39 words) and `RecoverySeed` (lookup id, sealed root) | [Root identity](root-identity.md) |
| Vault and app PIN | The vault sealed per server, pin export and import, the Argon2id app PIN lock | [Root identity](root-identity.md#the-vault) |
| Pairing | `pairing`: offer, commitment, sealed approval | [Root identity](root-identity.md) |
| Recovery authority | `authority.rs`: the words' X25519 recipient, a random Ed25519 authority per server sealed to it as an `RDRA` blob, its lookup id, and the replacement and rotation signatures | [Root identity](root-identity.md#replacing-the-identity) |
| Replacing the identity | The staged identity (`stage_identity_from_root_for`, `commit_staged_identity`, `discard_staged_identity`). The person's old devices are let pass when joining a group, and are then to be removed (`retired_members`) | [Root identity](root-identity.md#replacing-the-identity) |
| Profiles | A member's picture and about line, sealed on the device as an `RDPF` blob under a key derived from the root secret and the server's key (`RootSecret::profile_key`, `seal_profile`, `open_profile`). Other members' keys are kept in the store (`remember_profile_key`, `profile_key`) | [Root identity](root-identity.md#profiles) |

The server and the client both use the root identity and its replacement. Profiles are the client's.

### Groups and messages

| Area | What works | Doc |
|---|---|---|
| Groups | `create_group`, `add_members`, `remove_members`, `self_update`, `join_from_welcome`, `join_by_external_commit`, `group_info`, `members`, `epoch`, `reset_group`, `delete_group`, and for commit races `merge_pending_commit` / `discard_pending_commit` | [Groups & messages](groups-and-messages.md) |
| Key packages | `generate_key_packages`, one-time and last-resort, `MLSMessage`-wrapped as the server requires | [Groups & messages](groups-and-messages.md) |
| Messages | `encrypt`, `process`, `receive_message`, `remember_sent`, and the decrypted message cache that keeps history readable after the epoch's keys are gone | [Groups & messages](groups-and-messages.md), [Local store](local-store.md) |
| Attestations | `sign_message_attestation` (v1), `sign_message_attestation_v2` for a message carrying files, and `verify_message_attestation` for readers, with each sender's certificate kept beside the message | [Wire contracts](wire-contracts.md#message-attestation) |
| Call keys | `export_secret`, which the client turns into SFrame media keys for a voice channel's call | [Groups & messages](groups-and-messages.md) |
| Files | The chunked `raindrop/attachment/v1` format, per-file keys, file-to-file and in-memory paths, and `ciphertext_length` as the exact contract the server enforces sizes with | [Attachments](attachments.md) |

When to rotate keys with `self_update` is the client's choice: after 7 days or 500 sent messages, at most daily.

### On the device

| Area | What works | Doc |
|---|---|---|
| Session | One `Session` per server profile on a device, over a SQLCipher store with a caller-held 32-byte key. One identity per store, enforced | [Architecture](architecture-overview.md) |
| Local store | SQLCipher (CommonCrypto on Apple targets, vendored OpenSSL elsewhere), holding keys, pins, OpenMLS state and the message cache | [Local store](local-store.md) |
| Forgetting on time | Messages erased when they disappear or when they are old: `set_message_expiry`, `forget_expired`, `forget_sent_before` | [Local store](local-store.md#forgetting-on-time) |
| Search | An index in the local store (FTS5, secure-delete), made from the message cache. A trigger queues every cached message, the client reads and indexes them, and what is deleted or edited away is not found. `search_pending`, `index_for_search`, `search` | [Local store](local-store.md#the-search-index) |
| Device sync | A person's paired devices keep their message caches, pins and profile keys the same. In use by the client, on the local network only | [Device sync](device-sync.md) |

Device sync is made of a log in the store, a comparison in four steps (offer, want, records, apply, as `RDSO`, `RDSW`
and `RDSR`), tombstones for messages deleted on the server, `last_received`, and the Noise channel (`channel.rs`) the
devices talk over.

### Camera effects

| Area | What works | Doc |
|---|---|---|
| The effects | The I420 frame boundary (stride-safe), background blur and replacement, mask stretching and temporal smoothing, the two-clock pipeline and the degradation ladder | [Camera effects](video-effects.md) |
| Segmentation | MediaPipe's Selfie Segmentation run by `tract`. The model is committed, with `models/convert.py` to rebuild and re-verify it | [Camera effects](video-effects.md#segmentation) |
| Reaching them | Three surfaces: flutter_rust_bridge for control, one `extern "C"` function Apple's capture pipeline calls by address, and a JNI entry point for Android, which cannot be handed one | [Camera effects](video-effects.md#the-three-surfaces) |

The client offers them on macOS, iOS and Android.

### The workspace

| Area | What works | Doc |
|---|---|---|
| Flutter bridge | `raindrop_crypto_ffi` over flutter_rust_bridge 2.13.0, flat bridge types with a `kind` enum (no `freezed`, no `build_runner`), `CryptoFailureKind` error mapping | [Flutter bridge](flutter-bridge.md) |
| Tests | Unit tests plus multi-device integration scenarios: adds, external joins, removals, commit races, restarts, an impostor refused | [Testing & building](testing.md) |
| CI | Build and test on every push to `main` and `internal`; release libraries packaged on a release or beta tag | [CI & releases](ci-and-releases.md) |

## Not implemented yet

### The core

- **Injecting a `CredentialValidator` into a `Session`.** The trait is the seam, but `Session::validator` builds
  `PinnedIdentityValidator` itself, so a plugin cannot supply stricter rules yet.
  [Identity & trust](identity-and-trust.md#the-validator-seam)
- **A second ciphersuite.** `CIPHERSUITE` is one constant (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`). A
  post-quantum or alternative suite would be a group parameter, with every group's suite recorded and negotiated.
- **Message franking / deniability work beyond the attestation.** The attestation lets a reporter prove what an author
  wrote, and nothing limits that to the reporter's own view.
- **A size cap on the message cache.** Messages are forgotten on time (messages that disappear, and the client's "keep
  messages for" setting, [Local store](local-store.md#forgetting-on-time)), but nothing limits the cache's size or
  re-encrypts it.
- **Streaming decryption of a message body.** Messages are whole `Vec<u8>` buffers. Only files are streamed chunk by
  chunk.

### Device sync limits

- It carries no files. A message carries each file's key, and the server still has the file.
- Nothing proves synced history again with MLS once its keys are gone.

The client records what was and was not tried on real hardware
([its roadmap](../../RaindropClient/docs/roadmap.md)).

### Packaging and bindings

- **A C or C# binding to the encryption core.** Its only binding is the Flutter one. The server needs none, by design:
  it parses certificates and MLS framing itself, from the formats in [Wire contracts](wire-contracts.md).
- **Published crates.** All three crates are `publish = false` and versioned `0.1.0`. Releases ship built libraries, not
  a registry package. [CI & releases](ci-and-releases.md)
- **Windows and Android release artefacts.** `release.yml` packages Linux and macOS libraries only. The client builds
  the crate itself for every platform it targets, so nothing depends on these.

## Deliberately not planned

- **Networking.** The core produces and consumes bytes, and the caller delivers them, including the bytes two of a
  person's devices exchange. This keeps the server unable to hold a key and the client free to choose its transport.
- **Holding the store key.** The client keeps the 32-byte database key in the platform keystore and passes it in. The
  core never chooses, derives or stores it.
- **Knowing a message's format.** A payload is opaque bytes; the client owns
  [its structure](../../RaindropClient/docs/messages-chat.md).
