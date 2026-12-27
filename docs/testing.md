# Testing & building

The toolchain, the commands, and what each group of tests covers.

## Contents

- [Building](#building)
  - [Toolchain](#toolchain)
  - [Commands](#commands)
- [Unit tests of `raindrop_crypto`](#unit-tests-of-raindrop_crypto)
- [Multi-device tests](#multi-device-tests)
  - [Messages and group state](#messages-and-group-state)
  - [Joining and leaving](#joining-and-leaving)
  - [Changed identities](#changed-identities)
  - [Commits](#commits)
  - [Identity, sign-in and pins](#identity-sign-in-and-pins)
  - [Replacing the identity](#replacing-the-identity)
  - [Attestations](#attestations)
  - [Fixtures for the server](#fixtures-for-the-server)
- [Device sync tests](#device-sync-tests)
- [Bridge and camera-effects tests](#bridge-and-camera-effects-tests)
- [Testing from the client](#testing-from-the-client)

## Building

### Toolchain

If you installed `rustup` with Homebrew, it is keg-only and not on the shell's `PATH` by default:

```bash
export PATH=/opt/homebrew/opt/rustup/bin:$PATH
```

This workspace builds with stable. The Flutter app's build hook uses the exact toolchain pinned in
`crates/raindrop_crypto_ffi/rust-toolchain.toml`, which only builds started inside that folder see.

### Commands

From this folder (`RaindropCrypto/`):

```bash
cargo test                           # unit + multi-device integration tests
cargo clippy --all-targets
cargo fmt --all                      # rustfmt.toml: max_width = 120
cargo build -p raindrop_crypto_ffi   # the library the client's Dart bridge test loads
```

`cargo fmt --all` also reorders three `use` groups in the generated `frb_generated.rs`. Drop that one change
before committing: the file stays as the codegen wrote it, so `cargo fmt --all --check` always reports it.

`[profile.dev.package."*"] opt-level = 2` in the workspace `Cargo.toml` is deliberate. Crypto code is slow and hard to
profile unoptimised, and the tests run real key derivations (Argon2id, MLS), so without it `cargo test` would be
noticeably slower.

After touching `crates/raindrop_crypto_ffi/src/api/`, run `flutter_rust_bridge_codegen generate` from
`RaindropClient/`. That, and the 2.13.0 version pin, are in
[Flutter bridge](flutter-bridge.md#building-and-regenerating).

## Unit tests of `raindrop_crypto`

There are 131, in one `#[cfg(test)] mod tests` per module. Add single-module logic, such as a new format or a new
validation rule, as a unit test beside the code it tests.

**`attachment`** ([Attachments](attachments.md#tests))

- Round trips at every segment boundary; a fresh key and nonce per file.
- The length formula inverts exactly and rejects impossible lengths.
- Refused: a flipped byte, a truncation at a segment boundary, reordered segments, and a wrong key, version or expected
  hash. Failed file operations leave no output.

**`authority`**

- The words sign and the public half verifies, for a replacement and for a rotation to new words.
- Other words open nothing (`BackupLocked`), and neither does what a device keeps (the seed, the recipient) taken for
  words.
- An authority opens only for its own server, account and public key, and no flipped byte of the blob opens it. Two
  servers get unrelated authorities.
- Each signature covers every field, and a rotation signature is no replacement signature.

**`channel`** (10; [Device sync](device-sync.md#tests))

- Two devices with one root talk and know each other's key, with the listener's clock a day behind, the same or a day
  ahead.
- A first message recorded on one day gets no answer two days off, and a stranger's gets none at all. The day is the
  clock's.
- Large frames arrive whole however the bytes are cut. Bytes that are no handshake are refused early. Altered, repeated
  and reordered messages end the channel, and nothing is sent before the handshake is done.
- The key and the tag change daily, differ between people and from each other, and are the values worked out outside
  this crate.

**`expiry`**

- A message is forgotten once its time has come and not before, and recording a time again replaces it. A forgotten
  message is gone from the search index too.
- Everything sent before a time can be forgotten.
- Deleting a message takes its expiry with it.
- A store has messages while it holds one, cached or held.

**`identity`**

- A certificate round-trips and verifies; a tampered one does not. An over-long field is `Malformed`, not a panic.
- Any id but a canonical lower-case UUID is refused, made or received.
- An identity survives being reconstructed from its secret.
- Safety numbers are symmetric and depend on the keys.

**`pairing`**

- An offer round-trips, and an over-long name or platform in one is `Malformed`, not a panic.
- Only the offering device opens the approval.
- A swapped offer is refused before anything is sealed, a relay that seals a payload of its own is refused, and a code
  secret of the wrong length is `Malformed`.

**`profile`**

- Every device with the root derives the same key for a server. Different servers get different ones, and none is the
  vault key.
- A short server key and a key of the wrong length are refused.
- A sealed profile opens with its key for its owner, and not as another member's, under another key or after any change
  (`Verification`).
- The store keeps the latest key and says whether it is new.

**`recovery`**

- The words round-trip to the same recovery key.
- Words that are not a recovery key are refused, such as a mistyped word, which the BIP-39 checksum catches.

**`root`**

- An account is the same on every device and different on every server. Its derived user id is a version-4 UUID, and a
  missing server key is refused.
- The vault opens only with its root, on its server.
- The recovery words bring the root back, and lookup ids do not link servers.
- A PIN lock round-trips and resists tampering, and a cost out of range is refused before hashing.

**`search`**

- Every message that enters the cache is queued once, also when it is released after an identity change. A store from
  before search queues its cache oldest first.
- Every word matches in any order, ignoring case and accents, newest first. Typed text is never FTS syntax, matches are
  marked, and file names are found.
- Only the channels given are searched, in every generation of their group.
- An edit counts only from the same author in the same channel, also when read before its message. Taking back an edit
  brings back the earlier text.
- A deleted or edited-away word is not found, indexed yet or not. Neither the index nor what left it can be read from
  the file.

**`session`**

- A store whose staged key pair is gone (a discard cut short) opens, stages afresh, commits and discards. Discard then
  stage works.
- A sent message is recorded with the hash of the exact bytes sent and the person's own key.

**`store`**

- A wrong key is refused (`StoreLocked`). The file on disk (database and WAL) contains neither an SQLite header nor a
  known plaintext marker.
- Identity pins refuse a changed key until explicitly replaced, and record verification.
- Messages page newest-first.
- Groups left for a changed identity are recorded per key (a second refusal replaces the first), cleared by that key or
  by deleting the group, and listed with the pin.

**`sync`** (50; [Device sync](device-sync.md#tests))

- *Taking over a history.* A new device gets everything once, and three devices come to hold the same. A store from
  before syncing offers what it had, and a store made again is read from the start. Large histories come in bounded
  steps, and a step cut short changes nothing.
- *Deletion and expiry.* A deleted message is not brought back and goes everywhere. Leaving a group erases nothing
  elsewhere and is made good on return. Expiry travels, and a device that keeps less takes less.
- *What is kept with a message.* The hash of what a message was decrypted from travels with it, goes when it does, and
  is refused at any other length, as is its sender's key. A store that kept no certificates keeps them from then on,
  each once.
- *Pins and changed keys.* A pin made here is never replaced. A message under a key this device refuses is passed over,
  and one held here is neither asked for nor taken. A copy gives way to a held reading. Accepting a key has every peer
  compared with again, or releases nothing.
- *Local effects.* Synced messages do not count as read here, and are queued for search.
- *Bad input and interruptions.* Records nobody offered, damaged bytes, and an offer whose entries are not after where
  it starts are refused. A restart, an accepted channel or a release in the middle of a step does not lose what was
  passed over.

## Multi-device tests

`tests/session.rs` has 49 tests that run, plus three `#[ignore]`d fixture printers. They drive several devices, each
with its own encrypted store on disk, exchanging the bytes a delivery service would carry, with no networking. Add new
multi-device behaviour here.

### Messages and group state

- Two devices exchange messages.
- A message is decrypted once, then served from the cache on a repeat delivery.
- State and plaintext survive a restart (closing and reopening the store).
- Every member derives the same exported secret for an epoch, and it rotates.
- Deleting a group clears its held messages and its cached messages.
- Resetting a group keeps its held messages (still `IdentityChanged`, released by accepting the key), and does nothing
  for a group that is not held.

### Joining and leaving

- A device joins by itself from a published group info (external commit), and its `epoch_after` is the epoch it and
  everyone else is at.
- An external join is refused, and leaves no group behind, when a member fails validation (a different pinned identity
  key), when the group info is for another group, and when the device already holds the group.
- A removed device cannot read what follows its removal.
- A standalone external join proposal is refused, and the next commit does not add its device.

### Changed identities

- An impostor with a different identity key is refused.
- A message from a sender whose identity key no longer matches the pin is `IdentityChanged` and held, not cached, and
  is `IdentityChanged` again on a repeat delivery. Accepting the key moves it into the cache, and the sender's next
  message is ordinary.
- A held message stays held while the change is not accepted. Accepting a different key releases nothing, and it
  survives a restart.
- `IdentityChanged` carries both keys (the pin and the presented key), from a held message and from a refused key
  package. Accepting the key taken from that error releases the held message.
- `pending_identity_changes` is empty until a change is met. Then it lists the held messages (count, groups, pin,
  presented key) and, after a refused commit, the group left. It is identical after reopening the store. Accepting
  another key changes none of it; accepting the presented key empties it.
- A refused external join is listed as a left group. Deleting the group, or accepting the key and joining, clears it.
- A commit from a member whose identity changed takes the device out of the group: `!has_group`, the
  `pending_commit.<hex>` record gone, cached messages kept. Rejoining is refused until the change is accepted, then
  succeeds, and messages flow again.

### Commits

- Of two racing commits for the same epoch, only one wins.
- A winning commit replaces a pending one whose fate was unknown, and the group goes on.
- An own commit this device discarded (the server kept it but answered with an error) is `ResyncRequired` when echoed,
  not a silent `OwnMessage`. With a different commit pending, that echo still merges nothing and leaves the epoch as it
  was, and the pending commit's own echo merges afterwards.
- The echo of a pending `add_members` and `remove_members` commit still merges.
- A resync (`ResyncRequired` after a discarded own commit) followed by `reset_group` keeps the cached messages, and a
  rejoin by external commit works over them: repeated message ids are served from the cache without duplicates, and
  messages flow both ways.

### Identity, sign-in and pins

- Two devices with the same root are the same user, with device keys of their own, and can talk.
- A reclaimed account keeps its id and has the root's identity key.
- The session-challenge signature is plain Ed25519 by the device key.
- A sign-in signature is good only for its server and its nonce.
- Pins from the vault add trust but never replace a key, and never move the person's own.
- An id in another spelling (upper case) is refused for user and device, when making an identity and from a forged key
  package.
- Opening a store deletes the identity secret and the unfinished-link secrets older builds kept in it, and leaves the
  identity working.

### Replacing the identity

- A staged identity changes nothing until it is committed: the device is still who it was, also after a restart. Staging
  again for the same account and root returns the same one, another root replaces it, and discarding leaves nothing.
- Committing a staged identity keeps the cached messages and pins, leaves every group, and survives a restart. The
  device then joins by external commit while its old leaf is still in the group, finds that leaf (`retired_members`) and
  removes it, and a contact sees a changed key.
- A fresh device with no record of the old key joins a group still holding a stolen device, by external commit or
  Welcome, and finds its leaf. What the stolen device says is refused and not held, its key cannot be accepted, and once
  removed it cannot read what follows.
- A commit or key package adding a stolen device is refused, and is not listed as a pending change.
- To a contact the old key is a changed key like any other, and a contact's changed key still refuses the new device's
  join.
- A device with a staged identity does not take devices already on it for old ones. A pin left ahead by an interrupted
  commit is mended on opening.

### Attestations

- An attestation verifies only for its own bytes, context (v1 or v2) and device. An altered certificate and a weak key
  attest nothing.
- A message keeps its sender's certificate after that device leaves the group, and a held one until it is released. One
  stored before certificates were kept takes the member's, while the device is in the group.

### Fixtures for the server

The ignored `print_auth_fixture`, `print_replacement_fixture` and `print_rotation_fixture` print the vectors the
server's tests verify its sign-in and identity-replacement checks against
([Wire contracts](wire-contracts.md#recovery-authority-and-identity-replacement-signature)).

## Device sync tests

`tests/device_sync.rs` has 30, where devices with real MLS groups hand history to one another. The full list is in
[Device sync](device-sync.md#tests). Among them:

- A paired device reads what was sent before it existed.
- A newer synced message does not make an older one look read, and a long absence made good by sync does not lose the
  sender.
- What a device reads itself stands over its peer's copy. Another ciphertext served under a copy's id changes nothing
  and costs no message.
- A peer that lies about some messages costs no other.
- A device taken out of a channel neither erases nor regains the history until it is back in. An external join takes
  history back only once it stands.
- A commit served as a message is refused.
- Messages under a contact's changed key stay out, or are held, until this device accepts it, and older ones still come
  in.
- A synced message brings its sender's certificate, and a peer cannot pass off another.

## Bridge and camera-effects tests

`raindrop_crypto_ffi` is a thin conversion layer over `Session`, exercised by the client's Dart tests. It has five
tests of its own, two in `c_api.rs` and three in `api/video.rs`, about what a panic or a poisoned lock does to camera
frames.

`raindrop_video` has 29 tests in `tests/effects.rs`, four of them only with the segmentation model present, plus two in
`blur.rs`. They drive the effects over real frames with real stride padding. What they cover, and the hand-wound clock
and known segmenters that carry them, is in [Camera effects](video-effects.md#tests).

## Testing from the client

The client has its own tests that exercise this crate through the bridge. Its
[crypto doc](../../RaindropClient/docs/crypto.md#tests) has the current list. In outline:

- **A Dart test runs the facade against the real built library.** Build it first with
  `cargo build -p raindrop_crypto_ffi` here; without it, the test skips itself. It checks, among other things, that
  `CryptoFailure` carries the pinned and presented keys across the bridge, and that a refused join shows up in
  `pendingIdentityChanges` and is cleared by accepting the presented key. After a change to the bridge, regenerate the
  Dart bindings first or this test cannot compile.
- **Integration tests run the real Rust core against a real RaindropServer.** They cover the parts that need a server:
  signing the first device in, session binding (including a signature from the wrong key), an impostor certificate,
  revocation ending a session, the unbound-session restriction, delivery, encrypted messages and more. They skip
  themselves unless `RAINDROP_TEST_SERVER=host:port` names a server and the library is built. Some need a server with a
  fresh database.
