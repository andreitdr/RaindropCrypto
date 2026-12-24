# Testing & building

## Toolchain

Homebrew's `rustup` is keg-only and not on the shell's `PATH` by default:

```bash
export PATH=/opt/homebrew/opt/rustup/bin:$PATH
```

This workspace builds with stable. The Flutter app's build hook uses the exact toolchain pinned in
`crates/raindrop_crypto_ffi/rust-toolchain.toml`, which only builds started inside that folder see.

From this folder (`RaindropCrypto/`):

```bash
cargo test                           # unit + multi-device integration tests
cargo clippy --all-targets
cargo fmt --all                      # rustfmt.toml: max_width = 120
cargo build -p raindrop_crypto_ffi   # the library the client's Dart bridge test loads
```

`[profile.dev.package."*"] opt-level = 2` in the workspace `Cargo.toml` is deliberate: crypto code is
slow and hard to profile unoptimised, and the tests exercise real key derivations (Argon2id, MLS), so a
debug build without it would make `cargo test` noticeably slower.

## What `cargo test` covers

**`raindrop_crypto`, unit tests (131)** — one `#[cfg(test)] mod tests` per module:

| Module | Covers |
|---|---|
| `attachment` | Round trips at every segment boundary; the length formula inverts exactly and rejects impossible lengths; fresh key and nonce per file; a flipped byte, a truncation at a segment boundary, reordered segments, a wrong key, version or expected hash are refused; failed file operations leave no output. See [Attachments](attachments.md#tests) |
| `authority` | The words sign and the public half verifies; other words, and what a device keeps (the seed, the recipient) taken for words, open nothing (`BackupLocked`); an authority opens only for its own server, account and public key, and no flipped byte of the blob opens it; the signature covers every field; two servers get unrelated authorities |
| `expiry` | A message is forgotten once its time has come and not before, and recording a time again replaces it; a forgotten message is gone from the search index too; everything sent before a time can be forgotten; deleting a message takes its expiry with it; a store has messages while it holds one, cached or held |
| `session` | A store whose staged key pair is gone (a discard cut short) opens, stages afresh, commits and discards; discard then stage works |
| `identity` | A certificate round-trips and verifies; a tampered one does not; any id but a canonical lower-case UUID is refused, made or received; an identity survives being reconstructed from its secret; safety numbers are symmetric and depend on the keys |
| `profile` | Every device with the root derives the same key for a server, and different servers and the vault key get different ones; a short server key and a key of the wrong length are refused; a sealed profile opens with its key for its owner, and not as another member's, under another key or after any change (`Verification`); the store keeps the latest key and says whether it is new |
| `recovery` | The words round-trip to the same recovery key; words that are not a recovery key (a mistyped word, caught by the BIP-39 checksum) are refused |
| `search` | Every message that enters the cache is queued once, also when released after an identity change; a store from before search queues its cache oldest first; every word matches in any order, ignoring case and accents, newest first; typed text is never FTS syntax; matches are marked; only the channels given are searched, in every generation of their group; file names are found; an edit counts only from the same author in the same channel, also when read before its message; a deleted or edited-away word is not found, indexed yet or not; taking back an edit brings back the earlier text; neither the index nor what left it can be read from the file |
| `sync` (50) | A new device gets everything once; a store from before syncing offers what it had; a store that kept no certificates keeps them from then on, each once; three devices come to hold the same; a step cut short changes nothing; large histories come in bounded steps; a deleted message is not brought back and goes everywhere; leaving a group erases nothing elsewhere and is made good on return; expiry travels; a device that keeps less takes less; a pin made here is never replaced; synced messages do not count as read here and are queued for search; a store made again is read from the start; records nobody offered and damaged bytes are refused; the hash of what a message was decrypted from travels with it, goes when it does, and is refused at any other length, as is its sender's key; a message under a key this device refuses is passed over; one held here is neither asked for nor taken; a copy gives way to a held reading; accepting a key has every peer compared with again, or releases nothing; a restart, an accepted channel or a release in the middle of a step does not lose what was passed over; an offer whose entries are not after where it starts is refused. See [Device sync](device-sync.md#tests) |
| `channel` (10) | Two devices with one root talk and know each other's key, with the listener's clock a day behind, the same or a day ahead; a first message recorded on one day gets no answer two days off, as a stranger's does not; the day is the clock's; large frames arrive whole however the bytes are cut; a stranger gets no answer; bytes that are no handshake are refused early; altered, repeated and reordered messages end the channel; nothing is sent before the handshake is done; the key and the tag change daily, differ between people and from each other, and are the values worked out outside this crate |
| `store` | A wrong key is refused (`StoreLocked`); the file on disk (database and WAL) contains no SQLite header or a known plaintext marker; identity pins refuse a changed key until explicitly replaced, and record verification; messages page newest-first; groups left for a changed identity are recorded per key (a second refusal replaces the first), cleared by that key or by deleting the group, and listed with the pin |

**`raindrop_crypto`, integration tests (49 run, plus three `#[ignore]`d fixture printers; `tests/session.rs`)** — several devices, each with its own
encrypted store on disk, exchanging the bytes a delivery service would carry (no networking):

- Two devices exchange messages
- A message is decrypted once, then served from the cache on a repeat delivery
- State and plaintext survive a restart (closing and reopening the store)
- Every member derives the same exported secret for an epoch, and it rotates
- A device joins by itself from a published group info (external commit), and its `epoch_after` is the epoch it and everyone else is at
- An external join is refused, and leaves no group behind, when a member fails validation (a different pinned identity key), when the group info is for another group, and when the device already holds the group
- A removed device cannot read what follows its removal
- An impostor with a different identity key is refused
- A message from a sender whose identity key no longer matches the pin is `IdentityChanged`, held (not in the cache) and `IdentityChanged` again on a repeat delivery; accepting the key moves it into the cache, and the sender's next message is ordinary
- A held message stays held while the change is not accepted: accepting a different key releases nothing, and it survives a restart
- `IdentityChanged` carries both keys (the pin and the presented key), from a held message and from a refused key package; accepting the key taken from that error releases the held message
- `pending_identity_changes` is empty until a change is met; then it lists the held messages (count, groups, pin, presented key) and, after a refused commit, the group left; it is identical after reopening the store; accepting another key changes none of it, accepting the presented key empties it
- A refused external join is listed as a left group; deleting the group, or accepting the key and joining, clears it
- Deleting a group clears its held messages and its cached messages
- Resetting a group keeps its held messages (still `IdentityChanged`, released by accepting the key), and does nothing for a group that is not held
- A resync (`ResyncRequired` after a discarded own commit) followed by `reset_group` keeps the cached messages, and a rejoin by external commit works over them: repeated message ids are served from the cache without duplicates, and messages flow both ways
- A commit from a member whose identity changed takes the device out of the group (`!has_group`, the `pending_commit.<hex>` record gone, cached messages kept); rejoining is refused until the change is accepted, then succeeds and messages flow again
- A standalone external join proposal is refused, and the next commit does not add its device
- Of two racing commits for the same epoch, only one wins
- An own commit this device discarded (the server kept it but answered with an error) is `ResyncRequired` when echoed, not a silent `OwnMessage`; with a different commit pending, that echo still merges nothing and leaves the epoch as it was, and the pending commit's own echo merges afterwards
- The echo of a pending `add_members` and `remove_members` commit still merges
- Opening a store deletes the identity secret and the unfinished-link secrets older builds kept in it, and leaves the identity working
- The session-challenge signature is plain Ed25519 by the device key
- A staged identity changes nothing until committed: the device is still who it was, also after a restart; staging again for the same account and root returns the same one, another root replaces it, and discarding leaves nothing
- Committing a staged identity keeps the cached messages and pins, leaves every group, and survives a restart; the device then joins by external commit while its old leaf is still in the group, finds that leaf (`retired_members`) and removes it, and a contact sees a changed key
- A fresh device with no record of the old key joins a group still holding a stolen device, by external commit or Welcome, and finds its leaf; what the stolen device says is refused and not held, its key cannot be accepted, and once removed it cannot read what follows
- A commit or key package adding a stolen device is refused, and is not listed as a pending change
- To a contact the old key is a changed key like any other, and a contact's changed key still refuses the new device's join
- A device with a staged identity does not take devices already on it for old ones; a pin left ahead by an interrupted commit is mended on opening
- Pins from the vault never move the person's own
- An id in another spelling (upper case) is refused for user and device, when making an identity and from a forged key package
- An attestation verifies only for its own bytes, context (v1 or v2) and device; an altered certificate and a weak key attest nothing
- A message keeps its sender's certificate after that device leaves the group, a held one until it is released; one stored before certificates were kept takes the member's, while the device is in the group

The ignored `print_auth_fixture`, `print_replacement_fixture` and `print_rotation_fixture` write the vectors the server's tests
verify its sign-in and identity-replacement checks against ([Wire contracts](wire-contracts.md#recovery-authority-and-identity-replacement-signature)).

**`raindrop_crypto`, device sync (30, `tests/device_sync.rs`)** — devices with real MLS groups handing history to one
another: a paired device reads what was sent before it existed; a newer synced message does not make an older
one look read; a long absence made good by sync does not lose the sender; what a device reads itself stands over
its peer's copy; another ciphertext served under a copy's id changes nothing and costs no message; a peer that lies
about some messages costs no other; a device taken out of a channel neither erases nor regains the history until it
is back in; an external join takes history back only once it stands; a commit served as a message is refused; messages
under a contact's changed key stay out, or are held, until this device accepts it, and older ones still come in; a synced message brings its sender's certificate, and a peer cannot pass off
another.

Add new multi-device behaviour here; add single-module logic (a new format, a new validation rule) as a
unit test beside the code it tests.

**`raindrop_crypto_ffi`** is a thin conversion layer over `Session`, exercised by the client's Dart tests. It has
only a few tests of its own, in `c_api.rs` and `api/video.rs`.

**`raindrop_video` (29 in `tests/effects.rs`, four of them only with the segmentation model
present, plus two in `blur.rs`)** — the camera effects, driven over real frames with real stride padding. Full detail in [Camera effects](video-effects.md#tests); what carries them is two test
doubles worth knowing about:

- **A hand-wound clock** whose every *read* advances it by a set step. `Effects::process` reads it once
  at the start of a frame and once at the end, so the step is exactly how long that frame appears to
  have taken — which drives the degradation ladder to any state with no real waiting.
- **Segmenters that answer in known ways.** The default `CentreOvalSegmenter` is itself one: a real,
  deterministic segmenter that finds a circle in the middle of the frame. Every assertion is therefore
  about the pixel work, and a regression shows up as a wrong picture rather than as a worse mask.

The groups: the frame boundary (stride padding untouched, odd dimensions, refusals), blur (background
variance drops, foreground variance does not), replacement, the mask (centring, soft edges,
convergence), the ladder (each step in order; one slow frame triggers nothing), colour round-tripping,
and determinism.

## Testing from the client

The client (Flutter) has its own tests that exercise this crate through the bridge; see its
[crypto doc](../../RaindropClient/docs/crypto.md#tests) for the current list. In outline:

- A Dart test runs the facade against the **real built library** — build it first with `cargo build -p
  raindrop_crypto_ffi` here; without it, the test skips itself rather than failing.
  It checks, among other things, that `CryptoFailure` carries the pinned and presented keys across the
  bridge, and that a refused join shows up in `pendingIdentityChanges` and is cleared by accepting the
  presented key. The generated Dart must be regenerated first or this test cannot compile.
- An integration test runs the real Rust core against a **real RaindropServer**, covering the parts that
  need a server: signing the first device in, session binding (including a signature from the wrong
  key), an impostor certificate, revocation ending a session, and the unbound-session restriction. It skips
  itself unless `RAINDROP_TEST_SERVER=host:port` names a server with a fresh database.

## Regenerating the Dart bindings

Covered in full in [Flutter bridge](flutter-bridge.md#building-and-regenerating). In short: after
touching `crates/raindrop_crypto_ffi/src/api/`, run `flutter_rust_bridge_codegen generate` from
`RaindropClient/`, and keep `flutter_rust_bridge` at exactly 2.13.0 in this crate, the client's
`pubspec.yaml`, and the installed codegen.
