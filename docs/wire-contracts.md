# Wire contracts

Formats this crate defines that the [client](../../RaindropClient/docs/crypto.md) and
[server](../../RaindropServer/docs/e2ee.md) also read or produce. There is no other implementation to
check compatibility against, so a change here has to be made in all three places in the same change —
this crate, the C# that parses or validates it, and any Dart that assumes its shape.

**How they travel.** Client and server talk gRPC, in messages defined by
[RaindropProto](../../RaindropProto/README.md). Every format below rides inside those messages as an
opaque protobuf `bytes` field, exactly as this crate produced it; nothing is re-encoded on the way, so
the transport has no say in any of these layouts. The plaintext *inside* an encrypted message (text,
file keys and names) is the client's `MessagePayload`, protobuf as well (RaindropProto's
`payload.proto`); this crate encrypts it without reading it.

## Device certificate

Defined in `identity.rs` (`DeviceCertificate::to_bytes` / `from_bytes` / `signed_bytes`); parsed on the
server by `RaindropServer/E2ee/DeviceCertificate.cs`, whose doc comment mirrors this layout. Full detail:
[Identity & trust](identity-and-trust.md#devicecertificate).

```text
version: u8 = 1 | user_id | device_id | device_signature_key | user_identity_key
| created_at_unix: i64 (be) | signature
```

Every non-fixed field is length-prefixed: `u16` big-endian length, then that many bytes. A field longer than
65,535 bytes cannot be encoded: `to_bytes` (and `Offer::to_bytes` for pairing) returns `Malformed` rather than truncating the length. `user_id` and
`device_id` are UTF-8 text: UUIDs in canonical form only (36 characters, lower-case hex, hyphens at 8, 13,
18 and 23). `certify_device` makes and `verify` accepts no other spelling, since identity keys are pinned by
the exact text. That text is what is signed, never a re-formatted `Guid`. `signature` is Ed25519 by `user_identity_key` over everything up to
`created_at_unix`, prefixed with the context string `"raindrop/device-certificate/v1\n"` and the version
byte. The server's `DeviceCertificate.Parse` enforces the same length prefixes and the same 1024-byte
ceiling as an obviously-malformed-input guard, and checks the two key fields are 32 bytes (Ed25519).

**If this changes:** update `identity.rs`, `RaindropServer/E2ee/DeviceCertificate.cs`, and the doc
comments in both.

## Session-binding signature

Context string `"raindrop/session-binding/v1\n"`, prefixed to the server's challenge nonce before the
device signs it (`Session::sign_session_challenge`). Plain Ed25519, not wrapped in any envelope. The
server issues the nonce (`POST /api/e2ee/session/challenge`, 32 bytes, 2 minutes, single use) and checks
the signature against the device key in the stored certificate
(`POST /api/e2ee/session/bind`). See [Identity & trust](identity-and-trust.md#session-binding).

## Sign-in signature

Context string `"raindrop/auth/v1\n"`, then the server's identity key length-prefixed (`u16` big-endian),
then the server's challenge nonce; the device signs the whole with its device key
(`Session::sign_auth_challenge`). Plain Ed25519. The server must build the same bytes from **its own**
identity key, exactly as it publishes it in `GetServerInfo`, and its own nonce
(`RaindropServer/E2ee/DeviceAuthService.SignedBytes`). The server's test suite verifies a fixture this crate writes
(`print_auth_fixture` in `tests/session.rs` → `RaindropServer.Tests/Fixtures/auth_signature.hex`), so a
change to either side fails there; regenerate the fixture when the format changes on purpose.

**If this changes:** update `session.rs`, the server's verifier, and both docs.

## Recovery authority and identity-replacement signature

`authority.rs`, parsed on the server by `RaindropServer/E2ee/IdentityReplacement.cs`. The server stores a
**recovery authority** per account: its Ed25519 public key, a sealed copy of the private half and the
lookup id they are fetched by. It checks the public key and the lengths and never opens the sealed blob.

```text
sealed authority:  "RDRA" | version: u8 = 1 | sender_key: 32 | nonce: 24 | ciphertext of the 32-byte seed
lookup id:         32 lowercase hex characters, HKDF(recovery seed, "raindrop/recovery/authority-lookup/v1\n" | server_key)
```

The words make the X25519 recipient with HKDF context `"raindrop/recovery/authority/v1\n"`; the blob is
sealed with `"raindrop/recovery/authority-seal/v1\n"` ([layout](root-identity.md#replacing-the-identity)).

An identity replacement is signed by the authority's Ed25519 key over:

```text
"raindrop/identity-replacement/v1\n"
| len: u16 (be) | server_key          | len | user_id (UTF-8)
| len | nonce                         | len | SHA-256(certificate)
| len | next lookup_id (UTF-8)        | len | next public_key
| len | SHA-256(next sealed_key)
```

Every field is length-prefixed with a `u16` big-endian length, the context is not. `server_key` is the
server's identity key as `GetServerInfo` publishes it, `nonce` the one the server issued for this sign-in,
`certificate` the new device's certificate (which carries the new identity key), and `next` the authority
that takes over, sealed for the new words. The server builds the same bytes from its own values and
verifies strictly (`Replacement::verify`). The server's test suite checks a fixture this crate writes
(the ignored test `print_replacement_fixture` in `tests/session.rs` →
`RaindropServer.Tests/Fixtures/identity_replacement.hex`): `authority_key: 32 | certificate_len: u16 |
certificate | nonce: 32 | lookup_id: 32 | next_key: 32 | sealed_len: u16 | sealed | signature: 64`, for the
server key `0x04` followed by 64 bytes of `7`. Regenerate it when the format changes on purpose:
`cargo test -- --ignored print_replacement_fixture --nocapture`.

Putting an authority for new words in the current one's place (`Rotation`, `RecoveryKey::sign_rotation`;
`RotateRecoveryAuthority`) is signed by the **current** authority's key over the same kind of layout under
the context `"raindrop/recovery-authority-rotation/v1\n"`, each field after a `u16` big-endian length:

```text
| len | server_key | len | user_id (UTF-8) | len | current public_key
| len | next lookup_id (UTF-8) | len | next public_key | len | SHA-256(next sealed_key)
```

There is no nonce: the signature names the random authority it retires, which is gone once the server
has acted, so it is good once. Its fixture is the ignored test `print_rotation_fixture` in `tests/session.rs` →
`RaindropServer.Tests/Fixtures/authority_rotation.hex` (`authority_key: 32 | lookup_id: 32 | next_key: 32 |
sealed_len: u16 | sealed | signature: 64`, same server key and account as above).

**If this changes:** `authority.rs`, `RaindropServer/E2ee/IdentityReplacement.cs`, the fixtures, the
client's `recovery_authority.dart` and `identity_replacer.dart`, and a new context string rather than an
edit to the old one.

## Sealed root, vault and pairing blobs

Defined in `root.rs` and `pairing.rs`; layouts in [Root identity](root-identity.md#sealed-formats). The
server stores and relays them as opaque bytes and never parses them. The sealed root is stored under
`RecoverySeed::lookup_id` (32 lowercase hex characters), which the server treats as an opaque name.

The pairing approval is version 2 (`"raindrop/device-pairing/v2\n"`): its key is salted with a 16-byte
code secret that travels only in the pairing code (`RDP2-<pairing id>-<commitment>-<code secret>`, both
in base32), never to the server, so a relay cannot seal an approval of its own. The server sees only the
pairing id; nothing it stores or checks depends on the code's layout.

## Device sync

Between one person's devices only; no server sees or relays any of it. The channel's handshake and framing, and
the `RDSO`, `RDSW` and `RDSR` messages, are laid out in [Device sync](device-sync.md). Both ends are this crate, so
the contract is between its versions: the client carries the messages without reading them, inside the frames of
RaindropProto's `device_sync.proto`.

Two versions also have to derive the same key and tag for a day, or they neither find nor answer each other. Both are
HKDF-SHA256 of the root without a salt, with the day (days since 1970, UTC) as a big-endian `u32`:

```text
pre-shared key   32 bytes   info = "raindrop/device-sync/psk/v1\n" | day: u32
discovery tag     8 bytes   info = "raindrop/device-sync/tag/v1\n" | day: u32
```

A listener takes the key of its own day, the day before and the day after. The tests in `channel.rs` fix both values
for one root and day.

## Member profile

`profile.rs`. The server stores a member's sealed profile as an opaque blob up to 64 KiB
(`SetProfile`), and only checks the size. Layout: `"RDPF" | version: u8 = 1 | nonce: 24 bytes |
XChaCha20-Poly1305 ciphertext`, with the bytes before the nonce and the owner's user id as associated
data. The key comes from `RootSecret::profile_key` (context `"raindrop/root/profile-key/v1\n"`), and
reaches other members as `MessagePayload.profile_key` (field 9) inside their encrypted messages. What is
inside the blob is the client's `ProfileContent` (RaindropProto's `payload.proto`). Full detail:
[Root identity](root-identity.md#profiles).

**If this changes:** a new version byte, the client's `identity_crypto.dart`, and the size limit in the
server's member profile service if the blob can grow past 64 KiB.

## Message attestation

A device signs every message and edit it sends so a recipient can later prove to moderators who wrote it
(`Session::sign_message_attestation`). Reactions carry no attestation. The caller passes the canonical bytes (the client's
`MessagePayload.attestationBytes`, recomputed by the server's `MessageReportService.Canonical`), and the
core prefixes the context. `"raindrop/message-attestation/v1\n"` covers the channel, client message id,
send time, type and body. `"raindrop/message-attestation/v2\n"` (`sign_message_attestation_v2`) is for a
message that carries files: the same fields, then a 4-byte count and each file's id and 32-byte
ciphertext hash, so a reporter cannot pair the words with another file. The two contexts never verify
for each other. File names, mentions and the reply target are not covered.

The server verifies an attestation when a message is reported, and readers verify it as they read
(`verify_message_attestation`, strict Ed25519 verification against the sender's device certificate). The
client hides a `text`, `files` or `edit` payload that could not be reported (`isUnproven`), so **a new way of
attesting must use a new payload type**, or older apps would hide its messages. A payload type a build does
not know needs no attestation there, since it shows nothing.

**If this changes:** a new context, the client's `attestationBytes`, and the server's `Canonical` /
`CanonicalWithFiles` (both sides test against the same golden vector).

## Attachment

`attachment.rs`, format `raindrop/attachment/v1`: a version byte, a 19-byte nonce prefix, then 64 KiB
XChaCha20-Poly1305 segments. Full layout in [Attachments](attachments.md#format-raindropattachmentv1).
The server never decrypts it, but it relies on the **length formula**
`ciphertext = 20 + plaintext + 16 × max(1, ⌈plaintext / 65536⌉)` to enforce the owner's size limits, and
on the SHA-256 of the whole ciphertext to check an upload is complete
(`RaindropServer/Attachments/AttachmentFormat.cs`, [server doc](../../RaindropServer/docs/attachments.md)).

**If this changes:** a new version byte and context string, `AttachmentFormat` on the server, and the
client's upload code, which declares the ciphertext length before uploading.

## MLS group id

Not a byte format this crate parses, but a convention it depends on: **a channel's MLS group id is the
channel's UUID as 16 big-endian bytes**, followed — for any generation of the channel's group after 0 — by
the generation as 8 big-endian bytes (24 bytes in all). The client computes it with
`groupIdForChannel(channelId, generation)`, the server with `MlsFraming.GroupIdFor(channelId, generation)`
(`Guid.ToByteArray(bigEndian: true)` for the first 16), and the server checks every commit, group info and
encrypted message against the channel's current generation. Both sides' tests pin the same vector
(`00112233-4455-6677-8899-aabbccddeeff`, generation `0x0102030405`).
`Session` treats group ids as opaque bytes and does not enforce this — the convention lives in the
caller, so a change here is a client-only change, but any two sides that compute a group id independently
(the app on two platforms, say) must compute it identically.

## Event payloads carrying certificates

The server's `e2ee.device.added` / `e2ee.device.revoked` events carry the raw certificate bytes
(`DeviceEvent(UserId, DeviceId, Certificate)`), which any client decodes with
`DeviceCertificate::from_bytes` and re-verifies itself — the server's own parse is not trusted for this,
only used to decide what to store and relay. See the server's
[E2EE doc](../../RaindropServer/docs/e2ee.md#events).
