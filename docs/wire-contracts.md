# Wire contracts

The byte formats this crate defines that the [client](../../RaindropClient/docs/crypto.md) or the
[server](../../RaindropServer/docs/e2ee.md) also reads or produces, and what has to change together when one of
them changes.

## Contents

- [How the formats travel](#how-the-formats-travel)
- [Certificates and signatures](#certificates-and-signatures)
  - [Device certificate](#device-certificate)
  - [Session-binding signature](#session-binding-signature)
  - [Sign-in signature](#sign-in-signature)
  - [Recovery authority and identity-replacement signature](#recovery-authority-and-identity-replacement-signature)
  - [Authority-rotation signature](#authority-rotation-signature)
  - [Message attestation](#message-attestation)
- [Sealed data the server stores or relays](#sealed-data-the-server-stores-or-relays)
  - [Sealed root, vault and pairing blobs](#sealed-root-vault-and-pairing-blobs)
  - [Member profile](#member-profile)
  - [Attachment](#attachment)
- [Between a person's own devices](#between-a-persons-own-devices)
  - [Device sync](#device-sync)
- [Conventions the callers share](#conventions-the-callers-share)
  - [MLS group id](#mls-group-id)
  - [Events that carry certificates](#events-that-carry-certificates)

## How the formats travel

There is no second implementation to check compatibility against. A change here has to be made in this crate, in
the C# that parses or validates the format and in any Dart that assumes its shape, all in the same change.

Client and server talk gRPC, in messages defined by [RaindropProto](../../RaindropProto/README.md). A format below
that goes to the server rides inside those messages as an opaque protobuf `bytes` field, exactly as this crate
produced it. Nothing is re-encoded on the way, so the transport has no say in any of these layouts.

The plaintext inside an encrypted message (text, file keys and names) is the client's `MessagePayload`. That is
protobuf too, in RaindropProto's `payload.proto`, and this crate encrypts it without reading it.

In the layouts, `|` joins fields and integers are big-endian. Paths that start with `RaindropServer/` or
`RaindropServer.Tests/` are inside the RaindropServer repository.

## Certificates and signatures

### Device certificate

Defined in `identity.rs` (`DeviceCertificate::to_bytes` / `from_bytes` / `signed_bytes`). The server parses it in
`RaindropServer/E2ee/DeviceCertificate.cs`, whose doc comment mirrors this layout. What the certificate means is in
[Identity & trust](identity-and-trust.md#devicecertificate).

```text
version: u8 = 1 | user_id | device_id | device_signature_key | user_identity_key
| created_at_unix: i64 (be) | signature
```

- **Field lengths.** Every field without a fixed size is prefixed with its length as a `u16`, big-endian. A field
  longer than 65,535 bytes cannot be encoded: `to_bytes` returns `Malformed` and never truncates the length.
  `Offer::to_bytes`, used for pairing, does the same.
- **Ids.** `user_id` and `device_id` are UTF-8 text, and must be UUIDs in canonical form: 36 characters, lower-case
  hex, hyphens at 8, 13, 18 and 23. `certify_device` makes no other spelling and `verify` accepts none, because
  identity keys are pinned by the exact text. That text is what gets signed, never a re-formatted `Guid`.
- **Signature.** Ed25519 by `user_identity_key`, over the context string `"raindrop/device-certificate/v1\n"`, the
  version byte, and every field up to and including `created_at_unix`.
- **Server checks.** `DeviceCertificate.Parse` enforces the same length prefixes, refuses anything over 1024 bytes
  as obviously malformed, and checks that both key fields are 32 bytes (Ed25519).

**If this changes:** update `identity.rs`, `RaindropServer/E2ee/DeviceCertificate.cs`, and the doc comments in both.

### Session-binding signature

The device signs the context string `"raindrop/session-binding/v1\n"` followed by the server's challenge nonce
(`Session::sign_session_challenge`). The result is a plain Ed25519 signature with no envelope around it.

The server issues the nonce in `DeviceService.CreateSessionChallenge`: 32 bytes, valid for 2 minutes, usable once.
`DeviceService.BindSession` checks the signature against the device key in the stored certificate. See
[Identity & trust](identity-and-trust.md#session-binding).

### Sign-in signature

The device signs, with its device key (`Session::sign_auth_challenge`):

```text
"raindrop/auth/v1\n" | server_key_len: u16 (be) | server_key | nonce
```

Plain Ed25519. The server has to build the same bytes (`DeviceAuthService.SignedBytes`, in
`RaindropServer/E2ee/`) from its own nonce and **its own** identity key, exactly as it publishes that key in
`GetServerInfo`.

The server's test suite verifies a fixture this crate writes, so a change to either side fails there. The ignored
test `print_auth_fixture` in `tests/session.rs` prints it, and it is kept in
`RaindropServer.Tests/Fixtures/auth_signature.hex`. Regenerate it when the format changes on purpose.

**If this changes:** update `session.rs`, the server's verifier, and both docs.

### Recovery authority and identity-replacement signature

Defined in `authority.rs`; the server's side is `RaindropServer/E2ee/IdentityReplacement.cs`. What it is for is in
[Root identity](root-identity.md#replacing-the-identity).

For each account the server stores a **recovery authority**: its Ed25519 public key, a sealed copy of the private
half, and the lookup id they are fetched by. The server checks the public key and the lengths, and never opens the
sealed blob.

```text
sealed authority:  "RDRA" | version: u8 = 1 | sender_key: 32 | nonce: 24 | ciphertext of the 32-byte seed
lookup id:         32 lowercase hex characters, HKDF(recovery seed, "raindrop/recovery/authority-lookup/v1\n" | server_key)
```

The recovery words make the X25519 recipient, with HKDF context `"raindrop/recovery/authority/v1\n"`. The blob is
sealed with context `"raindrop/recovery/authority-seal/v1\n"`.

The authority's Ed25519 key signs an identity replacement over:

```text
"raindrop/identity-replacement/v1\n"
| len: u16 (be) | server_key          | len | user_id (UTF-8)
| len | nonce                         | len | SHA-256(certificate)
| len | next lookup_id (UTF-8)        | len | next public_key
| len | SHA-256(next sealed_key)
```

Every field has a big-endian `u16` length prefix; the context string has none.

| Field | What it is |
|---|---|
| `server_key` | The server's identity key, as `GetServerInfo` publishes it |
| `nonce` | The one the server issued for this sign-in |
| `certificate` | The new device's certificate, which carries the new identity key |
| `next` | The authority that takes over, sealed for the new words |

The server builds the same bytes from its own values and verifies strictly, as `Replacement::verify` does here.

Its test suite checks a fixture written by the ignored test `print_replacement_fixture` in `tests/session.rs` and
kept in `RaindropServer.Tests/Fixtures/identity_replacement.hex`, for the server key `0x04` followed by 64 bytes of
`7`:

```text
authority_key: 32 | certificate_len: u16 | certificate | nonce: 32 | lookup_id: 32 | next_key: 32
| sealed_len: u16 | sealed | signature: 64
```

Regenerate it when the format changes on purpose:

```bash
cargo test -- --ignored print_replacement_fixture --nocapture
```

### Authority-rotation signature

`RotateRecoveryAuthority` puts an authority for new words in the current one's place. In this crate that is
`Rotation` and `RecoveryKey::sign_rotation`. The **current** authority's key signs, and again each field follows a
big-endian `u16` length:

```text
"raindrop/recovery-authority-rotation/v1\n"
| len | server_key | len | user_id (UTF-8) | len | current public_key
| len | next lookup_id (UTF-8) | len | next public_key | len | SHA-256(next sealed_key)
```

There is no nonce. The signature names the authority it retires, which is random and gone once the server has
acted, so the signature works only once.

The fixture comes from the ignored test `print_rotation_fixture` in `tests/session.rs` and is kept in
`RaindropServer.Tests/Fixtures/authority_rotation.hex`. It uses the same server key and account as the replacement
fixture:

```text
authority_key: 32 | lookup_id: 32 | next_key: 32 | sealed_len: u16 | sealed | signature: 64
```

**If the authority, the replacement or the rotation changes:** update `authority.rs`,
`RaindropServer/E2ee/IdentityReplacement.cs`, the fixtures, and the client's `recovery_authority.dart` and
`identity_replacer.dart`. Use a new context string; do not edit the old one.

### Message attestation

A device signs every message and edit it sends, so a recipient can later prove to moderators who wrote it.
Reactions carry no attestation. The caller passes the canonical bytes, which are the client's
`MessagePayload.attestationBytes`, and the core puts a context string in front:

| Context | Signed by | Covers |
|---|---|---|
| `"raindrop/message-attestation/v1\n"` | `Session::sign_message_attestation` | Channel id, client message id, send time, type and body |
| `"raindrop/message-attestation/v2\n"` | `Session::sign_message_attestation_v2`, for a message that carries files | The same fields, then a file count and each file's id and ciphertext hash |

In the canonical bytes each text field is a 4-byte big-endian length and its UTF-8, with the channel id in lower
case, and the send time is an `i64` of milliseconds. In v2 the count is 4 bytes, a file's id is a text field in
lower case, and its hash is the 32-byte SHA-256 of the ciphertext. A file's thumbnail counts as a file of its own,
right after it.

Covering the files stops a reporter from pairing the author's words with another file. Neither context ever
verifies for the other. File names, mentions and the reply target are not covered.

**Who checks it.** The server recomputes the bytes (`MessageReportService.Canonical` / `CanonicalWithFiles`) and
verifies the signature when a message is reported. Readers verify it as they read, with
`verify_message_attestation`: strict Ed25519 verification against the sender's device certificate. The client hides
a `text`, `files` or `edit` payload that could not be reported (`isUnproven`).

That has a consequence for new formats: **a new way of attesting must use a new payload type**, or older apps would
hide its messages. A payload type a build does not know needs no attestation there, since it shows nothing.

**If this changes:** use a new context, and update the client's `attestationBytes` and the server's `Canonical` /
`CanonicalWithFiles`. Both sides test against the same golden vector.

## Sealed data the server stores or relays

### Sealed root, vault and pairing blobs

Defined in `root.rs` and `pairing.rs`, with the layouts in [Root identity](root-identity.md#sealed-formats). The
server stores and relays them as opaque bytes and never parses them. It keeps the sealed root under
`RecoverySeed::lookup_id` (32 lowercase hex characters), which it treats as an opaque name.

The pairing approval is version 2 (`"raindrop/device-pairing/v2\n"`). Its key is salted with a 16-byte code secret
that travels only in the pairing code, never to the server, so a relay cannot seal an approval of its own. The code
is `RDP2-<pairing id>-<commitment>-<code secret>`, with the last two in base32. The server sees only the pairing id,
and nothing it stores or checks depends on the code's layout.

### Member profile

Defined in `profile.rs`. The server stores a member's sealed profile (`SetProfile`) as an opaque blob of up to
64 KiB, and checks only the size.

```text
"RDPF" | version: u8 = 1 | nonce: 24 bytes | XChaCha20-Poly1305 ciphertext
```

The associated data is the bytes before the nonce and the owner's user id. The key comes from
`RootSecret::profile_key` (context `"raindrop/root/profile-key/v1\n"`) and reaches other members as
`MessagePayload.profile_key` (field 9) inside their encrypted messages. What the blob holds is the client's
`ProfileContent`, from RaindropProto's `payload.proto`. More in [Root identity](root-identity.md#profiles).

**If this changes:** use a new version byte, and update the client's `identity_crypto.dart`. If the blob can grow
past 64 KiB, raise the limit in the server's member profile service too.

### Attachment

Defined in `attachment.rs` as `raindrop/attachment/v1`: a version byte, a 19-byte nonce prefix, then
XChaCha20-Poly1305 segments of 64 KiB. The full layout is in
[Attachments](attachments.md#format-raindropattachmentv1).

The server never decrypts it, but relies on two properties (`RaindropServer/Attachments/AttachmentFormat.cs`, and
[its doc](../../RaindropServer/docs/attachments.md)):

- The **length formula**, `ciphertext = 20 + plaintext + 16 × max(1, ⌈plaintext / 65536⌉)`, enforces the owner's
  size limits on a file the server cannot read.
- The SHA-256 of the whole ciphertext tells it that an upload is complete.

**If this changes:** use a new version byte and context string, and update `AttachmentFormat` on the server and the
client's upload code, which declares the ciphertext length before uploading.

## Between a person's own devices

### Device sync

No server sees or relays any of this. The channel's handshake and framing, and the `RDSO`, `RDSW` and `RDSR`
messages, are laid out in [Device sync](device-sync.md). Both ends are this crate, so the contract is between its
versions. The client carries the messages without reading them, inside the frames of RaindropProto's
`device_sync.proto`.

Two versions also have to derive the same key and tag for a day, or they neither find nor answer each other. Both
are HKDF-SHA256 of the root without a salt, with the day (days since 1970, UTC) as a big-endian `u32`:

```text
pre-shared key   32 bytes   info = "raindrop/device-sync/psk/v1\n" | day: u32
discovery tag     8 bytes   info = "raindrop/device-sync/tag/v1\n" | day: u32
```

A listener takes the key of its own day, the day before and the day after. The tests in `channel.rs` fix both values
for one root and day.

## Conventions the callers share

### MLS group id

**A channel's MLS group id is the channel's UUID as 16 big-endian bytes.** For any generation of the channel's group
after 0, the generation follows as 8 big-endian bytes, which makes 24 in all.

| Side | Computed by |
|---|---|
| Client | `groupIdForChannel(channelId, generation)` |
| Server | `MlsFraming.GroupIdFor(channelId, generation)`, with `Guid.ToByteArray(bigEndian: true)` for the first 16 |

The server checks every commit, group info and encrypted message against the channel's current generation. Both
sides' tests pin the same vector: `00112233-4455-6677-8899-aabbccddeeff`, generation `0x0102030405`.

`Session` treats group ids as opaque bytes and does not enforce the convention. One part of this crate does depend
on it: search takes the first 16 bytes of a group id as the channel, to cover every generation of its group
(`search.rs`). A change therefore touches the client, the server and `search.rs`, and any two sides that compute a
group id on their own, such as the app on two platforms, must compute it identically.

### Events that carry certificates

The server's `e2ee.device.added` and `e2ee.device.revoked` events carry the raw certificate bytes
(`DeviceEvent(UserId, DeviceId, Certificate)`). Any client decodes them with `DeviceCertificate::from_bytes` and
verifies them again itself. The server's own parse is not trusted for that; it only decides what the server stores
and relays. See the server's [E2EE doc](../../RaindropServer/docs/e2ee.md#events).
