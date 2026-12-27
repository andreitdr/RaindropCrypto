# Root identity, vault and pairing

A person has one identity on every device they pair and every server they join. No central service is involved, and no
two servers can tell that their accounts belong to the same person. This page covers the root secret behind that, what is
derived and sealed from it, how a new device gets it, and how it is replaced after a theft.

Code: `root.rs`, `recovery.rs`, `pairing.rs`, `authority.rs`, `profile.rs` and a few `Session` methods
(`create_identity_from_root` and `create_identity_from_root_for`, `sign_auth_challenge`, `export_pins` / `import_pins`,
and the [staged identity](#the-staged-identity)). Bridge: `api/identity.rs`.

## Contents

- [Status](#status)
- [The root secret](#the-root-secret)
  - [What follows from the derivation](#what-follows-from-the-derivation)
  - [An account that keeps its old id](#an-account-that-keeps-its-old-id)
  - [Keys for device sync](#keys-for-device-sync)
- [Signing in](#signing-in)
- [What is sealed](#what-is-sealed)
  - [Recovery](#recovery)
  - [The vault](#the-vault)
  - [Profiles](#profiles)
  - [The app PIN](#the-app-pin)
  - [Sealed formats](#sealed-formats)
- [Pairing a device](#pairing-a-device)
  - [Pairing formats](#pairing-formats)
- [Replacing the identity](#replacing-the-identity)
  - [The recovery authority](#the-recovery-authority)
  - [Signing a replacement or a rotation](#signing-a-replacement-or-a-rotation)
  - [The staged identity](#the-staged-identity)
  - [Old devices in a group](#old-devices-in-a-group)
- [What this does not protect against](#what-this-does-not-protect-against)

## Status

The core, its bridge functions and its tests are in place. The server accepts the sign-in signature and stores and
relays the blobs ([its E2EE doc](../../RaindropServer/docs/e2ee.md)), and the client is built on it
([its identity doc](../../RaindropClient/docs/identity.md)).

The device linking and per-server key backup this replaced are gone. `Session::create_identity`, which makes a random
per-server identity ([Identity & trust](identity-and-trust.md#creating-an-identity)), is no longer called by the app.

## The root secret

`RootSecret` is 32 random bytes, made once (`RootSecret::generate`) on a person's first device. It lives only on their
paired devices. The client keeps it in the platform's secure storage, behind a biometric or system unlock, or behind an
app PIN where the device has neither.

For a server whose long-lived identity key is `server_key`, `RootSecret::account(server_key)` derives the first two
values below. The other keys have calls of their own. All of it is HKDF-SHA256 with no salt, and `info` is a context
string followed by the server key:

| Derived | Context | Use |
|---|---|---|
| User id (16 bytes, shaped as a version-4 UUID) | `raindrop/root/user-id/v1\n` | The account's id on that server |
| User identity key seed (32 bytes) | `raindrop/root/identity-key/v1\n` | The Ed25519 `UserIdentity` that certifies the person's devices there |
| Vault key (32 bytes) | `raindrop/root/vault-key/v1\n` | Seals [the vault](#the-vault) stored on that server |
| Profile key (32 bytes), `RootSecret::profile_key(server_key)` | `raindrop/root/profile-key/v1\n` | Seals the person's [profile](#profiles) on that server |

Device signature keys are random, per device and per server. Of the two, only the user identity key is derived.

### What follows from the derivation

- **Any paired device can join or rejoin any server by itself.** It derives the account, makes its own random device
  key, and certifies it with the derived identity key (`Session::create_identity_from_root`). Nothing is carried from
  another device per server.
- **Removing a server from a device loses nothing.** Adding it again derives the same account.
- **Servers cannot correlate accounts.** Every derivation includes the server's key. A server key shorter than 32 bytes
  is refused, so a missing key can never quietly give every server the same account.
- **A server's identity key is part of the account.** If a server replaces its identity key, the derivation changes and
  the old account is unreachable from the root alone.

### An account that keeps its old id

When everything is lost, the server's owner can let a person's *new* identity take their account over with a claim code
([Reclaiming an account](../../RaindropServer/docs/e2ee.md#reclaiming-an-account)). That account's id is not the one the
new root derives. `Session::create_identity_from_root_for(root, server_key, user_id, device_id)` therefore certifies a
device for a given id, with the identity key the root derives for that server. Every other device of the person does the
same. The id cannot be derived, so the client carries it in the vault (`accountId`).

### Keys for device sync

Two more things are derived from the root alone, for [Device sync](device-sync.md): the pre-shared key a handshake
between the person's devices begins under (`raindrop/device-sync/psk/v1\n`), and the tag they find each other by on a
network (`raindrop/device-sync/tag/v1\n`). Both are bound to the day and change with it, so what is recorded on a network
one day is of no use two days later.

**Holding the root is not enough to be let in.** Each install also has its own static key, and a device only talks to
those the person approved.

## Signing in

There is no password. `Session::sign_auth_challenge(server_key, nonce)` signs, with the device key:

```text
"raindrop/auth/v1\n" | server_key_len: u16 (be) | server_key | nonce
```

It is plain Ed25519. The server's own identity key is inside the signed bytes, so a challenge relayed from another
server yields a signature that server cannot use. See [Wire contracts](wire-contracts.md#sign-in-signature).

## What is sealed

### Recovery

The recovery key is 24 BIP-39 words (`recovery::RecoveryKey`). Devices keep a `RecoverySeed` made from it
(`HKDF(recovery key, "raindrop/recovery/seed/v1\n")`), so the words need not stay on the device. For each server the seed
gives:

- `lookup_id(server_key)`, 32 hex characters (context `raindrop/recovery/lookup/v1\n`): the name the sealed root is
  stored under. A new device holding only the words computes it and asks one server for the blob before it has an
  account. It differs per server.
- `seal_root` / `open_root`: the root sealed under a per-server key (context `raindrop/recovery/seal/v1\n`).
- `authority_lookup_id(server_key)` (context `raindrop/recovery/authority-lookup/v1\n`): the name of the
  [recovery authority](#the-recovery-authority). It is not the sealed root's `lookup_id`, so overwriting one does not
  hide the other.

A wrong recovery key, a blob from another server and a damaged blob all fail as `BackupLocked`. Bytes that are not a
sealed root at all (wrong magic or version, or too short) are `Malformed`, and so are words with a typo, which the
BIP-39 checksum catches.

### The vault

`RootSecret::seal_vault(server_key, plaintext)` and `open_vault` seal and open it. The plaintext is the client's own
encoding of the list of servers, the device roster and the pinned identities. The core only sees bytes. It is sealed
separately for each server, so two servers' copies share neither key nor ciphertext.

`Session::export_pins` and `import_pins` move pinned identities through the vault. Importing only adds users this device
has not met. A vault can extend trust but can never replace a key already pinned here.

### Profiles

A member can give a server a picture and an "about" line (`profile.rs`). The server stores them and cannot read them.
The core only seals and opens bytes, and the client owns what is inside.

- **The profile key** is `RootSecret::profile_key(server_key)`, derived like the vault key. Every device paired with the
  root derives the same one, so nothing is synced, and two servers get unrelated keys.
- **`seal_profile(key, user_id, plaintext)` and `open_profile(key, user_id, blob)`** use the `RDPF` blob
  [below](#sealed-formats). The associated data is the header bytes (magic and version) followed by the owner's user id,
  so a server cannot pass one member's profile off as another's. A wrong key, a wrong owner and a changed blob fail as
  `Verification`. A blob whose header is not a profile's, or that is too short, is `Malformed`.
- **Other members' keys** travel inside their encrypted messages. The store keeps them in
  `rd_profile_keys(user_id PK, key, learned_at)`. `Store::remember_profile_key(user_id, key, now)` returns whether the
  key is new (the first one, or a different one), and `Store::profile_key(user_id)` reads it.
  `Session::remember_profile_key` calls the first. Call it only with a key from a message MLS proved the member sent.
- **There is no rotation.** The key is a function of the root, so it cannot change. Someone who once read a message from
  a member can keep opening that member's profile.

See [Wire contracts](wire-contracts.md#member-profile).

### The app PIN

`root::seal_with_pin` and `open_with_pin` are for a device with no biometric or system credential. They use Argon2id
with 64 MiB and 3 passes by default (`PinCost`). That is light enough to run at every unlock, and the blob never leaves
the device.

On opening, the cost read from the blob must be within 19 MiB–512 MiB, 1–10 passes and 1–8 lanes of parallelism. This is
checked before the KDF runs, and anything else is `Malformed`. A wrong PIN is `BackupLocked`.

### Sealed formats

All of these are XChaCha20-Poly1305. The associated data is everything before the nonce, followed by what the blob is
bound to, so a blob cannot be moved elsewhere or have its parameters weakened. The sealed root and the vault are bound to
the server's identity key, a profile to its owner's user id, and an authority to the
[three values listed with it](#the-recovery-authority). A PIN lock is bound to nothing more.

```text
sealed root:  "RDRT" | version: u8 = 1 | nonce: 24 | ciphertext of the 32-byte root
vault:        "RDVT" | version: u8 = 1 | nonce: 24 | ciphertext
authority:    "RDRA" | version: u8 = 1 | sender_key: 32 | nonce: 24 | ciphertext of the 32-byte authority seed
profile:      "RDPF" | version: u8 = 1 | nonce: 24 | ciphertext of the client's profile bytes
PIN lock:     "RDPL" | version: u8 = 1 | memory_kib: u32 | iterations: u32 | parallelism: u32
                     | salt: 16 | nonce: 24 | ciphertext
```

## Pairing a device

Pairing (`pairing.rs`) happens once per device and covers every server. The offer names no user.

1. The **new** device calls `pairing::begin(device_name, platform)`. It gets an offer (name, platform, a fresh X25519
   key), the offer's 16-byte commitment, a random 16-byte code secret (`CODE_SECRET_LENGTH`), and the exchange secret to
   hold until the approval arrives. The code secret never goes to the relay.
2. The person carries the pairing code (the relay's id for the offer, the commitment and the code secret) to an
   **existing** device, scanned or typed. `pairing::approve(offer, commitment, code_secret, payload)` refuses an offer
   that does not match the commitment, then seals the payload to the offer's key and the code secret.
3. The new device calls `pairing::complete(approval, offer, exchange_secret, code_secret)`. An approval that does not
   open is `Verification`.

The commitment stops a relay from swapping in an offer of its own (new → existing). The code secret stops it from
sealing a root of its own to the offer's key and serving that as the approval (existing → new), since the relay holds
the offer but not the code.

The payload is the caller's bytes: the root, the recovery seed, the vault contents, the authenticator secret and, for
[device sync](device-sync.md#tickets), the one-time ticket that lets the new device introduce itself. The authenticator
secret travels **only** this way. It is never put in the vault, where leaked recovery words would reveal it.

### Pairing formats

```text
offer:     version: u8 = 1 | name_len: u16 | name | platform_len: u16 | platform | exchange_key: 32
approval:  version: u8 = 2 | sender_key: 32 | nonce: 24 | ciphertext
```

Sealing is X25519 with a fresh sender key, then HKDF-SHA256 over the shared secret with the code secret as salt and
`info = "raindrop/device-pairing/v2\n" | offer | sender_key`, then XChaCha20-Poly1305 with the sender key as associated
data. An all-zero shared secret is refused. The commitment is the first 16 bytes of
`SHA-256("raindrop/device-pairing/v2\n" | offer)`.

Names and platforms are at most 64 bytes. The new device chooses them, so they are a label to recognise it by and never
a reason to approve.

## Replacing the identity

Every paired device holds the root, the recovery seed and the authenticator's secret, but not the 24 words. A device
stolen *unlocked* can therefore prove everything its owner can, except that it has the words. **Replacing the identity**
asks for exactly that. It puts a new root in place on every server and keeps the same account id, username, roles and
authorship.

Code: `authority.rs`. Bridge: `api/identity.rs`, `api/session.rs`.

### The recovery authority

- **The recipient.** The words make an X25519 key pair (`RecoveryKey::recipient`; HKDF context
  `raindrop/recovery/authority/v1\n`). Devices keep the public half (`RecoveryRecipient`), which can seal and not open.
  The bridge's `NewRecovery.recipient` and `recovery_recipient_from_words` give it.
- **The authority.** For each server a device makes a random Ed25519 key (`RecoveryRecipient::new_authority`), seals its
  seed to the recipient and forgets it. The server keeps the public key, the sealed seed (the `RDRA` blob
  [above](#sealed-formats)) and the lookup id the recovery seed names. A server joined later therefore needs no words,
  and nothing two servers hold can be linked.

Sealing is X25519 with a fresh sender key, HKDF-SHA256 over the shared secret
(`info = "raindrop/recovery/authority-seal/v1\n" | sender_key | recipient`), then XChaCha20-Poly1305. The associated data
is the header, the server's identity key, the authority's public key and the account id, so a server cannot pass one
account's or one server's authority off as another's.

### Signing a replacement or a rotation

**A replacement.** `RecoveryKey::sign_replacement` opens the authority the server holds and signs the new identity
([format](wire-contracts.md#recovery-authority-and-identity-replacement-signature)). Words that are not the ones it was
sealed for, a sealed key that does not match the public key the server gave, and a damaged blob are all `BackupLocked`.
Bytes that are not an authority blob are `Malformed`. What a device keeps (the seed, the recipient) opens nothing. A test
tries both as if they were words.

**A rotation.** New words make a new recipient and a new authority. `RecoveryKey::sign_rotation` has the *current* words
sign that authority in the old one's place
(`Rotation`; [format](wire-contracts.md#recovery-authority-and-identity-replacement-signature)), so the old words can no
longer replace the identity on that server. The bridge's entry point is `sign_authority_rotation`, which gives
`BackupLocked` for words that are not the current ones.

### The staged identity

`Session::stage_identity_from_root_for` makes the new device key and certificate beside the current ones, which stay in
force because the server may refuse or not answer. Staging again for the same account and root returns what is staged.
A replacement whose reply was lost can therefore be settled by signing in with the key the server may already know
(`sign_auth_challenge_staged`). Anything else staged is replaced.

`commit_staged_identity` makes it the device's own once the server has accepted it. Every group's MLS state and the key
packages go, and the caller joins each group again. The message cache, held messages and pins stay. A crash part way
leaves the identity staged, and committing again finishes.

`discard_staged_identity` drops it, its rows first and then its key pair, so a crash part way leaves at worst an unused
key pair. Rows whose key pair is gone count as nothing staged, and staging again overwrites them.

### Old devices in a group

The person's old devices are still in their groups after a replacement. If their leaves were refused as an unknown key,
the group could not be joined, and in a quiet channel nobody else may remove them first. So a join lets pass *this
person's own* leaves under any identity key but this device's, and the caller removes them (`retired_members`, then
`remove_members`) before it sends.

No record of the old key is needed, so this also holds for a device paired afterwards. Nothing from such a leaf is
accepted, the old key cannot be accepted for oneself, and a contact's unknown key is still refused. See
[Identity & trust](identity-and-trust.md#replacing-the-identity).

## What this does not protect against

Every paired device holds the root, so revoking a stolen device on the servers stops its sessions but does not take the
root back. The remedy is a new root, which needs the words ([Replacing the identity](#replacing-the-identity)). It is not
complete:

- What the stolen device already holds stays readable: the messages it cached and the contents of the groups it was in.
  With the root it can also find the person's devices on a network and start a sync handshake, but it is not let in
  unless the person approved its key. One that was removed is never approved again.
- Without the words nothing here can replace the identity. The server owner's claim code is the way.
- Words made *after* the old ones were lost do not change the authorities on servers already joined. Those still answer
  to the words in force when they were made.
- A server that is offline accepts the stolen device until it is reached.
