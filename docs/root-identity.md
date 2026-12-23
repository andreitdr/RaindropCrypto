# Root identity, vault and pairing

One person, one identity, on every device they pair and every server they join — with no central
service and without any two servers being able to tell their accounts belong to the same person.

Code: `root.rs`, `recovery.rs`, `pairing.rs`, `authority.rs` and a few `Session` methods
(`create_identity_from_root` and `create_identity_from_root_for`, `sign_auth_challenge`, `export_pins` /
`import_pins`, and the staged identity of [Replacing the identity](#replacing-the-identity)). Bridge:
`api/identity.rs`.

> **Status.** The core, its bridge functions and its tests are in place, and the server accepts the
> sign-in signature and stores and relays the blobs (`RaindropServer/docs/e2ee.md`). The client is built on it
> ([its identity doc](../../RaindropClient/docs/identity.md)). Device linking and the per-server key backup
> this replaced are gone; `Session::create_identity`, which makes a random per-server identity
> ([Identity & trust](identity-and-trust.md)), is no longer called by the client.

## The root secret

`RootSecret` is 32 random bytes, made once (`RootSecret::generate`) on a person's first device. It lives
only on their paired devices; the client keeps it in the platform's secure storage, behind a biometric
or system unlock, or behind an app PIN where the device has neither.

For a server whose long-lived identity key is `server_key`, `RootSecret::account(server_key)` derives,
with HKDF-SHA256 (no salt; `info` is a context string followed by the server key):

| Derived | Context | Use |
|---|---|---|
| User id (16 bytes, shaped as a version-4 UUID) | `raindrop/root/user-id/v1\n` | The account's id on that server |
| User identity key seed (32 bytes) | `raindrop/root/identity-key/v1\n` | The Ed25519 `UserIdentity` that certifies the person's devices there |
| Vault key (32 bytes) | `raindrop/root/vault-key/v1\n` | Seals the vault stored on that server |
| Profile key (32 bytes) | `raindrop/root/profile-key/v1\n` | Seals the person's profile on that server, see [Profiles](#profiles). `RootSecret::profile_key(server_key)` |

What follows from that:

- **Any paired device can join or re-join any server by itself.** It derives the account, makes its own
  random device key as before, and certifies it with the derived identity key
  (`Session::create_identity_from_root`). Nothing is carried from another device per server.
- **Removing a server from a device loses nothing.** Adding it again derives the same account.
- **Servers cannot correlate accounts.** Every derivation includes the server's key. A server key shorter
  than 32 bytes is refused, so a missing key can never quietly give every server the same account.
- **A server's identity key is part of the account.** If a server replaces its identity key, the
  derivation changes and the old account is unreachable from the root alone.

Device signature keys are still random and per device per server; only the user identity key is derived.

**An account taken over with a claim code keeps its old id.** When everything is lost, the server's
owner can let a person's *new* identity take their account over (the server's `reclaim`; see its
`docs/e2ee.md`). That account's id is not the one the new root derives, so
`Session::create_identity_from_root_for(root, server_key, user_id, device_id)` certifies a device for a
given id with the identity key the root derives for that server. Every other device of the person does
the same; the client carries the id in the vault (`accountId`), since it cannot be derived.

## Signing in

There is no password. `Session::sign_auth_challenge(server_key, nonce)` signs, with the device key:

```text
"raindrop/auth/v1\n" | server_key_len: u16 (be) | server_key | nonce
```

Plain Ed25519. The server's own identity key is inside the signed bytes so a challenge relayed from
another server yields a signature that server cannot use. See [Wire contracts](wire-contracts.md#sign-in-signature).

## Recovery

The recovery key is still 24 BIP-39 words (`recovery::RecoveryKey`). A `RecoverySeed`
(`HKDF(recovery key, "raindrop/recovery/seed/v1\n")`) is what devices keep of it, so the words need not
stay on the device. From the seed, per server:

- `lookup_id(server_key)` — 32 hex characters (context `raindrop/recovery/lookup/v1\n`), the name the
  sealed root is stored under. A new device holding only the words computes it and asks one server for
  the blob before it has an account. It differs per server.
- `seal_root` / `open_root` — the root sealed under a per-server key (context `raindrop/recovery/seal/v1\n`).

A wrong recovery key, a blob from another server and a damaged blob all fail as `BackupLocked`.

The seed also gives the name of the [recovery authority](#replacing-the-identity)
(`authority_lookup_id(server_key)`, context `raindrop/recovery/authority-lookup/v1\n`), which is not the
sealed root's `lookup_id`, so that overwriting one does not hide the other.

## The vault

`RootSecret::seal_vault(server_key, plaintext)` / `open_vault`. The plaintext is the client's own
encoding (the list of servers, the device roster, pinned identities); the core seals bytes. It is sealed
separately for each server, so two servers' copies share neither key nor ciphertext.

`Session::export_pins` and `import_pins` move pinned identities through the vault. Importing only adds
users this device has not met: a vault can extend trust but can never replace a key already pinned here.

## Sealed formats

All XChaCha20-Poly1305. The associated data is everything before the nonce, followed by the server's
identity key where there is one, so a blob cannot be moved to another server or have its parameters
weakened.

```text
sealed root:  "RDRT" | version: u8 = 1 | nonce: 24 | ciphertext of the 32-byte root
vault:        "RDVT" | version: u8 = 1 | nonce: 24 | ciphertext
authority:    "RDRA" | version: u8 = 1 | sender_key: 32 | nonce: 24 | ciphertext of the 32-byte authority seed
profile:      "RDPF" | version: u8 = 1 | nonce: 24 | ciphertext of the client's profile bytes
PIN lock:     "RDPL" | version: u8 = 1 | memory_kib: u32 | iterations: u32 | parallelism: u32
                     | salt: 16 | nonce: 24 | ciphertext
```

## Profiles

A member can give a server a picture and an "about" line (`profile.rs`). The server stores them and cannot
read them. The core only seals and opens bytes; the client owns what is inside.

- **The profile key** is `RootSecret::profile_key(server_key)`, derived like the vault key. Every device
  paired with the root derives the same one, so nothing is synced, and two servers get unrelated keys.
- **`seal_profile(key, user_id, plaintext)` / `open_profile(key, user_id, blob)`** use the `RDPF` blob above.
  The associated data is the header bytes (magic and version) followed by the owner's user id, so a server
  cannot pass one member's profile off as another's. A wrong key, a wrong owner and any change to the blob
  all fail as `Verification`.
- **Other members' keys** travel inside their encrypted messages. The store keeps them in
  `rd_profile_keys(user_id PK, key, learned_at)`: `Store::remember_profile_key(user_id, key, now)` returns
  whether the key is new (the first one, or a different one), and `Store::profile_key(user_id)` reads it.
  `Session::remember_profile_key` calls the first. Call it only with a key from a message MLS proved the
  member sent.
- **No rotation.** The key is a function of the root, so it cannot change. Someone who once read a message
  from a member can keep opening that member's profile.

See [Wire contracts](wire-contracts.md#member-profile).

## The app PIN

`root::seal_with_pin` / `open_with_pin`, for a device with no biometric or system credential. Argon2id,
64 MiB and 3 passes by default (`PinCost`): light enough to run at every
unlock and the blob never leaves the device. On opening, the cost read from the blob must be within
19 MiB–512 MiB, 1–10 passes and 1–8 lanes of parallelism, checked before the KDF runs; anything else is
`Malformed`. A wrong PIN is `BackupLocked`.

## Pairing a device

`pairing.rs`. Once per device, covering every server — not one server at a time, and it names no user.

1. The **new** device calls `pairing::begin(device_name, platform)`: an offer (name, platform, a fresh
   X25519 key), its 16-byte commitment, a random 16-byte code secret (`CODE_SECRET_LENGTH`), and the
   exchange secret to hold until the approval arrives. The code secret never goes to the relay.
2. The person carries the pairing code (the relay's id for the offer, the commitment and the code
   secret) to an **existing** device, scanned or typed. `pairing::approve(offer, commitment, code_secret,
   payload)` refuses an offer that does not match the commitment, then seals the payload to the offer's
   key and the code secret.
3. The new device calls `pairing::complete(approval, offer, exchange_secret, code_secret)`. An approval
   that does not open is `Verification`.

The commitment stops a relay from swapping in an offer of its own (new → existing); the code secret
stops it from sealing a root of its own to the offer's key and serving that as the approval
(existing → new), since it holds the offer but not the code.

The payload is the caller's bytes: the root, the recovery seed, the vault contents, the authenticator secret
and, for [device sync](device-sync.md), the one-time ticket that lets the new device introduce itself. The authenticator secret travels **only** this way — never in the vault, where
leaked recovery words would reveal it.

```text
offer:     version: u8 = 1 | name_len: u16 | name | platform_len: u16 | platform | exchange_key: 32
approval:  version: u8 = 2 | sender_key: 32 | nonce: 24 | ciphertext
```

Sealing is X25519 with a fresh sender key, HKDF-SHA256 over the shared secret with the code secret as
salt and `info = "raindrop/device-pairing/v2\n" | offer | sender_key`, then XChaCha20-Poly1305 with the
sender key as associated data. The commitment is the first 16 bytes of
`SHA-256("raindrop/device-pairing/v2\n" | offer)`. An all-zero shared secret is refused. Names and platforms are at most 64 bytes; they
are chosen by the new device and are a label to recognise it by, never a reason to approve.

## What follows from the root

Two more things are derived from the root alone ([Device sync](device-sync.md)): the pre-shared key a
handshake between the person's devices begins under (`raindrop/device-sync/psk/v1\n`), and the tag they find
each other by on a network (`raindrop/device-sync/tag/v1\n`). Both are bound to the day and change with it, so
that what is recorded on a network one day is of no use two days later. **Holding the root is not enough to be
let in**: each install also has its own static key, and a device only talks to those the person approved.

## Replacing the identity

Every paired device holds the root, the recovery seed and the authenticator's secret, but not the 24
words. So a device stolen *unlocked* can prove everything its owner can except one thing, and that is what
a **replacement of the identity** asks for: a new root on every server, with the same account id,
username, roles and authorship. Code: `authority.rs`. Bridge: `api/identity.rs`, `api/session.rs`.

- **The recipient.** The words make an X25519 key pair (`RecoveryKey::recipient`; HKDF context
  `raindrop/recovery/authority/v1\n`). Devices keep the public half (`RecoveryRecipient`), which can
  seal and not open. The bridge's `NewRecovery.recipient` and `recovery_recipient_from_words` give it.
- **The authority.** For each server a device makes a random Ed25519 key (`RecoveryRecipient::new_authority`),
  seals its seed to the recipient, and forgets it. The server keeps the public key, the sealed seed (the
  `RDRA` blob above) and the lookup id the seed names, so a server joined later needs no words, and
  nothing two servers hold can be linked. Sealing is X25519 with a fresh sender key, HKDF-SHA256 over the
  shared secret (`info = "raindrop/recovery/authority-seal/v1\n" | sender_key | recipient`), then
  XChaCha20-Poly1305 with the header, the server's identity key, the authority's public key and the account
  id as associated data, so a server cannot pass one account's or one server's authority off as another's.
- **The signature.** `RecoveryKey::sign_replacement` opens the authority the server holds and signs the
  new identity ([format](wire-contracts.md#recovery-authority-and-identity-replacement-signature)). Words that are not the ones
  it was sealed for, a sealed key that does not match the public key the server gave, and a damaged blob
  are all `BackupLocked`. What a device keeps (the seed, the recipient) opens nothing; a test tries both
  as if they were words.
- **Rotating.** New words make a new recipient and a new authority, and `RecoveryKey::sign_rotation` has
  the *current* words sign it in the old one's place (`Rotation`; [format](wire-contracts.md#recovery-authority-and-identity-replacement-signature)),
  so the old words can no longer replace the identity on that server. The bridge's
  `sign_authority_rotation` is its entry point; `BackupLocked` for words that are not the current ones.
- **The staged identity.** `Session::stage_identity_from_root_for` makes the new device key and
  certificate beside the current ones, which stay in force: the server may refuse or not answer.
  Staging again for the same account and root returns what is staged, so a replacement whose reply was lost
  can be settled by signing in with the key the server may already know (`sign_auth_challenge_staged`).
  `commit_staged_identity` makes it the device's own once the server accepted it: every group's MLS state
  and the key packages go (the caller joins each group again), and the message cache, held messages and
  pins stay. `discard_staged_identity` drops it, its rows first and then its key pair, so a crash
  part way leaves at worst an unused key pair. A crash part way through a commit leaves
  it staged, and committing again finishes. Rows whose key pair is gone count as nothing staged, and
  staging again overwrites them.
- **Old devices in a group.** A group the person's old devices are still in cannot be joined if their leaves are
  refused as an unknown key, and in a quiet channel nobody else may remove them first. So a join lets pass
  *this person's own* leaves under any identity key but this device's, and the caller removes them
  (`retired_members`, then `remove_members`) before it sends. No record of the old key is needed, so it
  holds for a device paired afterwards as well. Nothing from such a leaf is accepted, the old key cannot be
  accepted for oneself, and a contact's unknown key is still refused. See
  [Identity & trust](identity-and-trust.md#replacing-the-identity).

## What this does not protect against

Every paired device holds the root, so revoking a stolen device on the servers stops its sessions but does
not take the root back. The remedy is a new root, which needs the words ([Replacing the
identity](#replacing-the-identity)) and is not complete:

- What the stolen device already holds stays readable: messages it cached, the contents of the groups it
  was in. With the root it can also find the person's devices on a network and start a sync handshake, but
  it is not let in unless the person approved its key; one that was removed is never approved again.
- Without the words nothing here can replace the identity; the server owner's claim code is the way.
- Words made *after* the old ones were lost do not change the authorities on servers already joined;
  those still answer to the words in force when they were made.
- A server that is offline accepts the stolen device until it is reached.
