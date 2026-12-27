# Identity & trust

MLS authenticates signature keys and says nothing about which person a key belongs to. Raindrop puts a **device
certificate** in every MLS credential to answer that, and a **validator** checks it. This page covers both, along with
the identity keys a device has pinned, safety numbers and session binding.

Code: `identity.rs`, `validation.rs`, `store.rs` (the pins) and the identity half of `session.rs`.

## Contents

- [The model](#the-model)
  - [`DeviceCertificate`](#devicecertificate)
  - [Creating an identity](#creating-an-identity)
- [Credential validation](#credential-validation)
  - [What `Session` checks](#what-session-checks)
  - [The validator seam](#the-validator-seam)
- [Changed identity keys](#changed-identity-keys)
  - [Pins](#pins)
  - [Refused after decryption](#refused-after-decryption)
  - [Pending changes survive a restart](#pending-changes-survive-a-restart)
- [Safety numbers](#safety-numbers)
- [Session binding](#session-binding)
- [Replacing the identity](#replacing-the-identity)

## The model

- Each user has **one identity key** (`UserIdentity`, Ed25519). The private half is never stored. A device derives it
  from the person's [root secret](root-identity.md) when it certifies itself, uses it once and drops it. The server
  stores the public half so other users can fetch it, but can never sign with it.
- Each device has **one signature key**, made when the device is set up and held in MLS storage. The device signs its
  MLS messages with it.
- **A certificate binds the two.** The identity key signs a `DeviceCertificate` saying that this device signature key
  belongs to `(user id, device id)`. The certificate's bytes are the *identity* of the device's `BasicCredential`, so
  every group member can check every leaf.

A server that invents a device for somebody cannot produce the certificate. A server that swaps a user's identity key
trips the pin.

### `DeviceCertificate`

| Field | Meaning |
|---|---|
| `user_id`, `device_id` | UUIDs as text, only in the canonical form: 36 characters, lower-case hex, hyphens at 8, 13, 18 and 23 |
| `device_signature_key` | The device's Ed25519 MLS signature public key |
| `user_identity_key` | The identity key that signed this. It is carried so a verifier can pin it on first sight, and is only trusted after being compared with the pin |
| `created_at_unix` | Seconds |
| `signature` | Ed25519 over `context ‖ version ‖ every field above`. Each field is length-prefixed except `created_at_unix`, which is 8 bytes |

`verify()` checks that both ids are canonical (`Verification` otherwise; `certify_device` makes no other kind) and
checks the signature against the identity key the certificate carries, with `verify_strict`. Pins are kept by the exact
id, so another spelling of somebody's id would be a second, unpinned copy of them.

`verify()` only says that the certificate is internally consistent. Whether it is the right person is for the
validator. The byte layout is in [Wire contracts](wire-contracts.md#device-certificate).

### Creating an identity

| Call | When | Identity key | Device key |
|---|---|---|---|
| `create_identity_from_root(root, server_key, device_id)` | Every device the app makes. The root secret gives the account id and identity key (see [Root identity, vault and pairing](root-identity.md)) | Derived, the same on every device of the person | New |
| `create_identity_from_root_for(root, server_key, user_id, device_id)` | The same, for an account whose id the root does not derive ([a reclaimed account](root-identity.md#an-account-that-keeps-its-old-id)) | Derived, as above | New |
| `create_identity(user_id, device_id)` | A user's first device, with no root secret. The app does not call it | New | New |

A store holds one identity. Creating another in it is refused with `Store`.

The device does not keep the identity secret. It certifies itself once and drops the secret, so a stolen store cannot
certify another device. Opening a store deletes the `identity.uik_secret` and `link.*` secrets that older builds kept.
Trust decisions follow a person to a new device through the vault's pins (`export_pins` / `import_pins`, see
[The vault](root-identity.md#the-vault)) and through [device sync](device-sync.md#pins-and-profile-keys).

## Credential validation

A member's credential is judged in one place, `validation.rs`:

- **`certificate_of(credential, signature_key)`** reads the certificate out of a credential. It checks that the
  certificate is well formed, is about *this leaf's* signature key, and verifies (canonical ids included). Only
  `BasicCredential`s are accepted.
- **`CredentialValidator`** is the trait: `validate(&self, credential, signature_key) -> Result<DeviceCertificate>`.
- **`PinnedIdentityValidator`** is the default rule. It runs `certificate_of`, then pins the certificate's identity key
  for that user. A user seen for the first time is pinned there and then (**trust on first use**). A user whose key
  differs from the pin is refused with `CryptoError::IdentityChanged`.

### What `Session` checks

`Session` validates every device it meets, including those it did not add itself:

| Where | What is checked |
|---|---|
| `add_members` | Each key package's leaf, before anything is committed |
| `join_from_welcome` | Every member of the staged group, before it is joined |
| `join_by_external_commit` | Every existing member of the group joined, other than the device itself. On a refusal the group is deleted again, since OpenMLS has already stored it |
| `process` | The sender of an application message. In an incoming commit, every added device, every updated leaf and the committer's new leaf |

Both joins let this person's own leaves under [another key](#replacing-the-identity) pass. What a refusal in `process`
costs is described under [Refused after decryption](#refused-after-decryption).

### The validator seam

`CredentialValidator` is a trait so that a plugin, or a stricter deployment, can add rules of its own, such as requiring
every identity to be verified before a member may be added.

**Today the default is fixed.** `Session::validator()` builds a `PinnedIdentityValidator` directly, and the bridge has
no way to supply another, so a custom rule means changing `session.rs`. To turn the trait into a real plugin seam, the
validator has to become injectable: a `Session` constructor or setter taking a `Box<dyn CredentialValidator>`, then a
bridge hook.

## Changed identity keys

`IdentityChanged` is never resolved silently. It carries what the client needs to put the change in front of the user
and to accept it: `IdentityChanged { user_id, pinned_key, presented_key }`.

- `pinned_key` is the key this device trusted until now. It is empty if the device has no pin, which the bridge reports
  as none.
- `presented_key` is the key the certificate in front of it carried.

The client shows the safety number for each. On acceptance it passes exactly `presented_key` to
`accept_changed_identity`. A different key releases and clears nothing.

### Pins

Pins live in the encrypted [local store](local-store.md#identity-pins) (`rd_peer_identities`).

- `pin_identity` pins on first sight and returns the pin in force. A different key for a pinned user is refused and
  **changes nothing**.
- `replace_identity` accepts a changed key. It is the only way to move a pin, and it resets `verified`. The client calls
  it, through `Session::accept_changed_identity`, only after the user has looked at the new safety number.
- `mark_verified` records that the user compared safety numbers and they matched. It needs the exact key, so it cannot
  confirm a key that has since changed.

A user's **own** identity key is pinned and marked verified when the identity is installed, and again when a
[staged identity](#replacing-the-identity) is committed, which replaces the pin. Nothing else moves it:

- `accept_changed_identity` refuses any other key for this device's own user (`Verification`).
- `import_pins` passes it over, and so does [device sync](device-sync.md#pins-and-profile-keys).
- `pending_identity_changes` never lists it.
- Opening a store puts it back to the device's own key if it is anything else.

### Refused after decryption

OpenMLS decrypts a message, and **spends its key**, before `process` gets to check who sent it: the ratchet update is
already stored when `process_message` returns. A refusal at that point cannot be retried, so what happens depends on
what was refused.

**An application message from a changed identity is held.** `receive_message` writes its plaintext and metadata to
`rd_held_messages`, with the identity key the sender's certificate carried. That table is in the same SQLCipher store as
the message cache ([Held messages](local-store.md#held-messages)). It then returns `IdentityChanged`, as it does every
time that message is asked for again.

`Session::accept_changed_identity(user_id, identity_key)` replaces the pin and moves every message held for that user
*under that key* into the message cache. From then on `cached_messages` and `receive_message` return them. The call
returns how many it released (the bridge drops the count). What the person's other devices offered under that key was
passed over until then, so those devices are compared with from the start again
([Device sync](device-sync.md#changed-keys)).

Messages held under any other key stay held. If the user never accepts a change, its messages stay held until the group
is deleted (`delete_group`) or the store is. Only the [time limits](local-store.md#forgetting-on-time) that apply to
every message erase them earlier.

**Any other refusal of an application message** is `Verification`, and nothing is held: a certificate that does not
verify, a sender not in the group, or this device's own user under another identity key. The user could not reverse any
of these.

**A commit that fails any check** (`IdentityChanged` or `Verification`) **takes the device out of the group.** The
commit cannot be processed again and every later commit builds on it, so the group would be stuck at that epoch for
good. `process` deletes the group and its `pending_commit.<hex>` record before returning the error, and keeps its
cached and held messages. The caller rejoins by external commit after the user decides. The join validates every member
again, so it is refused with the same error until the change is accepted.

`Session::process` on its own has no message id, so it cannot hold an application message. It returns the error and the
plaintext is lost, which is why channel messages go through `receive_message`.

### Pending changes survive a restart

A held message, or a group left because of a changed key, is a decision the user has not made yet, and the app can be
closed before they make it. The core writes both down in the same SQLCipher store, and
`Session::pending_identity_changes()` lists them (bridged as `CryptoSession.pending_identity_changes`):

| Field | Meaning |
|---|---|
| `user_id`, `presented_key` | One entry per user and key they presented |
| `pinned_key` | The key pinned for them now, if any |
| `held_messages`, `held_group_ids` | How many of their messages are held under that key, and in which groups |
| `left_group_ids` | The groups this device left (or was refused joining) because of that key |

The held part is read from `rd_held_messages`. The left part comes from `rd_identity_left_groups`
([Local store](local-store.md#groups-left-for-a-changed-identity)). `process` writes it when it takes the device out of
a group for a refused commit, and `join_by_external_commit` / `join_from_welcome` write it when a join is refused. Only
an `IdentityChanged` about somebody else is recorded. A `Verification` failure, or another key for this device's own
user, is not something the user could reverse.

An entry ends in one of three ways:

- **The key is accepted.** `accept_changed_identity(user_id, presented_key)` replaces the pin, releases the held
  messages and clears the left-group records for that user and key, in that order. A failure part way leaves something
  still pending, and accepting again finishes the job. Accepting clears the record, so **read `left_group_ids` first**
  to know which groups to join again (the client does, inside its serial group queue). A rejoin that never happens is
  only postponed: the next use of the channel joins it, as for any channel the device is not in.
- **The group is joined again** (`join_by_external_commit`, `join_from_welcome`) **or created** (`create_group`). The
  device is in it, so the record is stale.
- **The group is deleted** (`delete_group`, through `delete_group_messages`). `reset_group` keeps the record, because
  the device is about to rejoin and the join will refuse again until the key is accepted.

Nothing here accepts a key. Listing and recording only report the decision that is waiting.

## Safety numbers

`safety_number(user_a, key_a, user_b, key_b)` returns the **60 digits** two users read to each other, or scan as a QR
code, to confirm that neither identity key was swapped in transit. Both sides compute the same digits whatever the
argument order, because the two halves are ordered by user id.

Each half is Signal's construction. SHA-512 over `0x0000 ‖ identity key ‖ user id` is iterated to **5200** rounds in
all, each later round hashing the previous digest with the identity key. The first 30 bytes are read as six 5-byte
groups, each reduced modulo 100,000 to five digits.

## Session binding

A session on the server is **bound** by a device key, which proves the session runs on a device that holds the key.
`Session::sign_session_challenge(nonce)` signs `"raindrop/session-binding/v1\n" ‖ nonce` with the device's signature key
(plain Ed25519; a test pins this). The server checks it against the device key in the certificate it stored. The prefix
makes the signature good for nothing else. The server side, including which actions need a bound session, is in the
server's [E2EE doc](../../RaindropServer/docs/e2ee.md).

## Replacing the identity

When a person replaces their root ([Root identity](root-identity.md#replacing-the-identity)), their new identity key
differs from the one every contact has pinned. Contacts meet `IdentityChanged`, as for any changed key, and decide for
themselves.

On the person's own device, `Session::stage_identity_from_root_for` prepares the new certificate beside the old, and
`commit_staged_identity` switches once the server has accepted it. A commit keeps the message cache, held messages and
pins. It resets every group's MLS state, since the device's place in each was the old identity's, and the caller joins
each again.

A device knows its own identity key for certain, so **any leaf with its own user id and another identity key is one to
remove**. Nothing has to be recorded, and a freshly paired device knows it too.

- A join lets such leaves pass, where a contact's changed key is refused. Those old devices stay in a channel's group
  until somebody commits their removal, and that may have to be this device.
- The caller removes them (`retired_members`, then `remove_members`) before it sends.
- Nothing sent *from* such a leaf is accepted, and neither is a commit that adds one.
- The key staged on this device does not count as an old one. Leaves under it are the person's new devices, so they are
  not listed for removal, and until the commit a join past them is refused.
