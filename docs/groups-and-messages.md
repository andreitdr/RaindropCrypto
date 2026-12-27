# Groups & messages

Everything a device does with MLS goes through [`Session`](architecture-overview.md#how-a-session-is-used)
(`session.rs`). This page covers groups, commits, joining, and encrypting and receiving messages.

## Contents

- [Status](#status)
- [Groups](#groups)
  - [Group ids](#group-ids)
  - [Group settings](#group-settings)
  - [Key packages](#key-packages)
- [Commits and epochs](#commits-and-epochs)
  - [Recognising the device's own commit](#recognising-the-devices-own-commit)
  - [Calls that change a group](#calls-that-change-a-group)
- [Joining](#joining)
  - [External joins](#external-joins)
- [Sending and receiving](#sending-and-receiving)
  - [`encrypt` and `remember_sent`](#encrypt-and-remember_sent)
  - [`process`](#process)
  - [`receive_message`](#receive_message)
  - [Attestations and sender certificates](#attestations-and-sender-certificates)
  - [Why there is a message cache](#why-there-is-a-message-cache)
- [Exported secrets](#exported-secrets)
- [Replacing a broken group](#replacing-a-broken-group)
- [Resetting and deleting](#resetting-and-deleting)

## Status

The Rust side is complete and covered by tests, and it is [in use end to end](README.md#quick-facts). In the client,
`ChannelGroups` drives each channel's group and `E2eeApi` carries its commits, Welcomes, key packages and group infos to
the server's [MLS delivery service](../../RaindropServer/docs/e2ee.md#the-delivery-service). See the client's
[crypto doc](../../RaindropClient/docs/crypto.md).

## Groups

### Group ids

**Raindrop uses one MLS group per channel** at a time. The group id is the channel's UUID as 16 big-endian bytes, the
same as the server's `Guid.ToByteArray(bigEndian: true)`. The client builds it with `groupIdForChannel`.

A channel whose group could no longer be followed is given a new one, a new **generation**
([Replacing a broken group](#replacing-a-broken-group)). Its id is those 16 bytes followed by the generation as 8
big-endian bytes. Generation 0 keeps the plain 16.

`Session` takes group ids as opaque bytes, so to its MLS code a new generation is just another group. The
[message cache](local-store.md#the-message-cache) is keyed by group id, so each generation's history stays under its own.
Only [search](local-store.md#the-search-index) and [device sync](device-sync.md#what-does-not-follow) read the first 16
bytes, to treat all generations of a channel alike.

### Group settings

| Setting | Value | Why |
|---|---|---|
| Ciphersuite | `CIPHERSUITE` = `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` | MLS's mandatory-to-implement suite, in one constant so a post-quantum suite can arrive as a new group parameter |
| Padding | 256 bytes | Messages are padded to a multiple of this, so their size says less about what they contain |
| Max past epochs | 2 | A message sent just before a commit still decrypts when it arrives just after. Small on purpose: every kept epoch is forward secrecy postponed |
| Ratchet tree extension | on | Welcomes and group infos carry the tree, so a joiner needs nothing else |
| Wire format policy | Mixed in, ciphertext out | Outgoing messages are always encrypted; incoming may be either |

### Key packages

`generate_key_packages(count, last_resort)` makes `count` one-time key packages, for the server to hand out so others can
add this device while it is offline. Pass `last_resort` for the single reusable one the server falls back to when the
one-time ones run out. Each embeds this device's credential, and so its certificate, and is wrapped as an `MLSMessage`,
which is the form the delivery service checks for.

## Commits and epochs

Any change to a group (adding or removing devices, rotating keys) produces a **pending commit**:

```rust
pub struct PendingCommit {
    pub commit: Vec<u8>,          // for everyone already in the group
    pub welcome: Option<Vec<u8>>, // for the devices the commit adds, if any
    pub epoch_after: u64,         // the epoch once merged
}
```

The caller sends it to the server, which accepts **exactly one commit per epoch**:

1. The server accepts: call `merge_pending_commit`, which returns the new epoch.
2. Another commit won: call `discard_pending_commit`, `process` the winning commit, and retry if the change is still
   needed.
3. The server fans the device's own commit back out: `process` recognises it and merges it, so either path works. This
   holds **only if it is the commit this device still holds as pending.**

### Recognising the device's own commit

OpenMLS reports a commit as this device's own (`OwnPrivateMessage`) from the encrypted sender data alone. That data is
not authenticated: any member can derive those keys and forge it, and the author cannot decrypt its own commit to check.

So `add_members`, `remove_members` and `self_update` record the SHA-256 of the exact commit bytes they return, under the
`pending_commit.<group id>` meta key ([Local store](local-store.md#the-meta-table)). `process` merges an "own" commit only
when a commit is pending **and** the SHA-256 of the message as received matches, compared in constant time. The record
goes with the pending commit. It is deleted by `merge_pending_commit`, `discard_pending_commit`, `reset_group` and
`delete_group`, when an echoed own commit merges, and when another member's commit takes the epoch.

Any other "own" commit is **`CryptoError::ResyncRequired`**. Nothing is merged, the epoch is unchanged, and a different
commit that is pending stays pending. Two cases reach it:

- The server stored the commit but answered with an error, so the device discarded it and the group moved on without it.
- A member forged it.

Either way the local group can no longer follow the server's. The caller calls `reset_group`, which keeps the cached
messages ([Resetting and deleting](#resetting-and-deleting)), and rejoins (the client by external commit). Own application
messages are unaffected and still return `OwnMessage`.

### Calls that change a group

| Call | Produces |
|---|---|
| `add_members(group_id, key_packages)` | A commit and a welcome. Every key package's certificate is checked (and its user pinned) before anything is committed |
| `remove_members(group_id, leaf_indices)` | A commit removing devices by leaf index. Their keys stop working at the next epoch |
| `self_update(group_id)` | A commit rotating this device's keys, moving everyone to a new epoch. Used to rekey calls when somebody leaves, and periodically |

All three clear the group's proposal store before committing, so a commit only ever carries the proposals this device
made for it. When to rotate is the client's choice
([Rotating a device's own keys](../../RaindropClient/docs/crypto.md#rotating-a-devices-own-keys)).

`members(group_id)` lists every device in the group as a `GroupMember { leaf_index, user_id, device_id }`, with the user
and device read from the certificate. `retired_members(group_id)` lists the leaves that are this person's own devices
from before they [replaced their identity](identity-and-trust.md#replacing-the-identity).

## Joining

| Call | For |
|---|---|
| `join_from_welcome(welcome)` | A device that was added. Every member of the staged group is validated first. Returns the group id |
| `join_by_external_commit(expected_group_id, group_info)` | A device joining by itself, with nobody online to add it. Returns the group id and a `PendingCommit` to send. The server only accepts this from a device allowed in the channel |
| `group_info(group_id)` | The signed group state an external joiner needs. Upload it after every commit this device merges |

### External joins

`join_by_external_commit` takes the group id the caller means to join, because the group info comes from the server,
which must not choose the group.

- A group info for a different group is refused with `Verification` before anything is built.
- A group this device already holds is refused with `Store`, so a join can never overwrite it.
- OpenMLS stores **and merges** the group as it builds the commit, so the group is at its new epoch before the server
  has seen the commit. Every existing member is validated after that. If any fails (`IdentityChanged`, `Verification`),
  the group is deleted again before the error returns, so a group built on a server-supplied ratchet tree is never left
  in storage.
- `epoch_after` is the epoch the device is already at (`epoch(group_id)` returns the same number). Once the server
  accepts the commit, the caller's `merge_pending_commit` leaves the MLS group as it is and returns that epoch again. It
  is still needed, because it lets the store take the channel's history from other devices.
- If the server refuses the commit (another one won the epoch), call `reset_group` and join again from the newer group
  info. Do not call `delete_group`: the device may hold history from an earlier membership.

## Sending and receiving

### `encrypt` and `remember_sent`

`encrypt(group_id, payload)` encrypts an application payload for everyone in the group. The payload is opaque bytes, and
its encoding is the client's business.

`remember_sent(group_id, message_id, sent_at_unix_ms, message, payload)` stores this device's own message, which it cannot
decrypt from the server's echo. `message` is the exact MLS application message that was sent. Its SHA-256 is kept as the
message's origin with this person's own identity key and this device's certificate, as for a message read from a
ciphertext ([Device sync](device-sync.md#hashes-keys-and-certificates)). The epoch is the one the message says
(`peek_group`), not the group's now. Bytes that are not an application message of `group_id` are `Verification`. Nothing
is stored for a message that [was already deleted](device-sync.md#deletion).

### `process`

`process(message)` handles one message from the group's delivery stream and returns `(group_id, Incoming)`:

| `Incoming` | Meaning |
|---|---|
| `Application { sender, epoch, payload }` | Somebody's message. The sender is identified from the *validated certificate*, not from anything the message claims |
| `Commit { epoch, added, removed, removed_self }` | A commit moved the group on. It was validated and merged before returning. `removed_self` means this device is no longer in the group |
| `Proposal` | Never returned (see below) |
| `OwnMessage { epoch }` | This device's own application message echoed back. Its plaintext is already in the cache |

- Raindrop changes a group only by commit. A standalone proposal, including an external join proposal from a non-member,
  is refused with `Verification` and never stored. The `Proposal` variant is kept only so the bridge's `ProcessedKind`
  does not change.
- An own commit this device does not hold as pending is refused with `ResyncRequired`
  ([above](#recognising-the-devices-own-commit)).
- **A commit that fails validation (`IdentityChanged`, `Verification`) deletes the group** before the error returns,
  with its `pending_commit.<hex>` record but not its cached messages. MLS spent the key that decrypted it, so the group
  could never move past it. Refusing a commit is leaving the group. Rejoin by external commit once the cause is dealt
  with; for a changed identity, that is once the user has accepted it, since the join validates every member again.
- An application message refused for its sender's changed identity is `IdentityChanged`, and from `process` its plaintext
  is lost. `receive_message` holds it instead. See
  [Identity & trust](identity-and-trust.md#refused-after-decryption).
- `process` does **not** write to the cache.

### `receive_message`

`receive_message(message_id, sent_at_unix_ms, message)` is the call for a channel message. It decrypts the message, writes
the plaintext to the [message cache](local-store.md#the-message-cache) and returns the `CachedMessage`.

- A message already in the cache is returned from there without touching MLS, which would refuse to decrypt it a second
  time. The exception is a copy that came from another of the person's devices
  ([below](#why-there-is-a-message-cache)).
- Anything that is not an application message (a commit, say) is `Verification`, before the cache or MLS is looked at, so
  a server cannot slip a commit in under a message id. Commits go through `process`.
- `None` is left for this device's own application message, which MLS cannot decrypt.
- A message from a sender whose identity key changed is **held** (`rd_held_messages`, see
  [Local store](local-store.md#held-messages)). It returns `IdentityChanged`, now and every time it is asked for again,
  until `accept_changed_identity` moves it into the cache.
- A message that another of the person's devices already reported deleted is decrypted and returned but never stored
  ([Deletion](device-sync.md#deletion)).

### Attestations and sender certificates

A device signs what it sends so that a recipient can later prove to moderators who wrote it.
`sign_message_attestation(canonical)` signs a message, and `sign_message_attestation_v2(canonical)` one that carries
files. `verify_message_attestation(certificate, canonical, signature, with_files)` checks a signature the way the server
does before it takes a report. What the canonical bytes hold is in
[Wire contracts](wire-contracts.md#message-attestation).

The certificate to check against comes from `sender_certificates(messages)`. For each message it gives the certificate
MLS proved when the message was decrypted, or the one another of the person's devices handed over with it. A message from
before certificates were kept gets that of the same device in the group now, if it is there under one key only.
Otherwise the answer is `None`. The bridge puts the certificate on each `CachedMessage` it returns.

### Why there is a message cache

MLS deletes each epoch's keys once the group moves on, which is what forward secrecy means. Ciphertext fetched again from
the server later can no longer be decrypted, so **the cache is the only copy of the plaintext** and history is read from
it. The plaintext is kept in the same encrypted database as the device's private keys, so losing the store loses the
history. Signing in again on a new device (with the recovery words, or by pairing) brings back the identity, not old
messages ("History is forward-only").

The one other source is another device of the same person, which can hand over what it holds
([Device sync](device-sync.md)). Such a message is the other device's word and is marked as synced. `receive_message`
still decrypts it once with MLS when the message is for the current epoch or one of the last ones the group keeps, so the
sender's ratchet keeps step, and what MLS reads replaces the copy. It does so only for the ciphertext the copy came from,
told by its hash, so the server cannot have another message take its place. The details, including what is checked when
no hash is known, are under [Reading a synced copy](device-sync.md#reading-a-synced-copy).

If the sender's identity key turns out to be one this device has not accepted, the copy leaves the cache. The message is
held and returns `IdentityChanged`, as if no device had handed it over ([Device sync](device-sync.md#changed-keys)).

`create_group`, `join_from_welcome` and `merge_pending_commit` also tell the store the device is in the channel again,
which lets it take that channel's history from other devices.

## Exported secrets

`export_secret(group_id, label, context, length)` derives a secret that every member of the group can compute for the
*current epoch* and nobody else can. A voice call gets its media key this way. `label` separates uses, and `context` binds
it further. The secret depends on the epoch, so it changes whenever the group is rekeyed. That is what makes a call's key
rotate when somebody leaves.

## Replacing a broken group

The delivery service cannot read a commit, so it accepts one that no member can process: garbage that does not decrypt,
or a commit adding a device whose certificate does not verify. The core does this with it:

- A commit that does not decrypt or parse is refused (`Mls`/`Malformed`, reaching the client as
  `CryptoFailureKind::Other`/`Malformed`) and **changes nothing**. The group stays at its epoch, so every later `process`
  of the log stops at the same commit.
- A commit that fails validation (`Verification`) resets the group, as [above](#process).

Neither is recoverable inside the group, because every later commit builds on the broken one. The client
(`ChannelGroups`, see [Recovering a group](../../RaindropClient/docs/crypto.md#recovering-a-group)) resets its copy and
tries once to rejoin from the published group info. If that fails it reports the commit to the server, which starts a new
generation of the channel's group (see the server's
[Recovering a broken group](../../RaindropServer/docs/e2ee.md#recovering-a-broken-group)).

The core has no special case for this. The client calls `create_group` for the new id, or `join_by_external_commit` /
`join_from_welcome` into it with every member validated, and `reset_group` on the old one, which keeps its cached
messages. A new generation is trusted no more than any new group.

`ResyncRequired` and `IdentityChanged` do not mean a broken group. The first is this device's own copy falling behind
(reset and rejoin), and the second is the user's decision.

## Resetting and deleting

Two calls drop a group. They differ in whether the cached plaintext, [the only copy there is](#why-there-is-a-message-cache),
goes with it.

**`reset_group(group_id)`** drops the MLS group state, forgets the pending-commit record, and **keeps the cached and held
messages**. It does nothing if the group is not held. Use it whenever the device is going to rejoin: after a
`ResyncRequired`, when the server says the device is too far behind, after a refused or failed external join (including
`epoch_conflict`), or after a lost group-creation race. The deletion `process` does on refusing a commit is also a
`reset_group`.

Rejoining afterwards (`join_by_external_commit`, `join_from_welcome`) works over the surviving cache. `receive_message`
answers a cached message id from the cache, and `put_message` is `INSERT OR IGNORE`, so a message that reappears collides
with nothing.

**`delete_group(group_id)`** is `reset_group` plus `delete_group_messages`. The group is gone for this device for good
(the channel was deleted, or this device was removed from it), so its cached and held messages go too.

`Store::delete_message` and `delete_group_messages` remove plaintext and what is kept about it, without touching MLS state
([Deleting messages](local-store.md#deleting-messages)). The bridge exposes the first as `forgetMessage`. Messages that
disappear are erased by time instead, see [Forgetting on time](local-store.md#forgetting-on-time).
