# Device sync

How the paired devices of one person hand each other their message history. Pairing gives a new device the root, so it can
sign in to every server, but MLS gives a device that joins later nothing from before. The message cache is the only copy
of a message's plaintext ([Local store](local-store.md#the-message-cache)), so history can only come from another device
that has it.

Two modules in this crate make that possible, and the client does the rest
([its doc](../../RaindropClient/docs/device-sync.md)):

- **`sync.rs`** compares two stores of one person on one server and moves what one lacks.
- **`channel.rs`** is the encrypted connection two of that person's devices talk over.

Neither does networking. The core turns a store into bytes and bytes into a store, and the client carries them over a TCP
connection on the network the devices share. No server, relay, STUN or other third party takes part.

## Contents

- [Comparing two stores (`sync.rs`)](#comparing-two-stores-syncrs)
  - [The log](#the-log)
  - [Positions in a peer's log](#positions-in-a-peers-log)
  - [One step](#one-step)
  - [Where an offer starts and ends](#where-an-offer-starts-and-ends)
  - [Positions forgotten in the middle of a step](#positions-forgotten-in-the-middle-of-a-step)
  - [A fresh start](#a-fresh-start)
- [What goes over](#what-goes-over)
  - [Formats](#formats)
  - [Hashes, keys and certificates](#hashes-keys-and-certificates)
  - [What an entry must be](#what-an-entry-must-be)
- [Taking in what a peer sends](#taking-in-what-a-peer-sends)
  - [A synced message is the other device's word](#a-synced-message-is-the-other-devices-word)
  - [Reading a synced copy](#reading-a-synced-copy)
  - [Changed keys](#changed-keys)
  - [What a lying device can do](#what-a-lying-device-can-do)
  - [Deletion](#deletion)
  - [What does not follow](#what-does-not-follow)
  - [Pins and profile keys](#pins-and-profile-keys)
- [The encrypted connection (`channel.rs`)](#the-encrypted-connection-channelrs)
  - [The pre-shared key](#the-pre-shared-key)
  - [One key a day](#one-key-a-day)
  - [A key per install](#a-key-per-install)
  - [The discovery tag](#the-discovery-tag)
  - [Tickets](#tickets)
  - [On the wire](#on-the-wire)
- [The bridge](#the-bridge)
- [Tests](#tests)
- [Limits](#limits)

## Comparing two stores (`sync.rs`)

### The log

Triggers write down every message that enters the cache, every message deleted on the server, every identity pin and every
profile key, each under the next number of a sequence (`rd_sync_log`). A message is logged again when its expiry time is
set or changed, and a pin or profile key when it changes. The tables are listed in
[Local store](local-store.md#syncing-between-a-persons-devices).

A store from before syncing is given the log with its existing contents in it: pins, then profile keys, then messages,
oldest first.

**The head** (`Store::sync_head`) is the highest position the log has ever given out (`sqlite_sequence`), not `MAX(seq)`.
Rows leave the log (a message erased when its time is up), and a head that fell would put a peer that had read them ahead
of it for no reason. With this, a peer's position above the head means one thing: the store went back to an older copy of
its file (a device backup), kept its id, and gives the same positions out again for new entries. A peer that had read
further would pass over all of those for good.

### Positions in a peer's log

A store remembers how far it has read each peer's log (`rd_sync_positions`), by the **sync key** the peer proved in the
Noise handshake (32 bytes) and the peer's random **store id** (`sync.store_id` in `rd_meta`, 16 bytes).

The store id alone is not enough, because it is only what the peer says in its offer. A hostile approved device could name
another device's store and a high position, and that device's history would be passed over for good. Under its own key it
can only move its own positions. A store that is made again has another id, so a peer's old position is never applied to
it.

- `Store::sync_received(peer_key, store_id)` and `Store::sync_apply(peer_key, ...)`, and the `Session` and bridge
  versions, refuse a key that is not 32 bytes (`Malformed`).
- One key keeps positions for at most 64 stores (`MAX_STORES_PER_PEER`). Past that the oldest of that key goes, and its
  store is read again from 0, which costs only the work of passing over what is held. This was chosen over refusing the
  offer because it needs no new failure for the client to handle, and a person's real devices never get near it.
- A store from an earlier build had `rd_sync_peers`. Opening it drops that table and creates `rd_sync_positions`, so every
  peer is read again from 0 once.

### One step

A step is always driven by the side that wants to learn something:

1. `Store::sync_offer` on the peer: what came after a position, as names and times, without content.
2. `Store::sync_want` here: which of those this store lacks and would take. `None` when it needs none.
3. `Store::sync_records` on the peer: the content of those.
4. `Store::sync_apply` here: takes both in and moves the position, in one transaction. A step cut short changed nothing
   and is asked for again.

An offer names at most 2000 entries and about 1 MiB of content (one message larger than that is offered alone), so every
step is bounded. `sync_records` refuses a want whose numbers do not strictly rise, or whose content would pass that 1 MiB
when it already holds a message, since an honest want never does.

`SyncLimits` says what a store takes: nothing whose time is up, and nothing sent before `keep_since_unix_ms` for a person
whose devices keep less. Expiry times travel with the messages, and the earlier of two settles on both.

`Session::sync_offer` and `Session::sync_apply` do the same but leave this person's own pin out, because every device of
theirs makes that one itself.

### Where an offer starts and ends

**The end.** When the log has nothing more after `after` (fewer rows than a step holds, and the step was not cut short by
size), `last_seq` is the head, not the last row's position, and `more` is false. The position settles at the head in that
step, however many rows at the end of the log are gone. `sync_offer` with `after` above the head answers the same way (no
entries, `more == false`, `last_seq` = head), which on its own brings the reader's position down to the head.

`sync_apply` writes the position as the offer says, up or down (never a `MAX`), but only when the offer continues from
what is kept ([below](#positions-forgotten-in-the-middle-of-a-step)).

**The start.** `read_offer` refuses an entry at or below `after` or above `last_seq`. It also refuses a `last_seq` below
`after` unless the offer has no entries and `more` is false. That is the one honest case, a store restored from an older
copy whose head is lower than what was asked for.

### Positions forgotten in the middle of a step

`sync_restart` forgets every position. It is called by `sync_accept` (when the channel had been refused), by
`release_held_messages`, and by the client when it keeps messages for longer.

If it runs between `sync_offer` and `sync_apply`, the offer was asked for from a position that is no longer kept. Writing
its `last_seq` would put back a high position, and what was passed over would never be offered again. `sync_apply`
therefore takes the entries in all the same, but moves the position only when `after` is not above the stored one.
Otherwise the stored position stays, `SyncApplied.received` is that position and `SyncApplied.more` is true, so the caller
goes on from `received` and does not take itself to be level.

A reader that asks from 0 although its position is higher still moves the position to `last_seq` (`after` is not above
it). A head below the position is settled this way.

### A fresh start

A reader that sees a peer's head below its own position for that peer must ask again from 0, since positions in between
mean other entries now. The client does this
([its doc](../../RaindropClient/docs/device-sync.md#reading-the-other-devices-log)).
Everything it already holds is passed over by name: a row lookup per entry, no content asked for.

A hostile peer that lies about its head, or restarts the reader this way, gains nothing but that work. It can only move
the positions kept for its own key, and what comes in is bounded and checked as in any step.

## What goes over

### Formats

All three blobs begin with a four-byte magic and a version byte, `1`. Numbers are big-endian. Anything that does not parse
is `Malformed`.

```text
offer    "RDSO" | version | store_id: 16 | after: u64 | last_seq: u64 | more: u8 | count: u32 | entries
entry    seq: u64 | kind: u8 | ...
           1 message    short group_id | short message_id | sent_at: i64 | has_expiry: u8 | expires_at: i64
           2 forgotten  short group_id | short message_id | forgotten_at: i64
           3 pin        short user_id | short identity_key | verified: u8 | first_seen: i64
           4 profile    short user_id | short key | learned_at: i64
want     "RDSW" | version | count: u32 | seq: u64 ...
records  "RDSR" | version | count: u32 | (seq: u64 | short sender_user_id | short sender_device_id
                                         | epoch: u64 | hash | sender_key
                                         | certificate_length: u16 | certificate | length: u32 | payload) ...
```

- A `short` is a `u8` length and that many bytes. A reader takes 1 to 64 bytes (`MAX_ID`) for an id, group id or key.
- A `hash` is a SHA-256 and a `sender_key` an Ed25519 user identity key. Each is written as a `short` of exactly 32 bytes,
  or an empty one (length 0) when it is not known. No other length is taken.
- `after` is the position `sync_offer` was asked for.
- `more`, `has_expiry` and `verified` are 0 or 1.
- A count is at most 2000.
- A `certificate` is at most 1024 bytes, and length 0 means none.
- A `sender_key` or a certificate without a `hash` makes the record malformed.

The format version is still 1, since no release has shipped it.

### Hashes, keys and certificates

The `hash` is of the exact ciphertext the message was decrypted from, by the device that decrypted it
(`rd_message_origins`). The `sender_key` is the identity key MLS proved its sender's certificate to be under then.

For a message a device sent itself, `remember_sent` is given the exact MLS bytes it sent and writes their hash, with this
person's own identity key. It takes the epoch from the ciphertext's cleartext framing (`peek_group`), not from the group
now, since a commit may have landed in between. It refuses bytes that are not an application message of that group
(`Verification`).

Both are empty only for a message from before this was written down. `sync_apply` keeps them, so they go on to the next
device.

The `certificate` is the sending device's, which the message's attestation is checked against
([Wire contracts](wire-contracts.md#message-attestation)). The sender leaves out one longer than 1024 bytes. `sync_apply`
takes the message but drops a certificate that does not verify, or is for another user, device or identity key than the
record names.

### What an entry must be

A message comes in only as the offer named it, and only if the store would still take it. Entries that do not fit are
passed over so that the rest of the step still comes in and the position moves past them:

- **Ids.** An offer passes over an entry whose id or group id is empty or longer than 64 bytes. `sync_records` leaves out
  a message whose sender ids are not that short.
- **Pins and profile keys** must also have a canonical user id (`identity::check_id`) and a key of exactly 32 bytes. An
  offer passes over one that does not fit, and `sync_apply` passes over one that comes in (a peer on an older build may
  still hold it) without failing the step. Such an entry is never stored.
- **Times.** A message entry whose `sent_at`, or `expires_at` if it has one, is outside `0..=253402300799999` (the end of
  year 9999, `MAX_TIME_MS`) is passed over by `sync_offer`, `sync_want` and `sync_apply`, so it is not passed on either. A
  far past time would have "keep messages for N days" erase the message early, and a far future one would keep it for ever
  and distort the order and `last_received`. A server can give any time for a message, so one such message must not stop
  sync for good.

## Taking in what a peer sends

### A synced message is the other device's word

A message from a peer is marked in `rd_synced`. What this device has read for itself decides how far back it looks for
messages it has not, so `Store::last_received` ignores synced rows. Taking a synced one for its own would make the client
pass over older messages whose keys are about to go.

### Reading a synced copy

MLS still runs once for a synced row, on its own ciphertext. When `Session::receive_message` gets a message whose cached
copy is synced, and the message is for the current epoch or one of the last ones the group still keeps, it decrypts it
anyway. The sender's ratchet has to keep step (OpenMLS follows at most 1000 messages ahead), and what MLS reads here wins
over the copy.

Success replaces the copy, clears the mark and writes down the hash of what was decrypted. The time becomes the server's
too: `receive_message` is given `sent_at_unix_ms`, and the message comes back with that, not the peer's.
`Store::confirm_synced` replaces the row when the sender, epoch, time or payload differs. Its expiry time stays, being in
a table of its own. Anything other than success leaves the copy as it is, except a
[changed key](#a-copy-read-here-under-a-key-this-device-refuses). Once a device's keys for a message are gone, the copy
stays what the other device said, its time included, because MLS cannot prove it again.

**The server does not choose what a copy is replaced with.** It decides which ciphertext it serves under an id. Without a
check it could put a new message in the place of an old one, and the new one, its key spent, could not be read under its
own id. Before MLS is touched, the ciphertext must be the one the copy is of:

- If the copy has a hash, the hash of what was served must be the same.
- If it has none, the epochs must be the same, and what MLS reads is taken only if the sender it proves is the copy's user
  and device. This is weaker. Another message of the same device in the same epoch passes, and one of another sender's in
  that epoch is not taken but its key is spent.

### Changed keys

A contact's identity key is pinned on each device, and a person who accepts a changed one does so there only. What one
device accepted, another may still refuse.

A synced message is therefore not taken when its `sender_key` is known, this device has another key pinned for that
sender, and the message is not older than that pin (`Store::refuses_sender`, the one place this is decided). The person's
own messages are exempt, since they may have replaced their identity.

- **Why the age matters.** Once a person has accepted a new key, what the contact said under the former one is still their
  history. A device that has the new pin must take it, and so must a new device that gets the pin first.
  `replace_identity` sets `first_seen` to the time of acceptance, and a pin entry carries it. It is in seconds and
  `sent_at` in milliseconds, so a message from the very second of the pin counts as newer.
- **Passed over, not held.** The key is only the peer's word. Held, it would become a question to the person
  ([Identity & trust](identity-and-trust.md#pending-changes-survive-a-restart)), so a hostile device could have them asked
  to accept a key of its choosing. Only a key MLS has proven on this device raises that question.
- **It comes in later.** Accepting a key here (`Session::accept_changed_identity`) forgets the positions in every peer's
  log in the same transaction as it releases the held messages, so all of it is compared again.
- **A held message is not taken from a peer**, nor asked for. This device has read it, and its sender's key is still to be
  accepted here. Only its expiry time is taken, so that it goes on time.

#### A copy read here under a key this device refuses

When MLS reads a synced copy's own ciphertext and the sender's key is not the pinned one, the key is proven, so the
message is treated as a fresh one. In one transaction `Store::withhold_synced` takes the copy out of the cache, the search
and the log, along with its mark, and holds what MLS read. `receive_message` returns `IdentityChanged`. The expiry time
stays. Once the key is accepted the message comes back as one read here, in the log anew.

A copy older than the pin (by the later of the peer's time and the server's) stays as it is. It also stays marked as
synced, because nothing this device read has taken its place, so it does not move `last_received`.

### What a lying device can do

An approved device that gives a false hash or sender keeps its false copy from being corrected, where without the hash
check MLS would have corrected it. That is its word, as for any message whose keys are gone.

It reaches no other message, with one limit. Each message passed over this way is one the sender's ratchet is not moved on
for, so more than 1000 of one sender in one epoch leave that sender's later messages unreadable here until the group's
next commit. Another device can still hand those over.

It can also leave out a `sender_key`, or give the pinned one or an early time, and so have its copy shown. The check is
for what honest devices disagree on.

### Deletion

`Store::delete_message` (a message deleted on the server) leaves a tombstone in `rd_forgotten`, kept for good, and the
deletion is passed on. Without it, a device that missed the deletion would bring the message back. No tombstone is written
for an id the format cannot carry (empty or longer than 64 bytes), since the log could never pass it on. A message held
under such an id is still erased.

**A tombstone can arrive before the message does.** Another device of the person deletes the message, and this one hears by
sync before the chat server delivers it.

- `Session::receive_message` still decrypts such a message, so the sender's keys keep step, and returns it.
- `put_decrypted` and `hold_decrypted` write nothing for an id in `rd_forgotten` (no message, held copy or origin), and
  `remember_sent` stores nothing for one either. The message is then not in the cache, the search or any later offer.
- Asking again fails to decrypt, since MLS reads a message once. A server that still lists a deleted message gets an
  unreadable one, never a resurrected one.
- A message from a changed identity still gives `IdentityChanged`, but is not held, so there is nothing to release.

No tombstone exists for a row that is there (`forget_for_good` erases it, and `sync_apply` takes nothing forgotten), so
`confirm_synced` needs no check.

### What does not follow

`Store::delete_group_messages` (the channel was deleted, or this device is no longer in it) is about this device. It
leaves nothing in the log and puts the channel in `rd_sync_refused`, so nothing for it is taken from other devices until
the device is in it again. The channel is the first 16 bytes of the group id, so this holds for every generation of its
group.

`create_group`, `join_from_welcome` and `merge_pending_commit` lift the refusal and have every peer compared again from the
start. An external join lifts it through `merge_pending_commit`, so only once the server let the device in.

Messages forgotten on time are not passed on either, because every device has the same times.

### Pins and profile keys

A pin comes in only for a person this device has not met, and may arrive marked verified (the person verified it on
another of their devices). "Verified" is carried with a new pin, and onto a pin with the same key. A pin is never replaced,
so syncing cannot make a device accept a changed key.

A profile key replaces one learned earlier. If both were learned at the same time the larger wins, so both devices settle
on one.

## The encrypted connection (`channel.rs`)

The channel is `Noise_XXpsk0_25519_ChaChaPoly_SHA256`, through the [`snow`](https://crates.io/crates/snow) crate. It needs
0.10.3 or later, the first release with the fixes for a retried handshake reusing a nonce and for malformed keys. The
prologue is `raindrop/device-sync/v1\n`.

A `Channel` does no networking. It takes the bytes that arrived and returns the bytes to send. It works once: after any
error it is finished, so nothing is sent twice under one nonce.

### The pre-shared key

`RootSecret::sync_psk(day)` derives the pre-shared key from the root and the day (HKDF, context
`raindrop/device-sync/psk/v1\n`, then the day as a `u32`: days since 1970, UTC). The first handshake message is already
encrypted under it, so whoever lacks the root cannot begin one, gets no answer, and learns nothing about who listens.

### One key a day

A first message can be recorded on one network and sent again on any other, and whatever answers it is one of this person's
devices. Under one key for as long as the root lives, that would work for good.

- `Channel::dial` uses today's key.
- `Channel::listen` takes yesterday's, today's and tomorrow's, for clocks either side of midnight. It prepares a responder
  for each, and the first message leaves the one it fits. The other two are dropped at once.
- Both take the day from this device's clock when they are called, so make a channel when its connection arrives, not
  before. `dial_on` and `listen_on` are given the day.
- A message that fits none of the three is refused as a stranger's is, with no answer, whether it was right on another day
  or never.

**What remains.** A recorded first message is answered by a device whose date is the one it was made on, the day before or
the day after, and by no other. Each answer is new, since both sides make a fresh Noise ephemeral. The answer opens
nothing. Finishing the handshake needs the ephemeral private key of the device that made the first message, which a recorder
does not have. The answering device's static key is encrypted under that exchange, so the answer names nobody.

### A key per install

`new_key` makes a static X25519 key that stays on the device, and the handshake proves it to the other side. **The root
alone is deliberately not enough**, because a lost device has it too. `Channel::peer_key` says which key the other side
proved. The caller must compare it with the devices the person approved before saying anything.

### The discovery tag

`RootSecret::sync_tag(day)` (context `raindrop/device-sync/tag/v1\n`, days since 1970) is 8 bytes a device announces on the
network. It says nothing to anybody else, not even that it is the same person as the day before. It is bound to the day as
the pre-shared key is, under a context of its own, so it says nothing of the key.

### Tickets

`new_ticket` makes a 16-byte secret that lets a device whose key is not known yet introduce itself once. It travels inside
the sealed [pairing approval](root-identity.md#pairing-a-device).

### On the wire

A Noise message is sent as a `u16` length and then the message. A frame is a `u32` length and then the caller's bytes,
split over as many Noise messages as it takes, at most 16 MiB (`MAX_FRAME`). A handshake message over 256 bytes is refused
early.

The frames themselves are RaindropProto's [`device_sync.proto`](../../RaindropProto/raindrop/v1/device_sync.proto). No
server sees them.

## The bridge

`api/device_sync.rs` has `SyncChannel` (`dial`, `listen`, `opening`, `receive`, `send`), `new_sync_key`, `new_sync_ticket`
and `sync_tag`. `receive` returns the frames, the bytes to send back and, once the channel is open, the other side's
`peer_key`.

`CryptoSession` has `sync_store_id`, `sync_head`, `sync_received`, `sync_restart`, `sync_offer`, `sync_want`,
`sync_records`, `sync_apply` and `last_received`. Positions cross as `i64`. `sync_received` and `sync_apply` take the
peer's 32-byte sync key first.

## Tests

`tests/device_sync.rs` (30) drives paired devices with real MLS.

History and reading:

- A paired device reads what was sent before it existed.
- A newer synced message does not make an older one look read.
- A long absence made good by sync does not lose the sender.
- What a device can read itself stands over its peer's copy.
- The server's time replaces a peer's once a copy is read here, and a copy that cannot be read keeps the peer's.

What the server serves under an id:

- Another ciphertext served under a copy's id changes nothing and costs no message. This is also tested for one of the same
  device and epoch, for a copy without a hash from another sender or epoch, for another message of the same device and
  epoch served under a sent one's id, and for a message that was held first.
- A sent message is remembered with the epoch its ciphertext says, and only as an application message of its group.
- A commit served as a message is refused.

Peers, channels and deletion:

- A peer that lies about some messages costs no other.
- A time no clock gives is passed over and the rest of the step comes in.
- A device taken out of a channel neither erases nor regains its history until it is back in, and an external join takes
  history back only once it stands.
- A message deleted on another device before the server delivers it is read but never stored, also from a changed identity,
  and a sent one is not remembered.
- A synced message brings its sender's certificate and passes it on, while an altered one or another device's is dropped.

A contact whose identity key changed:

- What one device accepted does not bring in messages another refuses until it accepts the key too.
- Messages under the former key come in all the same, also to a device that has the new pin first.
- A copy read here under a refused key is held until it is accepted, unless it is older than the pin.
- A key a peer makes up raises no question.

The unit tests in `sync.rs` (50) cover the steps, bounds, deletion, pins, expiry, the hashes and the senders' keys. They
also check that positions are kept per peer key: a key naming another's store moves nothing of it, the limit per key, a
restart, a 32-byte key only, and a store with the old `rd_sync_peers` table opening.

Those in `channel.rs` (10) cover the handshake under each of the three days' keys, a first message recorded two days before,
strangers, damaged and reordered messages, and the key and the tag, with fixed values for both.

## Limits

- The two devices must be on the same network and both running. The core knows nothing of that.
- Two devices whose dates (UTC) are more than a day apart do not connect, nor recognise each other's discovery tag, until
  the clock that is wrong is put right.
- For up to a day either side, a recorded first message still tells whoever sends it again that one of the person's devices
  is there ([One key a day](#one-key-a-day)).
- Files are not copied. A message carries each file's key, and the server still has the file.
- Synced history is the other device's word. A hostile approved device can send false copies and, with more than 1000 false
  records for one sender, make that sender's next messages unreadable here until the group's next change
  ([What a lying device can do](#what-a-lying-device-can-do)).
- The core cannot tell a thief's device from the person's: whoever holds the root and an approved key is let in. Which keys
  are approved, and the only cure (*Replace my identity*), are the client's
  ([its limits](../../RaindropClient/docs/device-sync.md#limits)).
- Not tried on real phones, on Android, on Windows or Linux discovery, or on an installed macOS release.
