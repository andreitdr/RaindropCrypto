# Local store

Each device keeps one encrypted database per server profile. This page covers how it is opened, what each table holds,
and how messages are searched and forgotten.

Code: `store.rs` (Raindrop's own tables), `provider.rs` (the OpenMLS storage in the same file), `search.rs`, `expiry.rs`,
`profile.rs` and `sync.rs` (the tables of each), and the client's `CryptoStores` for where the file and key live.

## Contents

- [What it holds](#what-it-holds)
- [The database file](#the-database-file)
  - [Opening it](#opening-it)
  - [What the file looks like on disk](#what-the-file-looks-like-on-disk)
  - [Where the file and key live](#where-the-file-and-key-live)
- [Tables](#tables)
  - [Older stores](#older-stores)
  - [The meta table](#the-meta-table)
  - [Identity pins](#identity-pins)
  - [Profile keys](#profile-keys)
  - [Groups left for a changed identity](#groups-left-for-a-changed-identity)
  - [Syncing between a person's devices](#syncing-between-a-persons-devices)
- [Messages](#messages)
  - [The message cache](#the-message-cache)
  - [Held messages](#held-messages)
  - [Deleting messages](#deleting-messages)
  - [Forgetting on time](#forgetting-on-time)
- [The search index](#the-search-index)
  - [How messages get into it](#how-messages-get-into-it)
  - [Edits and deletions](#edits-and-deletions)
  - [Searching](#searching)
  - [Limits](#limits)

## What it holds

The store holds everything a device must never lose to a stolen disk or a backup of the app's data folder:

- its private keys and the MLS group state;
- the identity keys it has pinned for other users;
- the **decrypted message cache**, the **held messages** waiting on a trust decision, and the **search index** made from
  the cache;
- the log by which a person's devices [keep their caches the same](device-sync.md).

## The database file

### Opening it

`Store::open(path, key)` opens the store. `Session::open` opens the store and the MLS provider.

- The file is **SQLCipher**, keyed with a **raw 32-byte key** (`PRAGMA key = "x'<hex>'"`), not a passphrase. SQLCipher
  then skips its own PBKDF2, which would only slow every open for a key that is already random.
- The key is only checked when a page is first read, so `open_connection` reads `sqlite_master` right away. A wrong key
  comes back as **`CryptoError::StoreLocked`** there, not as a failure somewhere later.
- The 5-second busy timeout is set **before** that first read, so a brief lock from another connection waits instead of
  failing. Only SQLite's "file is not a database" (a wrong key) becomes `StoreLocked`. Any other failure (busy, I/O) is
  `CryptoError::Store` with the detail.
- Then come `journal_mode = WAL`, `foreign_keys = ON` and `secure_delete = ON`.
- The key type is `StoreKey = Zeroizing<[u8; 32]>`. This crate never chooses or stores the key.

**There are two connections to one file.** OpenMLS's storage provider owns one and `Store` another, and WAL mode lets them
coexist. `RaindropProvider` serialises OpenMLS's stored values as JSON (`JsonCodec`) and runs the storage crate's own
migrations on open. OpenMLS has no call that lists its groups, so when a
[staged identity](root-identity.md#the-staged-identity) is committed, `Store` reads the group ids straight from
`openmls_group_data` and empties `openmls_key_packages`.

SQLCipher's crypto library is chosen per target in `crates/raindrop_crypto/Cargo.toml`: CommonCrypto on Apple platforms,
and a vendored OpenSSL elsewhere so Android, Linux and Windows builds need nothing installed. `rusqlite` stays on the
same major version as `openmls_sqlite_storage`, so both use the one SQLCipher build.

### What the file looks like on disk

Nothing in it is readable. A test checks that the SQLite header and a marker value are absent from both the database file
and its WAL. A wrong key is refused, and the right key still opens it afterwards.

### Where the file and key live

That is the client's concern. It keeps the store at `<app support>/crypto/raindrop-<serverId>.db`. The key is
`server.<id>.dbkey` in `SecureStore`, which is the platform keystore (`flutter_secure_storage`) and never beside the file.
The client deletes both when a server is forgotten. See its [crypto doc](../../RaindropClient/docs/crypto.md).

## Tables

### Older stores

`Store::open` creates what is missing (`CREATE TABLE IF NOT EXISTS`, or a check first), so a new table simply appears the
next time an older store is opened. Raindrop's own tables have no general migration mechanism. A column added to an existing table needs a guarded `ALTER`, as
`sync::create` does for `rd_message_origins.sender_certificate`.

### The meta table

`rd_meta(key TEXT PRIMARY KEY, value BLOB)` holds this device's own secrets and settings (`get_meta` / `put_meta` /
`delete_meta`; reads come back `Zeroizing`).

| Key | Value |
|---|---|
| `identity.user_id` | The user's id |
| `identity.device_id` | This device's id |
| `identity.device_signature_public` | The device signature public key (its private half is in the MLS storage) |
| `identity.device_certificate` | The certificate bytes |
| `staged.device_signature_public`, `staged.device_certificate` | The identity that will take this one's place once the server accepts it (`stage_identity_from_root_for`). Deleted on commit or discard |
| `pending_commit.<group id in hex>` | SHA-256 of the exact bytes of this device's pending commit for that group, while it is pending. See [Groups & messages](groups-and-messages.md#recognising-the-devices-own-commit) for what writes and deletes it |
| `sync.store_id` | This store's random 16-byte id, which peers keep their position in its [log](device-sync.md#the-log) by |

`swap_meta(put, delete)` writes and deletes several keys in one transaction, all or none. Committing a staged identity
uses it to switch the four `identity.*` keys at once.

`Session::open` deletes the keys older builds kept here and nothing reads any more: `identity.uik_secret` (the account's
identity secret, now derived from the root secret when a device certifies itself, and not stored) and `link.offer`,
`link.exchange_secret` and `link.code_secret` (an unfinished device link).

### Identity pins

`rd_peer_identities(user_id PK, identity_key, verified, first_seen)` holds other users' identity keys as this device
pinned them, and the user's own. See [Identity & trust](identity-and-trust.md#pins).

### Profile keys

`rd_profile_keys(user_id PK, key, learned_at)` holds other members' profile keys, learned from their messages.
`remember_profile_key` upserts and returns whether the key is new. `profile_key` reads it. See
[Root identity](root-identity.md#profiles).

### Groups left for a changed identity

`rd_identity_left_groups(group_id, user_id, presented_key, recorded_at, PK(group_id, user_id))` holds the groups this
device is out of **because** a member's commit, or a join, was refused for `IdentityChanged`, with the key the member
presented. This is how the list of groups to join again after the user accepts a key survives a restart. There is one row
per group and user. A second refusal for the same pair replaces the key, since the user may have changed it again.

- `record_left_group(group_id, user_id, presented_key, now)` upserts. `Session` calls it when it refuses a commit (after
  `reset_group`) and when a join is refused. Nothing else writes the table.
- `clear_left_groups(user_id, presented_key)` removes the rows for that user under that key. It is called by
  `Session::accept_changed_identity`, and rows under another key stay.
- `forget_left_group(group_id)` removes a group's rows, on a successful join, `create_group` and `delete_group_messages`
  (so `delete_group`). `reset_group` leaves them.
- `pending_identity_changes()` joins them with `rd_held_messages` (grouped by sender, key and group) and the pin from
  `rd_peer_identities`, into one `PendingIdentityChange` per user and key. All queries are parameterised.

### Syncing between a person's devices

Code: `sync.rs`. What an older store already holds is put in the log when it is first given one: pins, then profile keys,
then messages, each oldest first. [Device sync](device-sync.md) explains how the tables are used.

| Table | Holds |
|---|---|
| `rd_sync_log` | What changed here, each under the next number of a sequence |
| `rd_sync_positions` | How far this store has read each peer's log |
| `rd_forgotten` | Tombstones of messages deleted on the server, kept for good |
| `rd_synced` | Cached messages another device handed over and this one has not read itself |
| `rd_message_origins` | What each cached or held message was decrypted from |
| `rd_sender_certificates` | The sending devices' certificates, each kept once |
| `rd_sync_refused` | Channels this device was taken out of, for which it takes nothing from other devices |

**`rd_sync_log`** is filled by triggers with messages that entered the cache, deletions on the server, pins and profile
keys. The sequence is `AUTOINCREMENT`, and the head a peer is told is `sqlite_sequence.seq`, the highest number ever given
out, which does not fall when the newest rows go.

**`rd_sync_positions(peer_key, store_id, received)`** says how far this store has read the log of the store with that
random id (`sync.store_id` in its `rd_meta`), as shown by the device with that 32-byte sync key, which it proved in the
handshake. At most 64 stores are kept per key. The table replaces `rd_sync_peers` (by store id alone), which an older
store has dropped when it opens.

**`rd_message_origins(group_id, message_id, ciphertext_sha256, sender_identity_key, sender_certificate)`** holds:

- the SHA-256 of the exact ciphertext the message was decrypted from, here or on the device that handed it over;
- the user identity key its sender was proven to have there (`NULL` when not known);
- a pointer into `rd_sender_certificates` (`NULL` when not known).

The row is written in the same transaction as the message and removed wherever the message is. A message this device sent
has one too, since `remember_sent` is given the ciphertext, and the key is then this person's own. One from before the
table existed, or sent before `remember_sent` did this, has none. The origin is how `receive_message` tells the
ciphertext of a synced copy from another the server serves under its id, and how a device refuses another's copy of a
message under a key it has not accepted.

**`rd_sender_certificates(id, certificate)`** is read by `Session::sender_certificates`
([Groups & messages](groups-and-messages.md#attestations-and-sender-certificates)) for attestation checks.

## Messages

### The message cache

`rd_messages(group_id, message_id, sender_user_id, sender_device_id, epoch, sent_at, payload, PK(group_id, message_id))`,
indexed on `(group_id, sent_at)`.

**This is the only copy of the plaintext.** MLS deletes each epoch's keys once it moves on, so the ciphertext cannot be
decrypted a second time.

- `put_message` is `INSERT OR IGNORE`. A message can only be decrypted once, so a second arrival is an echo and the first
  copy is kept.
- `messages(group_id, before_unix_ms, limit)` returns the newest `limit` messages sent before a time (or the newest
  overall), **newest first**, ordered by `(sent_at, message_id)` descending. The client's `cachedMessages` reads it.
- `payload` is the inner message in its wire encoding. The client decodes it, and the core never does.
- `last_received(group_id)` is when the newest message this device read or sent itself in a group was sent. A message
  another device handed over (`rd_synced`) does not count, so it cannot make the client think it is up to date and skip
  older messages whose keys are about to go. The client's missed-message fetch uses it.

### Held messages

`rd_held_messages(group_id, message_id, sender_user_id, sender_device_id, sender_identity_key, epoch, sent_at, payload,
PK(group_id, message_id))`, indexed on `(sender_user_id, sender_identity_key)`.

These are messages MLS decrypted, spending their key, whose sender's identity key no longer matched the pin. They are
kept for the user's decision ([Identity & trust](identity-and-trust.md#refused-after-decryption)). The columns are those
of the message cache plus the identity key the sender's certificate carried. The table is in the same SQLCipher file, so
held plaintext is exactly as protected as cached plaintext.

- `hold_message` is `INSERT OR IGNORE`, like `put_message`. What a held message was decrypted from is written down with it
  (`rd_message_origins`), and stays under its id when it is released.
- `held_message_origin(group_id, message_id)` says whether a message is held, from whom and under which identity key, so
  `receive_message` can answer `IdentityChanged` (with both keys) again without trying MLS a second time.
- `held_messages(group_id)` lists a group's held messages, oldest first.
- `release_held_messages(user_id, identity_key)` moves every message held for that user under that key into `rd_messages`,
  in one transaction, and returns how many. `Session::accept_changed_identity` calls it. Rows under any other key stay.
  The trigger on `rd_messages` queues the moved messages for the search index, oldest first. The same transaction has
  every peer's log read from the start again, since messages under that key were passed over
  ([Device sync](device-sync.md#changed-keys)).
- A message is never in both tables. None is taken from another device while it is held, and `withhold_synced` takes such
  a copy out as it holds what this device read.
- A held message is forgotten [on time](#forgetting-on-time) like a cached one and otherwise stays. `delete_message`,
  `delete_group_messages` (and so `delete_group`) and deleting the store remove it. `reset_group` leaves it.

### Deleting messages

`delete_message` and `delete_group_messages` remove plaintext when a message or its channel is deleted, from the cache and
the held messages alike. In the same transaction both take the message out of the [search index](#the-search-index) and
remove its [expiry](#forgetting-on-time) and its [origin](#syncing-between-a-persons-devices). With `secure_delete` on,
the freed pages are overwritten.

- `delete_message` is for a message deleted on the server. It leaves a tombstone (`rd_forgotten`) so the person's other
  devices delete it too and none brings it back ([Deletion](device-sync.md#deletion)).
- `delete_group_messages` is about this device only. It spreads nothing, and until the device is in the channel again it
  takes nothing for it from other devices ([Device sync](device-sync.md#what-does-not-follow)).
- `Session::reset_group` deliberately calls **neither**. A device that drops its MLS state to rejoin keeps the cache, which
  is the only copy of its history.

### Forgetting on time

Code: `expiry.rs`. A message in a channel whose messages disappear carries the time the server removes it. The cache is
the only copy of its plaintext on this device, so it has to be erased here too.

`rd_message_expiry(group_id, message_id, expires_at, PK(group_id, message_id))` holds those times in Unix milliseconds,
with an index on `expires_at`. It is in the same SQLCipher file and is created by `Store::open`.

- `set_message_expiry(group_id, message_id, expires_at_unix_ms)` records a time. Recording it again replaces it. It works
  for an update (an edit or a reaction) as well as a message.
- `forget_expired(now_unix_ms)` erases every message whose time is at or before `now`, and returns how many.
- `forget_sent_before(unix_ms)` erases every cached or held message sent before a time, whether or not it has an expiry,
  and returns how many. It is for a person who wants the device to keep less. Nothing brings the messages back, since the
  server's copy is ciphertext this device can no longer open.
- `has_messages()` says whether the store holds any cached or held message, which is all `forget_sent_before` could ever
  erase. The client asks it before taking a shorter "Keep messages" from another device without a question.

`forget_expired` and `forget_sent_before` erase the message, its held copy, its search entry, its expiry and its origin
together, in transactions of 500 messages until none is left.

## The search index

Code: `search.rs`. The server cannot search messages it cannot read, so the index is on the device, in the same file and
under the same key as the message cache it is made from. `search::create` makes it when `Store::open` runs.

| Table | Holds |
|---|---|
| `rd_search` | An FTS5 table with columns `text` and `files`, tokenizer `unicode61 remove_diacritics 2`, and `secure-delete` on so that what is removed is overwritten, not left in the index |
| `rd_search_docs` | One row per indexed message: group, message id, the MLS-proven sender, the server time, and the edit that set its current text (`edit_id`, `edited_at`) |
| `rd_search_queue` | Cached messages not read for searching yet, in the order they arrived |
| `rd_search_edits` | The edits read so far and the message each one is for, so an edit read before its message is applied when the message arrives |

### How messages get into it

**The core cannot read a payload**, which is in the client's encoding. The client does the reading, and the store makes
sure it misses nothing:

- An `AFTER INSERT` trigger on `rd_messages` queues every message that enters the cache, whatever path it took
  (`put_message`, `release_held_messages`).
- The first time a store gets the index, the existing cache is queued as well, oldest first, so a message comes before its
  edits. Stores from before search get indexed this way.
- `search_pending(limit)` returns queued messages (as `CachedMessage`). The client decodes them and hands back
  `SearchEntry` values to `index_for_search`, which indexes them and takes them off the queue, all or none.
- A `SearchEntry` is a message (text and file names), an edit (the message it is for and the new text), or nothing (a
  reaction, or a payload the client cannot read). Who sent a message and when comes from the cache, not from the client.
- Nothing runs in the background. The client does this just before a search.

### Edits and deletions

An edit replaces a message's indexed text only if the same MLS-proven user sent both, in the same channel, and the edit is
not older than the one already applied. The channel is the first 16 bytes of the group id, so any generation of the
channel's group counts. An edit cannot leave a message with no text and no files.

`delete_message` and `delete_group_messages` remove the message from the index in the same transaction as the cache.
Deleting an edit queues the message it had changed to be read again, so the previous text, or an earlier edit, applies. A
word that was deleted or edited away is not found. Rust tests and the client's end-to-end test check this.

### Searching

`search(query, channels, limit, offset)`:

- Every whitespace-separated word must match a word, or the start of one. Case and accents make no difference.
- Each word is quoted, so nothing typed is FTS syntax. At most 16 words are used. A query with no letters or digits finds
  nothing.
- Results are limited to the channels given (16-byte channel ids), newest first.
- The snippet marks each matching word between U+0001 and U+0002 (`MATCH_START`, `MATCH_END`).

### Limits

Only messages this device has in its cache are indexed. The tokenizer does not split CJK text, so it matches only from the
start of a token. The file name is indexed, and the file's content is not.
