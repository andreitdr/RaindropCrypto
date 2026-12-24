# Local store

Each device keeps one encrypted database per server profile. Code: `store.rs` (Raindrop's own tables),
`provider.rs` (the OpenMLS storage in the same file), and the client's `CryptoStores` for where the file
and key live.

It holds everything a device must never lose to a stolen disk or a backup of the app's data folder: its
private keys, the MLS group state, the identity keys it has pinned for other users, the
**decrypted message cache**, the **held messages** waiting on a trust decision, and the
**search index** made from the cache. It also keeps the log by which a person's devices
[keep their caches the same](device-sync.md).

## Opening it

`Store::open(path, key)` (and `Session::open`, which opens the store and the MLS provider):

- **SQLCipher**, keyed with a **raw 32-byte key** (`PRAGMA key = "x'<hex>'"`), not a passphrase. SQLCipher
  then skips its own PBKDF2, which would only slow every open for a key that is already random.
- The key is only checked when a page is first read, so `open_connection` reads `sqlite_master` right away
  and a wrong key comes back as **`CryptoError::StoreLocked`** rather than a failure somewhere later.
- The 5-second busy timeout is set **before** that first read, so a brief lock from another connection
  waits instead of failing. Only SQLite's "file is not a database" (a wrong key) becomes `StoreLocked`;
  any other failure (busy, I/O) is `CryptoError::Store` with the detail.
- Then `journal_mode = WAL`, `foreign_keys = ON`, `secure_delete = ON`.
- The key type is `StoreKey = Zeroizing<[u8; 32]>`. The **client** keeps the key in the platform
  keystore (`flutter_secure_storage`), never beside the file. This crate never chooses or stores it.

**Two connections, one file.** OpenMLS's storage provider owns one connection and `Store` another; WAL
mode lets them coexist. `RaindropProvider` serialises OpenMLS's stored values as JSON (`JsonCodec`) and
runs the storage crate's own migrations on open.

SQLCipher's crypto library is chosen per target in `crates/raindrop_crypto/Cargo.toml`: CommonCrypto
on Apple platforms, and a vendored OpenSSL elsewhere so Android, Linux and Windows builds need nothing
installed. `rusqlite` stays on the same major version as `openmls_sqlite_storage`, so both use the one
SQLCipher build.

## Tables

`Store::open` creates what is missing (`CREATE TABLE IF NOT EXISTS`); there is no migration mechanism for
Raindrop's own tables, so a column added to an existing table would need a guarded `ALTER`. A new table
(like `rd_held_messages` and `rd_identity_left_groups`) is simply created the next time an older store is opened.

### The meta table

`rd_meta(key TEXT PRIMARY KEY, value BLOB)` holds this device's own secrets and settings
(`get_meta` / `put_meta` / `delete_meta`; reads come back `Zeroizing`).

| Key | Value |
|---|---|
| `identity.user_id` | The user's id |
| `identity.device_id` | This device's id |
| `identity.device_signature_public` | The device signature public key (its private half is in the MLS storage) |
| `identity.device_certificate` | The certificate bytes |
| `staged.device_signature_public`, `staged.device_certificate` | The identity that will take this one's place once the server accepts it; deleted on commit or discard (`stage_identity_from_root_for`) |
| `pending_commit.<group id in hex>` | SHA-256 of the exact bytes of this device's pending commit for that group, while it is pending. Written by `add_members`, `remove_members` and `self_update`; deleted on merge, discard, `reset_group`, `delete_group`, and when another member's commit takes the epoch. See [Groups & messages](groups-and-messages.md#commits-and-epochs) |

`swap_meta(put, delete)` writes and deletes several keys in one transaction: all of it happens or none.
Committing a staged identity uses it to switch the four `identity.*` keys at once.

`Session::open` deletes the keys older builds kept here and nothing reads any more: `identity.uik_secret`
(the account's identity secret, now derived from the root secret when a device certifies itself, and not
stored) and `link.offer`, `link.exchange_secret` and `link.code_secret` (an unfinished device link).

### Identity pins

`rd_peer_identities(user_id PK, identity_key, verified, first_seen)`: other users' identity keys as this
device pinned them. See [Identity & trust](identity-and-trust.md#pins).

### The message cache

`rd_messages(group_id, message_id, sender_user_id, sender_device_id, epoch, sent_at, payload,
PK(group_id, message_id))`, indexed on `(group_id, sent_at)`.

**This is the only copy of the plaintext.** MLS deletes each epoch's keys once it moves on, so the
ciphertext cannot be decrypted a second time.

- `put_message` is `INSERT OR IGNORE`: a message can only be decrypted once, so a second arrival is an
  echo and the first copy is kept.
- `messages(group_id, before_unix_ms, limit)` returns the newest `limit` messages sent before a time (or
  the newest overall), **newest first**, ordered by `(sent_at, message_id)` descending. It is what the
  client's `cachedMessages` reads.
- `payload` is the inner message in its wire encoding. The client decodes it; the core never does.
- `delete_message` and `delete_group_messages` remove plaintext when a message or its channel is deleted,
  from this table and from the held messages alike. `delete_message` is for a message deleted on the
  server and leaves a tombstone (`rd_forgotten`) so the person's other devices delete it too and none brings
  it back. `delete_group_messages` is about this device only: it spreads nothing, and until the device is in
  the channel again it takes nothing for it from other devices
  ([Device sync](device-sync.md#what-does-not-follow)). `Session::reset_group` deliberately does **not** call
  them: a device that drops its MLS state to rejoin keeps the cache, which is the only copy of its history. With `secure_delete` on, the freed pages are
  overwritten. Both also take the message out of the [search index](#the-search-index), and remove its
  [expiry](#forgetting-on-time) and its [origin](#syncing-between-a-persons-devices), in the same transaction.

- `last_received(group_id)` is when the newest message this device read or sent itself in a group was sent.
  A message another device handed over (`rd_synced`) does not count, so it cannot make the client think
  it is up to date and skip older messages whose keys are about to go. The client's missed-message
  fetch uses it.

### Profile keys

`rd_profile_keys(user_id PK, key, learned_at)`: other members' profile keys, learned from their messages.
`remember_profile_key` upserts and returns whether the key is new; `profile_key` reads it. See
[Root identity](root-identity.md#profiles).

### Held messages

`rd_held_messages(group_id, message_id, sender_user_id, sender_device_id, sender_identity_key, epoch,
sent_at, payload, PK(group_id, message_id))`, indexed on `(sender_user_id, sender_identity_key)`.

Messages MLS decrypted (spending their key) whose sender's identity key no longer matched the pin, kept
for the user's decision instead of lost; see [Identity & trust](identity-and-trust.md#refused-after-decryption).
The same columns as the message cache plus the identity key the sender's certificate carried. It is in
the same SQLCipher file, so held plaintext is exactly as protected as cached plaintext.

- `hold_message` is `INSERT OR IGNORE`, like `put_message`. What a held message was decrypted from is written down
  with it (`rd_message_origins`), and stays under its id when it is released.
- `held_message_origin(group_id, message_id)` says whether a message is held, from whom and under which
  identity key, so `receive_message` answers `IdentityChanged` (with both keys) again rather than trying
  MLS a second time.
- `held_messages(group_id)` lists a group's held messages, oldest first.
- `release_held_messages(user_id, identity_key)` moves every message held for that user under that key
  into `rd_messages`, in one transaction, and returns how many; `Session::accept_changed_identity` calls
  it. Rows under any other key stay. The same transaction has every peer's log read from the start again, since
  messages under that key were passed over ([Device sync](device-sync.md#changed-keys)).
  The messages it moves are queued for the search index, oldest first, by the trigger on `rd_messages`.
- A message is never in both tables: none is taken from another device while it is held, and
  `withhold_synced` takes such a copy out as it holds what this device read.
- A held message is forgotten with the cache's rules (see [Forgetting on time](#forgetting-on-time)) and
  otherwise stays. `delete_message`, `delete_group_messages` (and so `delete_group`) and
  deleting the store remove them; `reset_group` leaves them.

### Forgetting on time

Code: `expiry.rs`. A message in a channel whose messages disappear carries the time the server removes it, and
the cache is the only copy of its plaintext on this device, so this is where it goes.
`rd_message_expiry(group_id, message_id, expires_at PK(group_id, message_id))` holds those times in Unix
milliseconds, with an index on `expires_at`. It is in the same SQLCipher file and is created by `Store::open`.

- `set_message_expiry(group_id, message_id, expires_at_unix_ms)` records a time; recording it again replaces
  it. It works for an update (an edit or a reaction) as well as a message.
- `forget_expired(now_unix_ms)` erases every message whose time is at or before `now`, and returns how many.
- `forget_sent_before(unix_ms)` erases every cached or held message sent before a time, whether or not it has an
  expiry, and returns how many. It is for a person who wants the device to keep less, and nothing brings the
  messages back: the server's copy is ciphertext this device can no longer open.
- `has_messages()` says whether the store holds any cached or held message: all `forget_sent_before` could ever
  erase. The client asks it before taking a shorter "Keep messages" from another device without a question.
- Both erase the message, its held copy, its search entry, its expiry and its origin in one transaction, in batches
  of 500 until none is left. `delete_message` and `delete_group_messages` remove expiry rows too.

### The search index

Code: `search.rs`. The server cannot search messages it cannot read, so the index is here, in the same
file and under the same key as the message cache it is made from. It is created by `search::create` when
`Store::open` runs.

| Table | Holds |
|---|---|
| `rd_search` | An FTS5 table with columns `text` and `files`, tokenizer `unicode61 remove_diacritics 2`, and `secure-delete` on so that what is removed is overwritten, not left in the index |
| `rd_search_docs` | One row per indexed message: group, message id, the MLS-proven sender, the server time, and the edit that set its current text (`edit_id`, `edited_at`) |
| `rd_search_queue` | Cached messages not read for searching yet, in the order they arrived |
| `rd_search_edits` | The edits read so far and the message each one is for, so an edit read before its message is applied when the message arrives |

**The core cannot read a payload** (it is the client's encoding). So the client reads, and the store
makes sure it misses nothing:

- An `AFTER INSERT` trigger on `rd_messages` queues every message that enters the cache, whatever path it
  took (`put_message`, `release_held_messages`).
- The first time a store gets the index, the existing cache is queued as well, oldest first, so a
  message comes before its edits. Stores from before search get indexed this way.
- `search_pending(limit)` returns queued messages (as `CachedMessage`). The client decodes them and hands
  back `SearchEntry` values to `index_for_search`, which indexes them and takes them off the queue, all or
  none. A `SearchEntry` is a message (text and file names), an edit (the message it is for and the new
  text), or nothing (a reaction, or a payload the client cannot read). Who sent a message and when comes
  from the cache, not from the client.
- Nothing runs in the background. The client does this just before a search.

**Edits.** An edit replaces a message's indexed text only if the same MLS-proven user sent both, in the
same channel, and the edit is not older than the one already applied. The channel is the first 16 bytes
of the group id, so any generation of the channel's group counts. An edit cannot leave a message with
no text and no files.

**Deleting.** `delete_message` and `delete_group_messages` remove the message from the index in the same
transaction as the cache. Deleting an edit queues the message it had changed to be read again, so the
previous text, or an earlier edit, applies. A word that was deleted or edited away is not found. Rust
tests and the client's end-to-end test check this.

**Searching.** `search(query, channels, limit, offset)`:

- Every whitespace-separated word must match a word, or the start of one. Case and accents make no
  difference.
- Each word is quoted, so nothing typed is FTS syntax. At most 16 words are used; a query with no
  letters or digits finds nothing.
- Results are limited to the channels given (16-byte channel ids), newest first.
- The snippet marks each matching word between U+0001 and U+0002 (`MATCH_START`, `MATCH_END`).

**Limits.** Only messages this device has decrypted are indexed. The tokenizer does not split CJK text, so
it matches only from the start of a token. The file name is indexed; the file's content is not.

### Groups left for a changed identity

`rd_identity_left_groups(group_id, user_id, presented_key, recorded_at, PK(group_id, user_id))`: the groups
this device is out of **because** a member's commit was refused (or a join was refused) for
`IdentityChanged`, with the key the member presented. One row per group and user; a second refusal for the
same pair replaces the key, since the user may have changed it again. It is how the list of groups to join
again after the user accepts a key survives a restart, and it is in the same SQLCipher file.

- `record_left_group(group_id, user_id, presented_key, now)` upserts. `Session` calls it when it refuses
  a commit (after `reset_group`) and when a join is refused; nothing else writes it.
- `clear_left_groups(user_id, presented_key)` removes the rows for that user under that key, called by
  `Session::accept_changed_identity`. Rows under another key stay.
- `forget_left_group(group_id)` removes a group's rows: a successful join, `create_group`, and
  `delete_group_messages` (so `delete_group`). `reset_group` leaves them.
- `pending_identity_changes()` joins them with `rd_held_messages` (grouped by sender, key and group) and
  the pin from `rd_peer_identities`, into one `PendingIdentityChange` per user and key. All queries are
  parameterised.

### Syncing between a person's devices

Code: `sync.rs`, created by `Store::open` like the tables above (an older store is given them, and its
existing messages, pins and profile keys are put in the log, oldest first). Full description in
[Device sync](device-sync.md).

| Table | Holds |
|---|---|
| `rd_sync_log` | What changed here, each under the next number of a sequence: messages that entered the cache, deletions on the server, pins and profile keys. Filled by triggers. The sequence is `AUTOINCREMENT`, and the head a peer is told is `sqlite_sequence.seq`, the highest number ever given out, which does not fall when the newest rows go |
| `rd_sync_positions` | `(peer_key, store_id, received)`: how far this store has read the log of the store with that random id (`sync.store_id` in `rd_meta`) as shown by the device with that 32-byte sync key, which it proved in the handshake. At most 64 stores per key. Replaces `rd_sync_peers` (by store id alone), which an older store has dropped when it opens |
| `rd_forgotten` | Tombstones of messages deleted on the server. Kept for good |
| `rd_synced` | Cached messages another device handed over and this one has not read itself |
| `rd_message_origins` | `(group_id, message_id, ciphertext_sha256, sender_identity_key, sender_certificate)`: the SHA-256 of the exact ciphertext a cached or held message was decrypted from, here or on the device that handed it over, and the user identity key its sender was proven to have there (`NULL` when not known). Written in the same transaction as the message and removed wherever it is. A message this device sent has one too (`remember_sent` is given the ciphertext, and the key is this person's own); one from before the table or before that was done has none. It is how `receive_message` tells the ciphertext of a synced copy from another the server serves under its id, and how a device refuses another's copy of a message under a key it has not accepted. `sender_certificate` points into `rd_sender_certificates` (`NULL` when not known) |
| `rd_sender_certificates` | `(id, certificate)`: the sending devices' certificates, each kept once. `Session::sender_certificates` reads them for attestation checks; for an older message without one it takes the certificate that device has in the group now, if it is there under one key only |
| `rd_sync_refused` | Channels this device was taken out of, for which it takes nothing from other devices |

## What the file looks like on disk

Nothing readable: a test checks that the SQLite header and a marker value are absent from both the
database file and its WAL. A wrong key is refused, and the right key still opens it.

## Where the file and key live

Not this crate's concern, but for orientation: the client keeps the store at
`<app support>/crypto/raindrop-<serverId>.db`, with its key as `server.<id>.dbkey` in `SecureStore`, and
deletes both when a server is forgotten. See the client's [crypto doc](../../RaindropClient/docs/crypto.md).
