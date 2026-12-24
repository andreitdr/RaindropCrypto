//! Keeping the message caches of one person's paired devices the same.
//!
//! The message cache ([`crate::store`]) is the only copy of a message's plaintext on a device, and MLS
//! gives a device that joins later nothing from before. So a paired device hands over what it holds, and
//! afterwards the two compare from time to time. This module is the comparing: it turns a store into
//! bytes for another store of the **same person on the same server**, and takes such bytes in. It
//! does no networking and no encrypting; [`crate::channel`] is what carries the bytes between devices.
//!
//! **The log.** Triggers write down every message that enters the cache, every message deleted on the
//! server, every identity pin and every profile key, each under the next number of a sequence
//! (`rd_sync_log`). A peer remembers how far it has read another store's log, so a comparison only looks at
//! what is new. The log belongs to one file: it has a random id, and a store made again has another, so a
//! peer's old position is never applied to it.
//!
//! **One step** of a comparison, always driven by the side that wants to learn something:
//!
//! 1. [`Store::sync_offer`] on the peer: what came after a position, as names and times, without content.
//! 2. [`Store::sync_want`] here: which of those this store lacks.
//! 3. [`Store::sync_records`] on the peer: the content of those.
//! 4. [`Store::sync_apply`] here: takes both in, and moves the position, in one transaction. A step cut
//!    short changed nothing and is asked for again.
//!
//! An offer names no more than what fits in one answer, so every message here is bounded.
//!
//! **What does not follow from device to device.** A store that was taken out of a group erases its
//! messages ([`Store::delete_group_messages`]); that is about that device, so it leaves no trace in the
//! log and, until the device is in the channel again, nothing for it is taken back in
//! (`rd_sync_refused`). The same goes for messages forgotten on time: every device has the same times.
//! Only a deletion on the server ([`Store::delete_message`]) is passed on, as a tombstone that is kept
//! for good: without it, a device that missed the deletion would bring the message back.
//!
//! **A synced message is the other device's word.** It is marked (`rd_synced`), because what this device
//! has read for itself decides how far back it looks for messages it has not
//! ([`Store::last_received`]): taking a synced one for its own would make it pass over older messages
//! whose keys are about to go. Each message travels with the SHA-256 of the ciphertext it was decrypted
//! from (`rd_message_origins`), so that whoever takes it in can tell that ciphertext from any other the
//! server serves under the same id. With it goes the identity key MLS proved the sender to have, because
//! each device asks the person about a changed key for itself: what one has accepted does not bring in
//! messages another still refuses ([`Store::refuses_sender`]).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::error::{CryptoError, Result};
use crate::identity::{DeviceCertificate, check_id};
use crate::profile::PROFILE_KEY_LENGTH;
use crate::random;
use crate::store::{CachedMessage, HeldMessage, Store};

const OFFER_MAGIC: &[u8; 4] = b"RDSO";
const WANT_MAGIC: &[u8; 4] = b"RDSW";
const RECORDS_MAGIC: &[u8; 4] = b"RDSR";
const VERSION: u8 = 1;

/// The most entries one offer names.
const MAX_ENTRIES: usize = 2000;
/// The most content one offer names, in bytes. A single message larger than this is offered alone.
const MAX_CONTENT: usize = 1024 * 1024;
/// The longest id (a UUID is 36 characters) or group id (24 bytes) taken in.
const MAX_ID: usize = 64;
/// The latest time taken in (the last millisecond of year 9999), in Unix milliseconds. A time outside `0..=` this
/// is not one a clock gives, so the entry is passed over: a far past time would have the message erased early,
/// and a far future one would keep it for ever and distort the order.
const MAX_TIME_MS: i64 = 253_402_300_799_999;
/// Bytes in an identity key, an Ed25519 public key.
const IDENTITY_KEY_LENGTH: usize = 32;

/// Bytes in a store's id.
pub const STORE_ID_LENGTH: usize = 16;

/// Bytes in a SHA-256.
const HASH_LENGTH: usize = 32;

/// The longest device certificate taken in from a peer: a genuine one is some 230 bytes.
const MAX_CERTIFICATE: usize = 1024;

/// What a message was decrypted from, as the device that decrypted it wrote it down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Origin {
    /// SHA-256 of the exact ciphertext.
    pub(crate) hash: [u8; HASH_LENGTH],
    /// The user identity key MLS proved the sender's certificate to be under; `None` when it is not known.
    pub(crate) sender_key: Option<[u8; IDENTITY_KEY_LENGTH]>,
    /// The certificate itself ([`DeviceCertificate::to_bytes`]), which says what the sending device signs with:
    /// what the message's attestation is checked against. `None` when it is not known.
    pub(crate) certificate: Option<Vec<u8>>,
}

impl Origin {
    /// A verified certificate carries a key of the one length there is, so `sender_key` is not lost here.
    pub(crate) fn new(hash: [u8; HASH_LENGTH], sender: &DeviceCertificate) -> Result<Self> {
        Ok(Self {
            hash,
            sender_key: sender.user_identity_key.as_slice().try_into().ok(),
            certificate: Some(sender.to_bytes()?),
        })
    }
}

/// Bytes in a sync key, which a peer's positions are kept under.
const PEER_KEY_LENGTH: usize = 32;

/// How many stores of one peer key a position is kept for. A person has few devices and each syncs one store
/// per server, so more than this is a peer making ids up, not stores met.
const MAX_STORES_PER_PEER: i64 = 64;

const META_STORE_ID: &str = "sync.store_id";

const MESSAGE: u8 = 1;
const FORGOTTEN: u8 = 2;
const PIN: u8 = 3;
const PROFILE_KEY: u8 = 4;

/// A channel's MLS groups share the first bytes of their ids: the channel's own.
const CHANNEL_ID_LENGTH: usize = 16;

/// Creates what syncing needs in a store that has not had it, and puts what is already in the store in the
/// log, oldest message first.
pub(crate) fn create(connection: &mut Connection) -> Result<()> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let exists = transaction
        .query_row("SELECT 1 FROM sqlite_master WHERE name = 'rd_sync_log'", [], |_| Ok(()))
        .optional()?
        .is_some();
    if !exists {
        // In a trigger, the conflict clause of the statement that fired it takes the place of the trigger's
        // own, so these delete and insert rather than `INSERT OR REPLACE`.
        transaction.execute_batch(
            "CREATE TABLE rd_sync_log (
                 seq      INTEGER PRIMARY KEY AUTOINCREMENT,
                 kind     INTEGER NOT NULL,
                 group_id BLOB NOT NULL,
                 item_id  TEXT NOT NULL,
                 UNIQUE (kind, group_id, item_id)
             );
             CREATE TABLE rd_forgotten (
                 group_id     BLOB NOT NULL,
                 message_id   TEXT NOT NULL,
                 forgotten_at INTEGER NOT NULL,
                 PRIMARY KEY (group_id, message_id)
             );
             CREATE TABLE rd_synced (
                 group_id   BLOB NOT NULL,
                 message_id TEXT NOT NULL,
                 PRIMARY KEY (group_id, message_id)
             );
             CREATE TABLE rd_sync_refused (
                 channel_id BLOB PRIMARY KEY
             );

             CREATE TRIGGER rd_messages_sync_added AFTER INSERT ON rd_messages BEGIN
                 DELETE FROM rd_sync_log WHERE kind = 1 AND group_id = new.group_id AND item_id = new.message_id;
                 INSERT INTO rd_sync_log (kind, group_id, item_id) VALUES (1, new.group_id, new.message_id);
             END;
             CREATE TRIGGER rd_messages_sync_removed AFTER DELETE ON rd_messages BEGIN
                 DELETE FROM rd_sync_log WHERE kind = 1 AND group_id = old.group_id AND item_id = old.message_id;
                 DELETE FROM rd_synced WHERE group_id = old.group_id AND message_id = old.message_id;
             END;

             CREATE TRIGGER rd_expiry_sync_added AFTER INSERT ON rd_message_expiry BEGIN
                 DELETE FROM rd_sync_log WHERE kind = 1 AND group_id = new.group_id AND item_id = new.message_id;
                 INSERT INTO rd_sync_log (kind, group_id, item_id)
                     SELECT 1, group_id, message_id FROM rd_messages
                     WHERE group_id = new.group_id AND message_id = new.message_id;
             END;
             CREATE TRIGGER rd_expiry_sync_changed AFTER UPDATE ON rd_message_expiry
             WHEN old.expires_at IS NOT new.expires_at BEGIN
                 DELETE FROM rd_sync_log WHERE kind = 1 AND group_id = new.group_id AND item_id = new.message_id;
                 INSERT INTO rd_sync_log (kind, group_id, item_id)
                     SELECT 1, group_id, message_id FROM rd_messages
                     WHERE group_id = new.group_id AND message_id = new.message_id;
             END;

             CREATE TRIGGER rd_forgotten_sync_added AFTER INSERT ON rd_forgotten BEGIN
                 INSERT INTO rd_sync_log (kind, group_id, item_id) VALUES (2, new.group_id, new.message_id);
             END;

             CREATE TRIGGER rd_pins_sync_added AFTER INSERT ON rd_peer_identities BEGIN
                 DELETE FROM rd_sync_log WHERE kind = 3 AND group_id = x'' AND item_id = new.user_id;
                 INSERT INTO rd_sync_log (kind, group_id, item_id) VALUES (3, x'', new.user_id);
             END;
             CREATE TRIGGER rd_pins_sync_changed AFTER UPDATE ON rd_peer_identities
             WHEN old.identity_key IS NOT new.identity_key OR old.verified IS NOT new.verified BEGIN
                 DELETE FROM rd_sync_log WHERE kind = 3 AND group_id = x'' AND item_id = new.user_id;
                 INSERT INTO rd_sync_log (kind, group_id, item_id) VALUES (3, x'', new.user_id);
             END;

             CREATE TRIGGER rd_profile_keys_sync_added AFTER INSERT ON rd_profile_keys BEGIN
                 DELETE FROM rd_sync_log WHERE kind = 4 AND group_id = x'' AND item_id = new.user_id;
                 INSERT INTO rd_sync_log (kind, group_id, item_id) VALUES (4, x'', new.user_id);
             END;
             CREATE TRIGGER rd_profile_keys_sync_changed AFTER UPDATE ON rd_profile_keys
             WHEN old.key IS NOT new.key BEGIN
                 DELETE FROM rd_sync_log WHERE kind = 4 AND group_id = x'' AND item_id = new.user_id;
                 INSERT INTO rd_sync_log (kind, group_id, item_id) VALUES (4, x'', new.user_id);
             END;

             INSERT INTO rd_sync_log (kind, group_id, item_id)
                 SELECT 3, x'', user_id FROM rd_peer_identities ORDER BY first_seen, user_id;
             INSERT INTO rd_sync_log (kind, group_id, item_id)
                 SELECT 4, x'', user_id FROM rd_profile_keys ORDER BY learned_at, user_id;
             INSERT INTO rd_sync_log (kind, group_id, item_id)
                 SELECT 1, group_id, message_id FROM rd_messages ORDER BY sent_at, message_id;",
        )?;
        transaction.execute(
            "INSERT OR REPLACE INTO rd_meta (key, value) VALUES (?1, ?2)",
            params![META_STORE_ID, random::bytes::<STORE_ID_LENGTH>().as_slice()],
        )?;
    }
    // Apart from the rest: a store may have the log from a build that did not know this table.
    transaction.execute_batch(
        "CREATE TABLE IF NOT EXISTS rd_message_origins (
             group_id            BLOB NOT NULL,
             message_id          TEXT NOT NULL,
             ciphertext_sha256   BLOB NOT NULL,
             sender_identity_key BLOB,
             sender_certificate  INTEGER,
             PRIMARY KEY (group_id, message_id)
         );
         -- Each certificate once, however many messages came under it.
         CREATE TABLE IF NOT EXISTS rd_sender_certificates (
             id          INTEGER PRIMARY KEY,
             certificate BLOB NOT NULL UNIQUE
         );
         -- Positions are kept per key the peer proved, not per store id it names: `rd_sync_peers` (store id
         -- alone) let a device say it was another's store. What it held is only a position, read again from 0.
         DROP TABLE IF EXISTS rd_sync_peers;
         CREATE TABLE IF NOT EXISTS rd_sync_positions (
             peer_key BLOB NOT NULL,
             store_id BLOB NOT NULL,
             received INTEGER NOT NULL,
             PRIMARY KEY (peer_key, store_id)
         );",
    )?;
    // A store may have the origins from a build that did not keep certificates.
    let keeps_certificates = transaction
        .prepare("SELECT 1 FROM pragma_table_info('rd_message_origins') WHERE name = 'sender_certificate'")?
        .exists([])?;
    if !keeps_certificates {
        transaction.execute_batch("ALTER TABLE rd_message_origins ADD COLUMN sender_certificate INTEGER")?;
    }
    transaction.commit()?;
    Ok(())
}

/// What a peer may learn from a store, after a position in its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOffer {
    /// For [`Store::sync_want`] and [`Store::sync_apply`] on the peer.
    pub bytes: Vec<u8>,
    /// How many entries it names.
    pub entries: usize,
    /// Whether there is more in the log after it.
    pub more: bool,
}

/// What [`Store::sync_apply`] changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncApplied {
    /// Messages (and edits and reactions) that were not here.
    pub messages: usize,
    /// Messages erased, because they were deleted on the server.
    pub forgotten: usize,
    /// Pins and profile keys that were not here.
    pub people: usize,
    /// The groups whose messages changed, each once.
    pub group_ids: Vec<Vec<u8>>,
    /// The position in the peer's log this store has read to now, as kept: below where the offer started when
    /// the positions were forgotten since it was asked for.
    pub received: u64,
    /// Whether the peer has more. Always when the position was not moved, so that the caller goes on from
    /// `received` and does not take itself to be level.
    pub more: bool,
}

/// Which messages a store takes in.
#[derive(Debug, Clone, Copy, Default)]
pub struct SyncLimits {
    /// Now, in Unix milliseconds: a message whose time is up is not taken.
    pub now_unix_ms: i64,
    /// Messages sent before this are not taken, for a person whose devices keep less.
    pub keep_since_unix_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    Message {
        group_id: Vec<u8>,
        message_id: String,
        sent_at: i64,
        expires_at: Option<i64>,
    },
    Forgotten {
        group_id: Vec<u8>,
        message_id: String,
        forgotten_at: i64,
    },
    Pin {
        user_id: String,
        identity_key: Vec<u8>,
        verified: bool,
        first_seen: i64,
    },
    ProfileKey {
        user_id: String,
        key: Vec<u8>,
        learned_at: i64,
    },
}

struct ParsedOffer {
    store_id: [u8; STORE_ID_LENGTH],
    /// Where the offer starts: the position it was asked for.
    after: u64,
    last_seq: u64,
    more: bool,
    entries: BTreeMap<u64, Entry>,
}

struct Record {
    sender_user_id: String,
    sender_device_id: String,
    epoch: u64,
    origin: Option<Origin>,
    payload: Vec<u8>,
}

impl Record {
    /// Where the message came from, without a certificate that is not a valid one of the very sender the record
    /// names, under the key it says they had. The message is worth having all the same.
    fn checked_origin(&self) -> Option<Origin> {
        let mut origin = self.origin.clone()?;
        origin.certificate = origin.certificate.filter(|bytes| {
            DeviceCertificate::from_bytes(bytes).is_ok_and(|certificate| {
                certificate.verify().is_ok()
                    && certificate.user_id == self.sender_user_id
                    && certificate.device_id == self.sender_device_id
                    && origin.sender_key.is_some_and(|key| certificate.user_identity_key == key)
            })
        });
        Some(origin)
    }
}

impl Store {
    /// This store's id, for peers to keep their position in its log by.
    pub fn sync_store_id(&self) -> Result<Vec<u8>> {
        self.get_meta(META_STORE_ID)?
            .map(|id| id.to_vec())
            .ok_or_else(|| CryptoError::Store("the store has no sync id".into()))
    }

    /// The highest position this store's log has ever given out; 0 when it never has. Not `MAX(seq)`: that falls
    /// when the newest rows leave the log (a message erased on time), and a peer that had read them would look
    /// to be ahead. With this, a peer whose position is above the head can only be reading a store that went
    /// back to an older copy of its file.
    pub fn sync_head(&self) -> Result<u64> {
        let head: Option<i64> = self
            .connection
            .query_row("SELECT seq FROM sqlite_sequence WHERE name = 'rd_sync_log'", [], |row| row.get(0))
            .optional()?;
        Ok(head.unwrap_or(0) as u64)
    }

    /// How far this store has read the log of the store with `store_id` that the device holding `peer_key` (the
    /// 32-byte sync key it proved) showed; 0 for one it has not met. The store id is only the peer's word, so
    /// the position is kept under the key as well: another device cannot move it by naming the same store.
    pub fn sync_received(&self, peer_key: &[u8], store_id: &[u8]) -> Result<u64> {
        check_peer_key(peer_key)?;
        Ok(self
            .connection
            .query_row(
                "SELECT received FROM rd_sync_positions WHERE peer_key = ?1 AND store_id = ?2",
                params![peer_key, store_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0) as u64)
    }

    /// Forgets how far every peer's log was read, so all of it is compared again: for when this store takes
    /// in what it refused before. Only names cross for what both already have.
    pub fn sync_restart(&self) -> Result<()> {
        self.connection.execute("DELETE FROM rd_sync_positions", [])?;
        Ok(())
    }

    /// What this store's log has after `after`, for a peer. `own_user_id`'s pin is left out: every device
    /// of theirs makes that one itself.
    ///
    /// When nothing is left to offer, `last_seq` is the head, not the last row's position: rows leave the log,
    /// and a position short of the head would be offered as "more" for ever. For the same reason an `after`
    /// above the head (a peer that read this store before it went back to an older copy of its file) gets no
    /// entries, `more == false` and the head, which brings the peer's position down so it reads again.
    pub fn sync_offer(&self, after: u64, own_user_id: Option<&str>, now_unix_ms: i64) -> Result<SyncOffer> {
        let mut rows = self.connection.prepare_cached(
            "SELECT seq, kind, group_id, item_id FROM rd_sync_log WHERE seq > ?1 ORDER BY seq LIMIT ?2",
        )?;
        let rows = rows
            .query_map(params![after as i64, MAX_ENTRIES as i64], |row| {
                Ok((
                    row.get::<_, i64>(0)? as u64,
                    row.get::<_, u8>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut body = Vec::new();
        let mut entries = 0usize;
        let mut content = 0usize;
        let mut last_seq = after;
        // Whether every row the query could give has been looked at.
        let mut exhausted = rows.len() < MAX_ENTRIES;
        for (seq, kind, group_id, item_id) in rows {
            // What the format cannot carry is passed over: one such id must not stop everything after it.
            if !carried(item_id.as_bytes()) || (matches!(kind, MESSAGE | FORGOTTEN) && !carried(&group_id)) {
                last_seq = seq;
                continue;
            }
            if let Some((entry, size)) = self.sync_entry(kind, group_id, item_id, own_user_id, now_unix_ms)? {
                if !entry_carried(&entry) {
                    last_seq = seq;
                    continue;
                }
                if content > 0 && content + size > MAX_CONTENT {
                    exhausted = false;
                    break;
                }
                content += size;
                entries += 1;
                write_entry(&mut body, seq, &entry)?;
            }
            last_seq = seq;
        }
        let head = self.sync_head()?;
        if exhausted {
            last_seq = head;
        }
        let more = head > last_seq;

        let mut bytes = header(OFFER_MAGIC);
        bytes.extend_from_slice(&self.sync_store_id()?);
        bytes.extend_from_slice(&after.to_be_bytes());
        bytes.extend_from_slice(&last_seq.to_be_bytes());
        bytes.push(u8::from(more));
        bytes.extend_from_slice(&(entries as u32).to_be_bytes());
        bytes.extend_from_slice(&body);
        Ok(SyncOffer { bytes, entries, more })
    }

    /// One log row as an offer names it, with the size of its content; `None` when there is nothing of it
    /// to offer.
    fn sync_entry(
        &self,
        kind: u8,
        group_id: Vec<u8>,
        item_id: String,
        own_user_id: Option<&str>,
        now_unix_ms: i64,
    ) -> Result<Option<(Entry, usize)>> {
        Ok(match kind {
            MESSAGE => self
                .connection
                .prepare_cached(
                    "SELECT m.sent_at, length(m.payload), e.expires_at
                     FROM rd_messages m
                     LEFT JOIN rd_message_expiry e ON e.group_id = m.group_id AND e.message_id = m.message_id
                     WHERE m.group_id = ?1 AND m.message_id = ?2",
                )?
                .query_row(params![group_id, item_id], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, Option<i64>>(2)?))
                })
                .optional()?
                .filter(|(_, _, expires_at)| !expires_at.is_some_and(|at| at <= now_unix_ms))
                .map(|(sent_at, size, expires_at)| {
                    (
                        Entry::Message {
                            group_id,
                            message_id: item_id,
                            sent_at,
                            expires_at,
                        },
                        usize::try_from(size).unwrap_or(0),
                    )
                }),
            FORGOTTEN => self
                .connection
                .prepare_cached("SELECT forgotten_at FROM rd_forgotten WHERE group_id = ?1 AND message_id = ?2")?
                .query_row(params![group_id, item_id], |row| row.get::<_, i64>(0))
                .optional()?
                .map(|forgotten_at| {
                    (
                        Entry::Forgotten {
                            group_id,
                            message_id: item_id,
                            forgotten_at,
                        },
                        0,
                    )
                }),
            PIN if own_user_id == Some(item_id.as_str()) => None,
            PIN => self.pinned_identity(&item_id)?.map(|pin| {
                (
                    Entry::Pin {
                        user_id: pin.user_id,
                        identity_key: pin.identity_key,
                        verified: pin.verified,
                        first_seen: pin.first_seen_unix,
                    },
                    0,
                )
            }),
            PROFILE_KEY => self.profile_key_row(&item_id)?.map(|(key, learned_at)| {
                (
                    Entry::ProfileKey {
                        user_id: item_id,
                        key,
                        learned_at,
                    },
                    0,
                )
            }),
            _ => None,
        })
    }

    fn profile_key_row(&self, user_id: &str) -> Result<Option<(Vec<u8>, i64)>> {
        Ok(self
            .connection
            .prepare_cached("SELECT key, learned_at FROM rd_profile_keys WHERE user_id = ?1")?
            .query_row([user_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?)
    }

    /// Which of the messages `offer` names this store lacks and would take: what to ask the peer for, or
    /// `None` when it needs none of them. [`Store::sync_apply`] is called either way.
    pub fn sync_want(&self, offer: &[u8], limits: SyncLimits) -> Result<Option<Vec<u8>>> {
        let offer = read_offer(offer)?;
        let mut wanted = Vec::new();
        for (seq, entry) in &offer.entries {
            if let Entry::Message { .. } = entry
                && entry_carried(entry)
                && self.sync_takes(entry, limits)?
            {
                wanted.push(*seq);
            }
        }
        if wanted.is_empty() {
            return Ok(None);
        }
        let mut bytes = header(WANT_MAGIC);
        bytes.extend_from_slice(&(wanted.len() as u32).to_be_bytes());
        for seq in wanted {
            bytes.extend_from_slice(&seq.to_be_bytes());
        }
        Ok(Some(bytes))
    }

    /// Whether the message `entry` names is missing here and welcome.
    fn sync_takes(&self, entry: &Entry, limits: SyncLimits) -> Result<bool> {
        let Entry::Message {
            group_id,
            message_id,
            sent_at,
            expires_at,
        } = entry
        else {
            return Ok(false);
        };
        if expires_at.is_some_and(|at| at <= limits.now_unix_ms)
            || limits.keep_since_unix_ms.is_some_and(|since| *sent_at < since)
        {
            return Ok(false);
        }
        // One held here was read here, and its sender's key is still to be accepted on this device: a peer's copy
        // would show it all the same, and stand in its way when it is released.
        Ok(!self.has_row("rd_messages", group_id, message_id)?
            && !self.has_row("rd_held_messages", group_id, message_id)?
            && !self.has_row("rd_forgotten", group_id, message_id)?
            && !self.sync_refuses(group_id)?)
    }

    /// Whether this device refuses a message from another of the person's devices because of who sent it:
    /// `user_id` is pinned here under another key than the one the message came under, and the message is not
    /// from before that pin. What is older is history from before a change the person has accepted since.
    /// Their own messages are never refused, since they may have replaced their identity, nor is one whose key is
    /// not known.
    pub(crate) fn refuses_sender(
        &self,
        own_user_id: Option<&str>,
        user_id: &str,
        origin: Option<&Origin>,
        sent_at_unix_ms: i64,
    ) -> Result<bool> {
        let Some(sender_key) = origin.and_then(|origin| origin.sender_key) else {
            return Ok(false);
        };
        if own_user_id == Some(user_id) {
            return Ok(false);
        }
        // A pin's time is in seconds, a message's in milliseconds.
        Ok(self.pinned_identity(user_id)?.is_some_and(|pin| {
            pin.identity_key != sender_key && sent_at_unix_ms >= pin.first_seen_unix.saturating_mul(1000)
        }))
    }

    fn has_row(&self, table: &str, group_id: &[u8], message_id: &str) -> Result<bool> {
        Ok(self
            .connection
            .prepare_cached(&format!("SELECT 1 FROM {table} WHERE group_id = ?1 AND message_id = ?2"))?
            .exists(params![group_id, message_id])?)
    }

    /// The content of what `want` asks for. What has gone from the cache since it was offered is left out.
    pub fn sync_records(&self, want: &[u8]) -> Result<Vec<u8>> {
        let mut reader = Reader::open(want, WANT_MAGIC)?;
        let count = reader.count()?;
        let mut body = Vec::new();
        let mut found = 0u32;
        // `sync_want` asks in rising order, and from one offer, so a repeat or more than `MAX_CONTENT` is not
        // an honest peer. Refused, not cut short: cutting short would skip messages for good.
        let mut last = None;
        let mut content = 0usize;
        for _ in 0..count {
            let seq = reader.u64()?;
            if last.is_some_and(|last| seq <= last) {
                return Err(malformed());
            }
            last = Some(seq);
            let message = self
                .connection
                .prepare_cached(
                    "SELECT m.group_id, m.message_id, m.sender_user_id, m.sender_device_id, m.epoch, m.sent_at, m.payload
                     FROM rd_sync_log l
                     JOIN rd_messages m ON m.group_id = l.group_id AND m.message_id = l.item_id
                     WHERE l.seq = ?1 AND l.kind = 1",
                )?
                .query_row([seq as i64], Self::read_message)
                .optional()?;
            let Some(message) = message else { continue };
            // The peer's reader would refuse the whole step over one such sender, so it is left out.
            if !carried(message.sender_user_id.as_bytes()) || !carried(message.sender_device_id.as_bytes()) {
                continue;
            }
            // Counted as `sync_offer` counts them, so an honest want is never refused.
            let size = message.payload.len();
            if content > 0 && content + size > MAX_CONTENT {
                return Err(malformed());
            }
            content += size;
            found += 1;
            body.extend_from_slice(&seq.to_be_bytes());
            write_short(&mut body, message.sender_user_id.as_bytes())?;
            write_short(&mut body, message.sender_device_id.as_bytes())?;
            body.extend_from_slice(&message.epoch.to_be_bytes());
            write_origin(&mut body, self.origin(&message.group_id, &message.message_id)?.as_ref())?;
            let length = u32::try_from(message.payload.len())
                .map_err(|_| CryptoError::Malformed("a message too large to sync".into()))?;
            body.extend_from_slice(&length.to_be_bytes());
            body.extend_from_slice(&message.payload);
        }
        reader.end()?;
        let mut bytes = header(RECORDS_MAGIC);
        bytes.extend_from_slice(&found.to_be_bytes());
        bytes.extend_from_slice(&body);
        Ok(bytes)
    }

    /// Takes in what `offer` names, with the `records` the peer sent for [`Store::sync_want`] (`None` when
    /// it asked for nothing), and moves this store's position in the peer's log past it. All of it
    /// happens, or none. The position moves only when the offer continues from what is kept (`after` is not
    /// above it); otherwise the entries come in all the same, `received` is the position kept and `more` is true.
    ///
    /// A message comes in only as the offer named it, and only if this store would still take it. One under a
    /// sender's key this device refuses ([`Store::refuses_sender`]) is passed over, not held: the key is only the
    /// peer's word, and the person is asked to accept none but a key MLS has proven here. A pin is
    /// added for a person not met here, and marked verified when the peer's is and the keys are the same; it
    /// never replaces a key this device holds. A profile key replaces one learned earlier.
    pub fn sync_apply(
        &self,
        peer_key: &[u8],
        offer: &[u8],
        records: Option<&[u8]>,
        own_user_id: Option<&str>,
        limits: SyncLimits,
    ) -> Result<SyncApplied> {
        check_peer_key(peer_key)?;
        let offer = read_offer(offer)?;
        let mut records = match records {
            Some(bytes) => read_records(bytes)?,
            None => BTreeMap::new(),
        };
        let mut applied = SyncApplied::default();
        let mut groups = BTreeSet::new();

        let transaction = self.connection.unchecked_transaction()?;
        for (seq, entry) in &offer.entries {
            // Passed over, not refused: a peer on an older build may still hold such a pin or key.
            if !entry_carried(entry) {
                continue;
            }
            match entry {
                Entry::Message {
                    group_id,
                    message_id,
                    sent_at,
                    expires_at,
                } => {
                    if let Some(record) = records.remove(seq)
                        && self.sync_takes(entry, limits)?
                        && !self.refuses_sender(own_user_id, &record.sender_user_id, record.origin.as_ref(), *sent_at)?
                    {
                        let origin = record.checked_origin();
                        self.put_message(&CachedMessage {
                            group_id: group_id.clone(),
                            message_id: message_id.clone(),
                            sender_user_id: record.sender_user_id,
                            sender_device_id: record.sender_device_id,
                            epoch: record.epoch,
                            sent_at_unix_ms: *sent_at,
                            payload: record.payload,
                        })?;
                        self.set_origin(group_id, message_id, origin.as_ref())?;
                        transaction.execute(
                            "INSERT OR IGNORE INTO rd_synced (group_id, message_id) VALUES (?1, ?2)",
                            params![group_id, message_id],
                        )?;
                        applied.messages += 1;
                        groups.insert(group_id.clone());
                    }
                    // For a held message too, which is to go on time like any other.
                    if let Some(at) = expires_at
                        && (self.has_row("rd_messages", group_id, message_id)?
                            || self.has_row("rd_held_messages", group_id, message_id)?)
                    {
                        // The earlier of the two, so that both devices settle on the same.
                        let here: Option<i64> = transaction
                            .query_row(
                                "SELECT expires_at FROM rd_message_expiry WHERE group_id = ?1 AND message_id = ?2",
                                params![group_id, message_id],
                                |row| row.get(0),
                            )
                            .optional()?;
                        if here.is_none_or(|here| *at < here) {
                            self.set_message_expiry(group_id, message_id, *at)?;
                        }
                    }
                }
                Entry::Forgotten {
                    group_id,
                    message_id,
                    forgotten_at,
                } => {
                    if self.has_row("rd_forgotten", group_id, message_id)? {
                        continue;
                    }
                    let held = self.has_row("rd_messages", group_id, message_id)?;
                    forget_for_good(&transaction, group_id, message_id, *forgotten_at)?;
                    if held {
                        applied.forgotten += 1;
                        groups.insert(group_id.clone());
                    }
                }
                Entry::Pin { user_id, .. } if own_user_id == Some(user_id.as_str()) => {}
                Entry::Pin {
                    user_id,
                    identity_key,
                    verified,
                    first_seen,
                } => match self.pinned_identity(user_id)? {
                    None => {
                        self.replace_identity(user_id, identity_key, *first_seen)?;
                        if *verified {
                            self.mark_verified(user_id, identity_key)?;
                        }
                        applied.people += 1;
                    }
                    Some(pin) if *verified && !pin.verified && pin.identity_key == *identity_key => {
                        self.mark_verified(user_id, identity_key)?;
                        applied.people += 1;
                    }
                    Some(_) => {}
                },
                Entry::ProfileKey {
                    user_id,
                    key,
                    learned_at,
                } => {
                    let newer = match self.profile_key_row(user_id)? {
                        None => true,
                        // At the same time, the larger: both devices then keep the same one.
                        Some((here, at)) => here != *key && (*learned_at, key) > (at, &here),
                    };
                    if newer && self.remember_profile_key(user_id, key, *learned_at)? {
                        applied.people += 1;
                    }
                }
            }
        }
        // An offer that starts above the position kept was asked for before the positions were forgotten
        // ([`Store::sync_restart`]): what lies between would never be offered again, so the position stays.
        let stored = self.sync_received(peer_key, &offer.store_id)?;
        if offer.after > stored {
            applied.received = stored;
            applied.more = true;
        } else {
            // A key that names more stores than a person has devices to name is hostile: its oldest go (the
            // lowest rowid), and it is read again from 0 for those.
            transaction.execute(
                "INSERT INTO rd_sync_positions (peer_key, store_id, received) VALUES (?1, ?2, ?3)
                 ON CONFLICT (peer_key, store_id) DO UPDATE SET received = excluded.received",
                params![peer_key, offer.store_id.as_slice(), offer.last_seq as i64],
            )?;
            transaction.execute(
                "DELETE FROM rd_sync_positions WHERE peer_key = ?1 AND rowid NOT IN
                     (SELECT rowid FROM rd_sync_positions WHERE peer_key = ?1 ORDER BY rowid DESC LIMIT ?2)",
                params![peer_key, MAX_STORES_PER_PEER],
            )?;
            applied.received = offer.last_seq;
            applied.more = offer.more;
        }
        transaction.commit()?;

        applied.group_ids = groups.into_iter().collect();
        Ok(applied)
    }

    /// When the newest message this device read for itself in a group was sent: decrypted, or sent from
    /// here. Messages that came from another device do not count.
    pub fn last_received(&self, group_id: &[u8]) -> Result<Option<i64>> {
        Ok(self
            .connection
            .prepare_cached(
                "SELECT m.sent_at FROM rd_messages m
                 WHERE m.group_id = ?1
                   AND NOT EXISTS (SELECT 1 FROM rd_synced s
                                   WHERE s.group_id = m.group_id AND s.message_id = m.message_id)
                 ORDER BY m.sent_at DESC LIMIT 1",
            )?
            .query_row([group_id], |row| row.get(0))
            .optional()?)
    }

    /// Whether a cached message came from another device and has not been read here.
    pub(crate) fn is_synced(&self, group_id: &[u8], message_id: &str) -> Result<bool> {
        self.has_row("rd_synced", group_id, message_id)
    }

    /// Whether the message was deleted on the server, as far as this device knows. Such a message is read (the
    /// sender's keys must keep step) but never stored.
    pub(crate) fn is_forgotten(&self, group_id: &[u8], message_id: &str) -> Result<bool> {
        self.has_row("rd_forgotten", group_id, message_id)
    }

    /// This device has now decrypted `message`, which it held another device's copy of, from `origin`. Its
    /// own reading is what stays.
    pub(crate) fn confirm_synced(&self, message: &CachedMessage, origin: &Origin) -> Result<()> {
        let transaction = self.connection.unchecked_transaction()?;
        let group_id = &message.group_id;
        let message_id = &message.message_id;
        let held = self.message(group_id, message_id)?;
        if held.is_some_and(|held| {
            held.payload != message.payload
                || held.sender_user_id != message.sender_user_id
                || held.sender_device_id != message.sender_device_id
                || held.epoch != message.epoch
                || held.sent_at_unix_ms != message.sent_at_unix_ms
        }) {
            // Taken out and put in again, so that search and the log follow.
            take_out(&transaction, group_id, message_id)?;
            self.put_message(message)?;
        }
        self.set_origin(group_id, message_id, Some(origin))?;
        transaction.execute(
            "DELETE FROM rd_synced WHERE group_id = ?1 AND message_id = ?2",
            params![group_id, message_id],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// This device has now decrypted a message it held another device's copy of, from `origin`, and its sender's
    /// key is still to be accepted here. The copy leaves the cache, the search and the log, and this device's own
    /// reading waits as a held message, as if the copy had never come.
    pub(crate) fn withhold_synced(&self, held: &HeldMessage, origin: &Origin) -> Result<()> {
        let transaction = self.connection.unchecked_transaction()?;
        let message = &held.message;
        take_out(&transaction, &message.group_id, &message.message_id)?;
        self.hold_message(held)?;
        self.set_origin(&message.group_id, &message.message_id, Some(origin))?;
        transaction.commit()?;
        Ok(())
    }

    // ── What a message was decrypted from ────────────────────────────────────────────────────

    /// [`Store::put_message`] for one this device decrypted from `origin`. Both are written, or neither, and
    /// nothing is written for a message already deleted: the tombstone can reach this device from another of
    /// the person's before the server delivers the message.
    pub(crate) fn put_decrypted(&self, message: &CachedMessage, origin: &Origin) -> Result<()> {
        if self.is_forgotten(&message.group_id, &message.message_id)? {
            return Ok(());
        }
        let transaction = self.connection.unchecked_transaction()?;
        self.put_message(message)?;
        self.set_origin(&message.group_id, &message.message_id, Some(origin))?;
        transaction.commit()?;
        Ok(())
    }

    /// [`Store::hold_message`] for one this device decrypted from `origin`. Both are written, or neither, and
    /// nothing for a message already deleted (see [`Store::put_decrypted`]).
    pub(crate) fn hold_decrypted(&self, held: &HeldMessage, origin: &Origin) -> Result<()> {
        if self.is_forgotten(&held.message.group_id, &held.message.message_id)? {
            return Ok(());
        }
        let transaction = self.connection.unchecked_transaction()?;
        self.hold_message(held)?;
        self.set_origin(&held.message.group_id, &held.message.message_id, Some(origin))?;
        transaction.commit()?;
        Ok(())
    }

    /// What a cached message (or, when there is none, a held one) was decrypted from. `None` when that is not
    /// known: one sent from a device and not decrypted by it, or one from before this was written down.
    pub(crate) fn origin(&self, group_id: &[u8], message_id: &str) -> Result<Option<Origin>> {
        Ok(self
            .connection
            .prepare_cached(
                "SELECT o.ciphertext_sha256, o.sender_identity_key, c.certificate
                 FROM rd_message_origins o
                 LEFT JOIN rd_sender_certificates c ON c.id = o.sender_certificate
                 WHERE o.group_id = ?1 AND o.message_id = ?2",
            )?
            .query_row(params![group_id, message_id], |row| {
                Ok(Origin {
                    hash: row.get(0)?,
                    sender_key: row.get(1)?,
                    certificate: row.get(2)?,
                })
            })
            .optional()?)
    }

    /// Writes down what the message just stored was decrypted from. `None` takes away what is there, so that a
    /// message whose origin is not known never has another's.
    fn set_origin(&self, group_id: &[u8], message_id: &str, origin: Option<&Origin>) -> Result<()> {
        if let Some(certificate) = origin.and_then(|origin| origin.certificate.as_deref()) {
            self.connection.execute(
                "INSERT OR IGNORE INTO rd_sender_certificates (certificate) VALUES (?1)",
                [certificate],
            )?;
        }
        match origin {
            Some(origin) => self.connection.execute(
                "INSERT INTO rd_message_origins
                     (group_id, message_id, ciphertext_sha256, sender_identity_key, sender_certificate)
                 VALUES (?1, ?2, ?3, ?4, (SELECT id FROM rd_sender_certificates WHERE certificate = ?5))
                 ON CONFLICT (group_id, message_id) DO UPDATE SET ciphertext_sha256 = excluded.ciphertext_sha256,
                                                                  sender_identity_key = excluded.sender_identity_key,
                                                                  sender_certificate = excluded.sender_certificate",
                params![
                    group_id,
                    message_id,
                    origin.hash.as_slice(),
                    origin.sender_key.as_ref().map(|key| key.as_slice()),
                    origin.certificate
                ],
            )?,
            None => self.connection.execute(
                "DELETE FROM rd_message_origins WHERE group_id = ?1 AND message_id = ?2",
                params![group_id, message_id],
            )?,
        };
        Ok(())
    }

    /// Takes nothing from other devices for the channel `group_id` is a group of, from now on: this device was
    /// taken out of it.
    pub(crate) fn sync_refuse(connection: &Connection, group_id: &[u8]) -> Result<()> {
        connection.execute(
            "INSERT OR IGNORE INTO rd_sync_refused (channel_id) VALUES (?1)",
            [channel_of(group_id)],
        )?;
        Ok(())
    }

    /// This device is in the channel again: other devices' messages are welcome, those passed over in the
    /// meantime too.
    pub(crate) fn sync_accept(&self, group_id: &[u8]) -> Result<()> {
        // One transaction: a crash between the two writes would leave the channel accepted while the peers'
        // positions still pass over what was refused, so it would never be offered again.
        let transaction = self.connection.unchecked_transaction()?;
        let refused = transaction.execute("DELETE FROM rd_sync_refused WHERE channel_id = ?1", [channel_of(group_id)])?;
        if refused > 0 {
            self.sync_restart()?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn sync_refuses(&self, group_id: &[u8]) -> Result<bool> {
        Ok(self
            .connection
            .prepare_cached("SELECT 1 FROM rd_sync_refused WHERE channel_id = ?1")?
            .exists([channel_of(group_id)])?)
    }
}

/// Erases a message that was deleted on the server, and writes down that it was, for this device's peers and
/// so that none of them brings it back.
pub(crate) fn forget_for_good(
    connection: &Connection,
    group_id: &[u8],
    message_id: &str,
    forgotten_at: i64,
) -> Result<()> {
    crate::expiry::forget(connection, group_id, message_id)?;
    // The log could never pass on a tombstone for an id the format cannot carry, so none is written.
    if carried(message_id.as_bytes()) {
        connection.execute(
            "INSERT OR IGNORE INTO rd_forgotten (group_id, message_id, forgotten_at) VALUES (?1, ?2, ?3)",
            params![group_id, message_id, forgotten_at],
        )?;
    }
    Ok(())
}

/// Takes another device's copy of a message out of the cache and the search; the triggers take its log entry
/// and its mark. Its expiry time is a table of its own and stays, for what comes in the copy's place.
fn take_out(connection: &Connection, group_id: &[u8], message_id: &str) -> Result<()> {
    crate::search::forget_message(connection, group_id, message_id)?;
    connection.execute(
        "DELETE FROM rd_messages WHERE group_id = ?1 AND message_id = ?2",
        params![group_id, message_id],
    )?;
    Ok(())
}

pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn channel_of(group_id: &[u8]) -> &[u8] {
    &group_id[..group_id.len().min(CHANNEL_ID_LENGTH)]
}

// ── Formats ──────────────────────────────────────────────────────────────────────────────────

fn header(magic: &[u8; 4]) -> Vec<u8> {
    let mut out = magic.to_vec();
    out.push(VERSION);
    out
}

/// Whether a field of this length is one the reader takes: 1 to `MAX_ID` bytes.
fn carried(id: &[u8]) -> bool {
    (1..=MAX_ID).contains(&id.len())
}

/// Whether `at` is a time a clock gives, in Unix milliseconds.
fn time_carried(at: i64) -> bool {
    (0..=MAX_TIME_MS).contains(&at)
}

/// Whether a pin or a profile key in `entry` is one this device would make: the key is the length the store
/// keeps, and the user id is canonical, so that a peer cannot plant an identity of any shape. A message's
/// times must be ones a clock gives (a server can give any time for a message, and one odd time must not stop
/// sync for good, so the entry is passed over, not refused). The other entries' ids are checked where the log
/// row is read.
fn entry_carried(entry: &Entry) -> bool {
    match entry {
        Entry::Message { sent_at, expires_at, .. } => time_carried(*sent_at) && expires_at.is_none_or(time_carried),
        Entry::Pin { user_id, identity_key, .. } => {
            identity_key.len() == IDENTITY_KEY_LENGTH && check_id(user_id).is_ok()
        }
        Entry::ProfileKey { user_id, key, .. } => key.len() == PROFILE_KEY_LENGTH && check_id(user_id).is_ok(),
        Entry::Forgotten { .. } => true,
    }
}

/// A field of at most 255 bytes, after its length.
fn write_short(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let length = u8::try_from(bytes.len()).map_err(|_| CryptoError::Malformed("an id too long to sync".into()))?;
    out.push(length);
    out.extend_from_slice(bytes);
    Ok(())
}

/// The hash, then the sender's identity key, each after its length, or a length of zero when it is not known.
fn check_peer_key(peer_key: &[u8]) -> Result<()> {
    if peer_key.len() == PEER_KEY_LENGTH {
        Ok(())
    } else {
        Err(CryptoError::Malformed("a sync key is 32 bytes".into()))
    }
}

fn write_origin(out: &mut Vec<u8>, origin: Option<&Origin>) -> Result<()> {
    write_short(out, origin.map_or(&[], |origin| origin.hash.as_slice()))?;
    let sender_key = origin.and_then(|origin| origin.sender_key.as_ref());
    write_short(out, sender_key.map_or(&[], |key| key.as_slice()))?;
    // One its reader would refuse the whole step over is left out.
    let certificate = origin
        .and_then(|origin| origin.certificate.as_deref())
        .filter(|certificate| certificate.len() <= MAX_CERTIFICATE)
        .unwrap_or_default();
    out.extend_from_slice(&(certificate.len() as u16).to_be_bytes());
    out.extend_from_slice(certificate);
    Ok(())
}

fn write_entry(out: &mut Vec<u8>, seq: u64, entry: &Entry) -> Result<()> {
    out.extend_from_slice(&seq.to_be_bytes());
    match entry {
        Entry::Message {
            group_id,
            message_id,
            sent_at,
            expires_at,
        } => {
            out.push(MESSAGE);
            write_short(out, group_id)?;
            write_short(out, message_id.as_bytes())?;
            out.extend_from_slice(&sent_at.to_be_bytes());
            out.push(u8::from(expires_at.is_some()));
            out.extend_from_slice(&expires_at.unwrap_or(0).to_be_bytes());
        }
        Entry::Forgotten {
            group_id,
            message_id,
            forgotten_at,
        } => {
            out.push(FORGOTTEN);
            write_short(out, group_id)?;
            write_short(out, message_id.as_bytes())?;
            out.extend_from_slice(&forgotten_at.to_be_bytes());
        }
        Entry::Pin {
            user_id,
            identity_key,
            verified,
            first_seen,
        } => {
            out.push(PIN);
            write_short(out, user_id.as_bytes())?;
            write_short(out, identity_key)?;
            out.push(u8::from(*verified));
            out.extend_from_slice(&first_seen.to_be_bytes());
        }
        Entry::ProfileKey {
            user_id,
            key,
            learned_at,
        } => {
            out.push(PROFILE_KEY);
            write_short(out, user_id.as_bytes())?;
            write_short(out, key)?;
            out.extend_from_slice(&learned_at.to_be_bytes());
        }
    }
    Ok(())
}

fn read_offer(bytes: &[u8]) -> Result<ParsedOffer> {
    let mut reader = Reader::open(bytes, OFFER_MAGIC)?;
    let store_id: [u8; STORE_ID_LENGTH] = reader.take(STORE_ID_LENGTH)?.try_into().expect("checked length");
    let after = reader.u64()?;
    let last_seq = reader.u64()?;
    let more = reader.flag()?;
    let count = reader.count()?;
    let mut entries = BTreeMap::new();
    for _ in 0..count {
        let seq = reader.u64()?;
        let entry = match reader.u8()? {
            MESSAGE => {
                let group_id = reader.group_id()?;
                let message_id = reader.id()?;
                let sent_at = reader.i64()?;
                let expires = reader.flag()?;
                let at = reader.i64()?;
                Entry::Message {
                    group_id,
                    message_id,
                    sent_at,
                    expires_at: expires.then_some(at),
                }
            }
            FORGOTTEN => Entry::Forgotten {
                group_id: reader.group_id()?,
                message_id: reader.id()?,
                forgotten_at: reader.i64()?,
            },
            PIN => Entry::Pin {
                user_id: reader.id()?,
                identity_key: reader.key()?,
                verified: reader.flag()?,
                first_seen: reader.i64()?,
            },
            PROFILE_KEY => Entry::ProfileKey {
                user_id: reader.id()?,
                key: reader.key()?,
                learned_at: reader.i64()?,
            },
            _ => return Err(malformed()),
        };
        if seq <= after || seq > last_seq || entries.insert(seq, entry).is_some() {
            return Err(malformed());
        }
    }
    reader.end()?;
    // A head below `after` is honest only for a store that went back to an older copy, which has nothing to
    // offer then (see `sync_offer`).
    if last_seq < after && (more || !entries.is_empty()) {
        return Err(malformed());
    }
    // The positions are kept as signed numbers; one that does not fit is nobody's.
    i64::try_from(after).map_err(|_| malformed())?;
    i64::try_from(last_seq).map_err(|_| malformed())?;
    Ok(ParsedOffer {
        store_id,
        after,
        last_seq,
        more,
        entries,
    })
}

fn read_records(bytes: &[u8]) -> Result<BTreeMap<u64, Record>> {
    let mut reader = Reader::open(bytes, RECORDS_MAGIC)?;
    let count = reader.count()?;
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let seq = reader.u64()?;
        let record = Record {
            sender_user_id: reader.id()?,
            sender_device_id: reader.id()?,
            epoch: reader.u64()?,
            origin: reader.origin()?,
            payload: {
                let length = reader.u32()? as usize;
                reader.take(length)?.to_vec()
            },
        };
        records.insert(seq, record);
    }
    reader.end()?;
    Ok(records)
}

fn malformed() -> CryptoError {
    CryptoError::Malformed("not a device sync message".into())
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn open(bytes: &'a [u8], magic: &[u8; 4]) -> Result<Self> {
        match bytes.strip_prefix(magic.as_slice()) {
            Some([VERSION, rest @ ..]) => Ok(Self { rest }),
            _ => Err(malformed()),
        }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(length).ok_or_else(malformed)?;
        self.rest = rest;
        Ok(taken)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("four bytes")))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("eight bytes")))
    }

    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(self.take(8)?.try_into().expect("eight bytes")))
    }

    fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(malformed()),
        }
    }

    fn count(&mut self) -> Result<usize> {
        let count = self.u32()? as usize;
        if count > MAX_ENTRIES {
            return Err(malformed());
        }
        Ok(count)
    }

    fn short(&mut self) -> Result<&'a [u8]> {
        let length = self.u8()? as usize;
        if length == 0 || length > MAX_ID {
            return Err(malformed());
        }
        self.take(length)
    }

    fn group_id(&mut self) -> Result<Vec<u8>> {
        Ok(self.short()?.to_vec())
    }

    fn key(&mut self) -> Result<Vec<u8>> {
        Ok(self.short()?.to_vec())
    }

    /// A field of exactly `N` bytes, or `None` for an empty one. No other length is taken.
    fn fixed<const N: usize>(&mut self) -> Result<Option<[u8; N]>> {
        match self.u8()? as usize {
            0 => Ok(None),
            length if length == N => Ok(Some(self.take(N)?.try_into().expect("checked length"))),
            _ => Err(malformed()),
        }
    }

    /// A device writes them down together as it decrypts a message, so a key or a certificate without a hash is
    /// nobody's honest word.
    fn origin(&mut self) -> Result<Option<Origin>> {
        let (hash, sender_key) = (self.fixed()?, self.fixed()?);
        let length = u16::from_be_bytes(self.take(2)?.try_into().expect("two bytes")) as usize;
        if length > MAX_CERTIFICATE {
            return Err(malformed());
        }
        let certificate = (length > 0).then(|| self.take(length)).transpose()?.map(<[u8]>::to_vec);
        match hash {
            Some(hash) => Ok(Some(Origin {
                hash,
                sender_key,
                certificate,
            })),
            None if sender_key.is_none() && certificate.is_none() => Ok(None),
            None => Err(malformed()),
        }
    }

    fn id(&mut self) -> Result<String> {
        String::from_utf8(self.short()?.to_vec()).map_err(|_| malformed())
    }

    fn end(&self) -> Result<()> {
        if self.rest.is_empty() { Ok(()) } else { Err(malformed()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const GROUP: &[u8] = &[7; 16];
    const OTHER_GROUP: &[u8] = &[8; 16];
    const NOW: i64 = 1_000_000;
    // Pins and profile keys are taken in only for canonical ids and keys of the right length.
    const BOB: &str = "00000000-0000-4000-8000-00000000000b";
    const CAROL: &str = "00000000-0000-4000-8000-00000000000c";
    const ME: &str = "00000000-0000-4000-8000-00000000000e";
    const KEY: &[u8] = &[0x11; 32];
    // The key a peer proved in the handshake, which positions are kept under.
    const PEER_KEY: &[u8] = &[0x55; 32];
    const OTHER_KEY: &[u8] = &[0x22; 32];
    const MY_KEY: &[u8] = &[0x33; 32];
    const ORIGIN: Origin = Origin {
        hash: [0x44; 32],
        sender_key: Some([0x11; 32]),
        certificate: None,
    };

    struct Device {
        _dir: TempDir,
        store: Store,
    }

    impl Device {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join("s.db"), &[1; 32]).unwrap();
            Self { _dir: dir, store }
        }

        fn has(&self, id: &str) -> bool {
            self.store.message(GROUP, id).unwrap().is_some()
        }
    }

    fn message(group: &[u8], id: &str, sent_at: i64) -> CachedMessage {
        CachedMessage {
            group_id: group.to_vec(),
            message_id: id.into(),
            sender_user_id: "alice".into(),
            sender_device_id: "phone".into(),
            epoch: 3,
            sent_at_unix_ms: sent_at,
            payload: format!("said {id}").into_bytes(),
        }
    }

    /// `message`, withheld because its sender's identity key changed.
    fn held(message: CachedMessage) -> HeldMessage {
        HeldMessage {
            message,
            sender_identity_key: b"changed".to_vec(),
        }
    }

    fn limits() -> SyncLimits {
        SyncLimits {
            now_unix_ms: NOW,
            keep_since_unix_ms: None,
        }
    }

    /// `to` reads everything new in `from`'s log.
    fn pull(to: &Device, from: &Device, limits: SyncLimits) -> Vec<SyncApplied> {
        let mut steps = Vec::new();
        loop {
            let after = to.store.sync_received(PEER_KEY, &from.store.sync_store_id().unwrap()).unwrap();
            let offer = from.store.sync_offer(after, None, limits.now_unix_ms).unwrap();
            let want = to.store.sync_want(&offer.bytes, limits).unwrap();
            let records = want.map(|want| from.store.sync_records(&want).unwrap());
            let applied = to
                .store
                .sync_apply(PEER_KEY, &offer.bytes, records.as_deref(), None, limits)
                .unwrap();
            let more = applied.more;
            steps.push(applied);
            if !more {
                return steps;
            }
        }
    }

    fn messages_taken(steps: &[SyncApplied]) -> usize {
        steps.iter().map(|step| step.messages).sum()
    }

    fn sync(a: &Device, b: &Device) {
        pull(a, b, limits());
        pull(b, a, limits());
    }

    #[test]
    fn a_new_device_gets_everything_once() {
        let (old, new) = (Device::new(), Device::new());
        for i in 0..5 {
            old.store.put_message(&message(GROUP, &format!("m{i}"), i)).unwrap();
        }
        old.store.pin_identity(BOB, KEY, 5).unwrap();
        old.store.mark_verified(BOB, KEY).unwrap();
        old.store.remember_profile_key(BOB, &[4; 32], 6).unwrap();

        let steps = pull(&new, &old, limits());
        assert_eq!(messages_taken(&steps), 5);
        assert_eq!(steps[0].group_ids, vec![GROUP.to_vec()]);
        assert_eq!(new.store.message(GROUP, "m3").unwrap(), old.store.message(GROUP, "m3").unwrap());
        assert!(new.store.pinned_identity(BOB).unwrap().unwrap().verified);
        assert_eq!(new.store.profile_key(BOB).unwrap().unwrap().as_slice(), &[4; 32]);

        // Again: there is nothing after its position.
        let again = pull(&new, &old, limits());
        assert_eq!(messages_taken(&again), 0);
        // And the other way, only names cross.
        let back = old.store.sync_offer(0, None, NOW).unwrap();
        assert_eq!(old.store.sync_want(&new.store.sync_offer(0, None, NOW).unwrap().bytes, limits()).unwrap(), None);
        assert!(back.entries >= 5);
    }

    #[test]
    fn a_store_from_before_syncing_offers_what_it_already_had() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        let store = Store::open(&path, &[1; 32]).unwrap();
        store.put_message(&message(GROUP, "later", 20)).unwrap();
        store.put_message(&message(GROUP, "earlier", 10)).unwrap();
        store.pin_identity(BOB, KEY, 5).unwrap();
        // As an older build left it: none of this module's tables or triggers.
        for trigger in [
            "rd_messages_sync_added",
            "rd_messages_sync_removed",
            "rd_expiry_sync_added",
            "rd_expiry_sync_changed",
            "rd_forgotten_sync_added",
            "rd_pins_sync_added",
            "rd_pins_sync_changed",
            "rd_profile_keys_sync_added",
            "rd_profile_keys_sync_changed",
        ] {
            store.connection.execute_batch(&format!("DROP TRIGGER {trigger}")).unwrap();
        }
        for table in [
            "rd_sync_log",
            "rd_sync_positions",
            "rd_forgotten",
            "rd_synced",
            "rd_sync_refused",
            "rd_message_origins",
        ] {
            store.connection.execute_batch(&format!("DROP TABLE {table}")).unwrap();
        }
        drop(store);

        let old = Device {
            store: Store::open(&path, &[1; 32]).unwrap(),
            _dir: dir,
        };
        let new = Device::new();
        assert_eq!(messages_taken(&pull(&new, &old, limits())), 2);
        assert!(new.store.pinned_identity(BOB).unwrap().is_some());
    }

    #[test]
    fn three_devices_come_to_hold_the_same() {
        let (a, b, c) = (Device::new(), Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "a", 1)).unwrap();
        b.store.put_message(&message(GROUP, "b", 2)).unwrap();
        c.store.put_message(&message(OTHER_GROUP, "c", 3)).unwrap();
        c.store.delete_message(GROUP, "a").unwrap();

        // a and c never meet.
        sync(&a, &b);
        sync(&b, &c);
        sync(&a, &b);
        for device in [&a, &b, &c] {
            assert!(!device.has("a"), "deleted on the server, as c knew");
            assert!(device.has("b"));
            assert!(device.store.message(OTHER_GROUP, "c").unwrap().is_some());
        }
        // Settled: no step changes anything any more.
        for (to, from) in [(&a, &b), (&b, &a), (&b, &c), (&c, &b), (&a, &b)] {
            for step in pull(to, from, limits()) {
                assert_eq!((step.messages, step.forgotten, step.people), (0, 0, 0));
            }
        }
        let heads = [&a, &b, &c].map(|d| d.store.sync_head().unwrap());
        sync(&a, &b);
        sync(&b, &c);
        assert_eq!(heads, [&a, &b, &c].map(|d| d.store.sync_head().unwrap()));
    }

    #[test]
    fn a_step_cut_short_changes_nothing_and_is_asked_for_again() {
        let (old, new) = (Device::new(), Device::new());
        old.store.put_message(&message(GROUP, "m", 1)).unwrap();
        let offer = old.store.sync_offer(0, None, NOW).unwrap();
        let want = new.store.sync_want(&offer.bytes, limits()).unwrap().unwrap();
        let records = old.store.sync_records(&want).unwrap();

        assert!(
            new.store
                .sync_apply(PEER_KEY, &offer.bytes, Some(&records[..records.len() - 1]), None, limits())
                .is_err()
        );
        assert!(!new.has("m"));
        assert_eq!(new.store.sync_received(PEER_KEY, &old.store.sync_store_id().unwrap()).unwrap(), 0);

        assert_eq!(messages_taken(&pull(&new, &old, limits())), 1);
    }

    #[test]
    fn large_histories_come_in_bounded_steps() {
        let (old, new) = (Device::new(), Device::new());
        for i in 0..8 {
            let mut large = message(GROUP, &format!("large{i}"), i);
            large.payload = vec![i as u8; 400 * 1024];
            old.store.put_message(&large).unwrap();
        }
        let mut huge = message(GROUP, "huge", 100);
        huge.payload = vec![9; MAX_CONTENT + 10];
        old.store.put_message(&huge).unwrap();

        let steps = pull(&new, &old, limits());
        assert!(steps.len() >= 5, "{} steps", steps.len());
        assert_eq!(messages_taken(&steps), 9);
        assert_eq!(new.store.message(GROUP, "huge").unwrap().unwrap().payload.len(), MAX_CONTENT + 10);

        let many = Device::new();
        for i in 0..(MAX_ENTRIES + 5) {
            many.store.put_message(&message(OTHER_GROUP, &format!("{i}"), i as i64)).unwrap();
        }
        let steps = pull(&new, &many, limits());
        assert_eq!(steps.len(), 2);
        assert_eq!(messages_taken(&steps), MAX_ENTRIES + 5);
    }

    #[test]
    fn a_want_that_repeats_a_number_is_refused() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m", 1)).unwrap();
        let offer = a.store.sync_offer(0, None, NOW).unwrap();
        let seqs: Vec<u64> = read_offer(&offer.bytes).unwrap().entries.keys().copied().collect();
        let want = b.store.sync_want(&offer.bytes, limits()).unwrap().unwrap();
        let mut repeated = header(WANT_MAGIC);
        repeated.extend_from_slice(&2u32.to_be_bytes());
        for _ in 0..2 {
            repeated.extend_from_slice(&seqs[0].to_be_bytes());
        }
        assert!(a.store.sync_records(&want).is_ok());
        assert!(matches!(a.store.sync_records(&repeated), Err(CryptoError::Malformed(_))));
    }

    #[test]
    fn a_want_across_several_offers_past_the_content_limit_is_refused() {
        let a = Device::new();
        for (i, id) in ["m1", "m2"].into_iter().enumerate() {
            let mut large = message(GROUP, id, i as i64);
            large.payload = vec![1; 600 * 1024];
            a.store.put_message(&large).unwrap();
        }
        // Each 600 KiB message is offered alone, so the two numbers come from two offers.
        let first = a.store.sync_offer(0, None, NOW).unwrap();
        let first_seqs: Vec<u64> = read_offer(&first.bytes).unwrap().entries.keys().copied().collect();
        let second = a.store.sync_offer(first_seqs[0], None, NOW).unwrap();
        let second_seqs: Vec<u64> = read_offer(&second.bytes).unwrap().entries.keys().copied().collect();
        let seqs = [first_seqs[0], second_seqs[0]];
        let mut across = header(WANT_MAGIC);
        across.extend_from_slice(&2u32.to_be_bytes());
        for seq in &seqs {
            across.extend_from_slice(&seq.to_be_bytes());
        }
        assert!(matches!(a.store.sync_records(&across), Err(CryptoError::Malformed(_))));
        // Each one alone is an honest step, and so is a want naming the first of them and nothing else.
        for seq in &seqs {
            let mut single = header(WANT_MAGIC);
            single.extend_from_slice(&1u32.to_be_bytes());
            single.extend_from_slice(&seq.to_be_bytes());
            assert!(a.store.sync_records(&single).is_ok());
        }
    }

    #[test]
    fn a_deleted_message_is_not_brought_back_and_goes_everywhere() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m", 1)).unwrap();
        sync(&a, &b);
        assert!(b.has("m"));

        // a hears of the deletion, b was away.
        a.store.delete_message(GROUP, "m").unwrap();
        pull(&a, &b, limits());
        assert!(!a.has("m"));
        let steps = pull(&b, &a, limits());
        assert_eq!(steps.iter().map(|s| s.forgotten).sum::<usize>(), 1);
        assert!(!b.has("m"));

        // Nor one this device never had: a third still offering it is refused.
        let c = Device::new();
        c.store.put_message(&message(GROUP, "m", 1)).unwrap();
        pull(&a, &c, limits());
        assert!(!a.has("m"));
    }

    #[test]
    fn a_message_deleted_before_it_is_decrypted_is_not_stored() {
        let a = Device::new();
        a.store.delete_message(GROUP, "m").unwrap();
        a.store.put_decrypted(&message(GROUP, "m", 1), &ORIGIN).unwrap();
        a.store
            .hold_decrypted(
                &crate::store::HeldMessage {
                    message: message(GROUP, "m", 1),
                    sender_identity_key: b"changed".to_vec(),
                },
                &ORIGIN,
            )
            .unwrap();
        assert!(!a.has("m"));
        assert_eq!(a.store.held_message_origin(GROUP, "m").unwrap(), None);
        assert_eq!(a.store.origin(GROUP, "m").unwrap(), None);
        assert!(a.store.search_pending(10).unwrap().is_empty());

        // Another message is stored as before, and the log offers none of this.
        a.store.put_decrypted(&message(GROUP, "n", 2), &ORIGIN).unwrap();
        assert!(a.has("n"));
        let b = Device::new();
        assert_eq!(messages_taken(&pull(&b, &a, limits())), 1);
        assert!(b.has("n") && !b.has("m"));
    }

    #[test]
    fn being_taken_out_of_a_group_erases_nothing_elsewhere_and_is_made_good_on_return() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m1", 1)).unwrap();
        a.store.put_message(&message(OTHER_GROUP, "kept", 2)).unwrap();
        sync(&a, &b);

        a.store.delete_group_messages(GROUP).unwrap();
        b.store.put_message(&message(GROUP, "m2", 3)).unwrap();
        sync(&a, &b);
        assert!(b.has("m1") && b.has("m2"), "b is still in the group");
        assert!(!a.has("m1") && !a.has("m2"), "a takes nothing back for it");
        assert!(a.store.message(OTHER_GROUP, "kept").unwrap().is_some());

        // In another generation of the same channel's group.
        let next = [GROUP, &[0, 0, 0, 0, 0, 0, 0, 1]].concat();
        a.store.sync_accept(&next).unwrap();
        sync(&a, &b);
        assert!(a.has("m1") && a.has("m2"));
    }

    #[test]
    fn expiry_travels_and_what_is_past_it_does_not() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "short", 1)).unwrap();
        a.store.set_message_expiry(GROUP, "short", NOW - 1).unwrap();
        a.store.put_message(&message(GROUP, "long", 2)).unwrap();
        a.store.set_message_expiry(GROUP, "long", NOW + 50).unwrap();
        a.store.put_message(&message(GROUP, "later", 3)).unwrap();
        sync(&a, &b);
        assert!(!b.has("short") && b.has("long") && b.has("later"));

        // Recorded after b had the message.
        a.store.set_message_expiry(GROUP, "later", NOW + 60).unwrap();
        sync(&a, &b);
        assert_eq!(b.store.forget_expired(NOW + 60).unwrap(), 2);
        assert!(!b.has("long") && !b.has("later"));
    }

    #[test]
    fn a_device_that_keeps_less_takes_less_until_it_keeps_more() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "old", 10)).unwrap();
        a.store.put_message(&message(GROUP, "new", 20)).unwrap();
        let less = SyncLimits {
            keep_since_unix_ms: Some(15),
            ..limits()
        };
        pull(&b, &a, less);
        assert!(!b.has("old") && b.has("new"));
        pull(&b, &a, limits());
        assert!(!b.has("old"), "already past it");
        b.store.sync_restart().unwrap();
        pull(&b, &a, limits());
        assert!(b.has("old"));
    }

    #[test]
    fn a_pin_made_here_is_never_replaced() {
        let (a, b) = (Device::new(), Device::new());
        a.store.pin_identity(BOB, KEY, 1).unwrap();
        a.store.mark_verified(BOB, KEY).unwrap();
        b.store.pin_identity(BOB, OTHER_KEY, 2).unwrap();
        a.store.pin_identity(ME, MY_KEY, 1).unwrap();
        sync(&a, &b);
        let pin = b.store.pinned_identity(BOB).unwrap().unwrap();
        assert_eq!((pin.identity_key.as_slice(), pin.verified), (OTHER_KEY, false));
        assert_eq!(a.store.pinned_identity(BOB).unwrap().unwrap().identity_key, KEY);

        // The person's own pin is each device's business.
        let c = Device::new();
        let offer = a.store.sync_offer(0, None, NOW).unwrap();
        c.store.sync_apply(PEER_KEY, &offer.bytes, None, Some(ME), limits()).unwrap();
        assert!(c.store.pinned_identity(ME).unwrap().is_none());
        let without = a.store.sync_offer(0, Some(ME), NOW).unwrap();
        assert_eq!(without.entries + 1, offer.entries);
    }

    #[test]
    fn a_synced_copy_with_another_time_or_epoch_is_replaced_by_what_was_read() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m", 50)).unwrap();
        a.store.set_message_expiry(GROUP, "m", NOW + 5).unwrap();
        sync(&a, &b);
        assert_eq!(b.store.last_received(GROUP).unwrap(), None);

        // Same sender and text, but the time and the epoch the server gave differ from the peer's word.
        let mut read = message(GROUP, "m", 20);
        read.epoch = 4;
        b.store.confirm_synced(&read, &ORIGIN).unwrap();
        assert_eq!(b.store.message(GROUP, "m").unwrap().unwrap(), read);
        assert_eq!(b.store.last_received(GROUP).unwrap(), Some(20));
        assert!(!b.store.is_synced(GROUP, "m").unwrap());
        assert_eq!(b.store.origin(GROUP, "m").unwrap(), Some(ORIGIN));
        // Its expiry time is not the peer's word about the message, and stays.
        assert_eq!(b.store.forget_expired(NOW + 5).unwrap(), 1);
    }

    #[test]
    fn an_entry_with_a_time_a_clock_does_not_give_is_passed_over_and_the_rest_comes_in() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "before", 1)).unwrap();
        a.store.put_message(&message(GROUP, "negative", -1)).unwrap();
        a.store.put_message(&message(GROUP, "far", MAX_TIME_MS + 1)).unwrap();
        a.store.put_message(&message(GROUP, "late_expiry", 2)).unwrap();
        a.store.set_message_expiry(GROUP, "late_expiry", MAX_TIME_MS + 1).unwrap();
        a.store.put_message(&message(GROUP, "early_expiry", 3)).unwrap();
        a.store.set_message_expiry(GROUP, "early_expiry", -1).unwrap();
        a.store.put_message(&message(GROUP, "last", MAX_TIME_MS)).unwrap();

        let offer = a.store.sync_offer(0, None, NOW).unwrap();
        assert_eq!(offer.entries, 2, "only before and last are named");
        pull(&b, &a, limits());
        assert!(b.has("before") && b.has("last"));
        for odd in ["negative", "far", "late_expiry", "early_expiry"] {
            assert!(!b.has(odd), "{odd}");
        }
        assert_eq!(
            b.store.sync_received(PEER_KEY, &a.store.sync_store_id().unwrap()).unwrap(),
            a.store.sync_head().unwrap()
        );

        // A peer on an older build may still offer one: it is not wanted, and not applied either.
        let mut body = header(OFFER_MAGIC);
        body.extend_from_slice(&[9; STORE_ID_LENGTH]);
        body.extend_from_slice(&0u64.to_be_bytes());
        body.extend_from_slice(&7u64.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&2u32.to_be_bytes());
        for (seq, id, at) in [(6u64, "bad", -5i64), (7, "good", 5)] {
            write_entry(
                &mut body,
                seq,
                &Entry::Message {
                    group_id: GROUP.to_vec(),
                    message_id: id.into(),
                    sent_at: at,
                    expires_at: None,
                },
            )
            .unwrap();
        }
        let mut want = header(WANT_MAGIC);
        want.extend_from_slice(&1u32.to_be_bytes());
        want.extend_from_slice(&7u64.to_be_bytes());
        assert_eq!(b.store.sync_want(&body, limits()).unwrap(), Some(want));
        let mut records = header(RECORDS_MAGIC);
        records.extend_from_slice(&2u32.to_be_bytes());
        for seq in [6u64, 7] {
            records.extend_from_slice(&seq.to_be_bytes());
            write_short(&mut records, b"alice").unwrap();
            write_short(&mut records, b"phone").unwrap();
            records.extend_from_slice(&3u64.to_be_bytes());
            write_origin(&mut records, None).unwrap();
            records.extend_from_slice(&4u32.to_be_bytes());
            records.extend_from_slice(b"text");
        }
        let applied = b.store.sync_apply(PEER_KEY, &body, Some(&records), None, limits()).unwrap();
        assert_eq!((applied.messages, applied.received), (1, 7));
        assert!(b.has("good") && !b.has("bad"));
    }

    #[test]
    fn held_messages_are_offered_once_released() {
        let (a, b) = (Device::new(), Device::new());
        a.store
            .hold_message(&crate::store::HeldMessage {
                message: message(GROUP, "held", 1),
                sender_identity_key: b"changed".to_vec(),
            })
            .unwrap();
        sync(&a, &b);
        assert!(!b.has("held"));
        a.store.release_held_messages("alice", b"changed").unwrap();
        sync(&a, &b);
        assert!(b.has("held"));
    }

    #[test]
    fn synced_messages_do_not_count_as_read_here() {
        let (a, b) = (Device::new(), Device::new());
        b.store.put_message(&message(GROUP, "own", 5)).unwrap();
        a.store.put_message(&message(GROUP, "newer", 50)).unwrap();
        sync(&a, &b);
        assert_eq!(b.store.last_received(GROUP).unwrap(), Some(5));
        assert_eq!(b.store.last_received(OTHER_GROUP).unwrap(), None);

        // Read here after all, and it said something else: this device's reading stays.
        let mut read = message(GROUP, "newer", 50);
        read.payload = b"really said".to_vec();
        b.store.confirm_synced(&read, &ORIGIN).unwrap();
        assert_eq!(b.store.last_received(GROUP).unwrap(), Some(50));
        assert_eq!(b.store.message(GROUP, "newer").unwrap().unwrap().payload, b"really said");
        assert!(!b.store.is_synced(GROUP, "newer").unwrap());
        assert_eq!(b.store.origin(GROUP, "newer").unwrap(), Some(ORIGIN));
    }

    #[test]
    fn what_a_message_was_decrypted_from_travels_with_it() {
        let (a, b, c) = (Device::new(), Device::new(), Device::new());
        a.store.put_decrypted(&message(GROUP, "read", 1), &ORIGIN).unwrap();
        a.store.put_message(&message(GROUP, "sent", 2)).unwrap();
        pull(&b, &a, limits());
        pull(&c, &b, limits());
        for device in [&b, &c] {
            assert_eq!(device.store.origin(GROUP, "read").unwrap(), Some(ORIGIN));
            assert!(device.has("sent"));
            assert_eq!(device.store.origin(GROUP, "sent").unwrap(), None);
        }
    }

    #[test]
    fn what_a_message_was_decrypted_from_goes_when_it_does() {
        let removals: [(&str, fn(&Store)); 4] = [
            ("delete_message", |store| store.delete_message(GROUP, "m").unwrap()),
            ("delete_group_messages", |store| store.delete_group_messages(GROUP).unwrap()),
            ("forget_expired", |store| {
                store.set_message_expiry(GROUP, "m", NOW).unwrap();
                assert_eq!(store.forget_expired(NOW).unwrap(), 1);
            }),
            ("forget_sent_before", |store| assert_eq!(store.forget_sent_before(2).unwrap(), 1)),
        ];
        for (name, remove) in removals {
            for is_held in [false, true] {
                let Device { store, _dir } = Device::new();
                if is_held {
                    store.hold_decrypted(&held(message(GROUP, "m", 1)), &ORIGIN).unwrap();
                } else {
                    store.put_decrypted(&message(GROUP, "m", 1), &ORIGIN).unwrap();
                }
                store.put_decrypted(&message(OTHER_GROUP, "m", 3), &ORIGIN).unwrap();
                remove(&store);
                assert_eq!(store.origin(GROUP, "m").unwrap(), None, "{name}, held: {is_held}");
                assert_eq!(store.origin(OTHER_GROUP, "m").unwrap(), Some(ORIGIN), "{name}, held: {is_held}");
            }
        }
    }

    #[test]
    fn a_released_message_keeps_its_origin() {
        let a = Device::new();
        a.store.hold_decrypted(&held(message(GROUP, "released", 1)), &ORIGIN).unwrap();
        a.store.release_held_messages("alice", b"changed").unwrap();
        assert_eq!(a.store.origin(GROUP, "released").unwrap(), Some(ORIGIN));
    }

    #[test]
    fn a_message_held_here_is_neither_asked_for_nor_taken() {
        let (a, b) = (Device::new(), Device::new());
        a.store.hold_decrypted(&held(message(GROUP, "m", 1)), &ORIGIN).unwrap();
        b.store
            .put_message(&CachedMessage {
                payload: b"the peer's word".to_vec(),
                ..message(GROUP, "m", 1)
            })
            .unwrap();
        b.store.set_message_expiry(GROUP, "m", NOW + 5).unwrap();
        let offer = b.store.sync_offer(0, None, NOW).unwrap().bytes;
        assert_eq!(a.store.sync_want(&offer, limits()).unwrap(), None);

        // Sent all the same, it stays out.
        let want = Device::new().store.sync_want(&offer, limits()).unwrap().unwrap();
        let records = b.store.sync_records(&want).unwrap();
        let applied = a.store.sync_apply(PEER_KEY, &offer, Some(&records), None, limits()).unwrap();
        assert_eq!(applied.messages, 0);
        assert!(!a.has("m"));

        // What is released is this device's own reading, with its origin, and it counts as read here.
        assert_eq!(a.store.release_held_messages("alice", b"changed").unwrap(), 1);
        assert_eq!(a.store.message(GROUP, "m").unwrap().unwrap(), message(GROUP, "m", 1));
        assert_eq!(a.store.origin(GROUP, "m").unwrap(), Some(ORIGIN));
        assert_eq!(a.store.last_received(GROUP).unwrap(), Some(1));
        // Its time to go came with the offer, held or not.
        assert_eq!(a.store.forget_expired(NOW + 5).unwrap(), 1);
        assert!(!a.has("m"));
    }

    /// `to` takes in one message of `sender`'s that a peer says came under `sender_key`; whether it is here then.
    fn takes_from(to: &Device, sender: &str, sender_key: Option<&[u8]>, sent_at: i64) -> bool {
        let peer = Device::new();
        let id = format!("{sent_at} {sender_key:?}").chars().take(MAX_ID).collect::<String>();
        let mut said = message(GROUP, &id, sent_at);
        said.sender_user_id = sender.into();
        peer.store.put_message(&said).unwrap();
        let origin = Origin {
            hash: [0x44; 32],
            sender_key: sender_key.map(|key| key.try_into().unwrap()),
            certificate: None,
        };
        peer.store.set_origin(GROUP, &id, Some(&origin)).unwrap();
        let offer = peer.store.sync_offer(0, None, NOW).unwrap().bytes;
        let want = to.store.sync_want(&offer, limits()).unwrap().unwrap();
        let records = peer.store.sync_records(&want).unwrap();
        let applied = to.store.sync_apply(PEER_KEY, &offer, Some(&records), Some(ME), limits()).unwrap();
        assert_eq!(applied.messages, usize::from(to.has(&id)));
        assert_eq!(applied.received, peer.store.sync_head().unwrap(), "passed over, not asked for again");
        assert!(to.store.pending_identity_changes().unwrap().is_empty());
        to.has(&id)
    }

    #[test]
    fn a_message_under_a_key_this_device_refuses_is_passed_over() {
        let a = Device::new();
        assert!(takes_from(&a, BOB, Some(OTHER_KEY), 1), "nobody is pinned yet");

        // Pinned at 500 seconds, which is 500,000 milliseconds.
        a.store.pin_identity(BOB, KEY, 500).unwrap();
        assert!(!takes_from(&a, BOB, Some(OTHER_KEY), 500_000));
        assert!(!takes_from(&a, BOB, Some(OTHER_KEY), 900_000));
        assert!(takes_from(&a, BOB, Some(OTHER_KEY), 499_999), "history from before the pin");
        assert!(takes_from(&a, BOB, Some(KEY), 900_001));
        assert!(takes_from(&a, BOB, None, 900_002), "no key is known for it");
        assert!(takes_from(&a, CAROL, Some(OTHER_KEY), 900_003), "nobody this device has met");

        // The person may have replaced their own identity.
        a.store.pin_identity(ME, MY_KEY, 1).unwrap();
        assert!(takes_from(&a, ME, Some(OTHER_KEY), 900_004));
    }

    #[test]
    fn accepting_a_key_has_every_peer_compared_with_again_or_nothing_is_released() {
        let (a, b) = (Device::new(), Device::new());
        a.store.hold_decrypted(&held(message(GROUP, "held", 1)), &ORIGIN).unwrap();
        b.store.put_message(&message(GROUP, "other", 2)).unwrap();
        let peer = b.store.sync_store_id().unwrap();
        pull(&a, &b, limits());
        let at = a.store.sync_received(PEER_KEY, &peer).unwrap();
        assert!(at > 0);

        a.store
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER refuse_restart BEFORE DELETE ON rd_sync_positions BEGIN SELECT RAISE(ABORT, 'x'); END",
            )
            .unwrap();
        assert!(a.store.release_held_messages("alice", b"changed").is_err());
        assert!(!a.has("held"));
        assert_eq!(a.store.held_messages(GROUP).unwrap().len(), 1);
        assert_eq!(a.store.sync_received(PEER_KEY, &peer).unwrap(), at);

        a.store.connection.execute_batch("DROP TRIGGER refuse_restart").unwrap();
        assert_eq!(a.store.release_held_messages("alice", b"changed").unwrap(), 1);
        assert!(a.has("held"));
        assert_eq!(a.store.sync_received(PEER_KEY, &peer).unwrap(), 0);
    }

    /// The copy came before this device knew anybody; then it read the message itself, and the sender's key is not
    /// the one it has pinned since.
    #[test]
    fn a_copy_gives_way_to_a_held_reading_of_the_same_message() {
        let (a, b, c) = (Device::new(), Device::new(), Device::new());
        b.store.put_message(&message(GROUP, "m", 50)).unwrap();
        b.store.set_message_expiry(GROUP, "m", NOW + 5).unwrap();
        pull(&a, &b, limits());
        assert!(a.has("m") && a.store.is_synced(GROUP, "m").unwrap());

        let mut read = held(message(GROUP, "m", 50));
        read.message.payload = b"really said".to_vec();
        a.store.withhold_synced(&read, &ORIGIN).unwrap();
        assert!(!a.has("m"));
        assert!(!a.store.is_synced(GROUP, "m").unwrap());
        assert!(a.store.search_pending(10).unwrap().is_empty());
        assert_eq!(a.store.held_messages(GROUP).unwrap(), vec![read.clone()]);
        assert_eq!(messages_taken(&pull(&c, &a, limits())), 0, "it is not in the log");
        a.store.sync_restart().unwrap();
        assert_eq!(messages_taken(&pull(&a, &b, limits())), 0);

        a.store.release_held_messages("alice", b"changed").unwrap();
        assert_eq!(a.store.message(GROUP, "m").unwrap().unwrap(), read.message);
        assert_eq!(a.store.last_received(GROUP).unwrap(), Some(50));
        assert_eq!(a.store.search_pending(10).unwrap().len(), 1);
        assert_eq!(messages_taken(&pull(&c, &a, limits())), 1);
        assert_eq!(a.store.forget_expired(NOW + 5).unwrap(), 1);
    }

    #[test]
    fn a_hash_or_a_senders_key_of_any_other_length_is_refused() {
        let a = Device::new();
        a.store.put_message(&message(GROUP, "m", 1)).unwrap();
        let offer = a.store.sync_offer(0, None, NOW).unwrap().bytes;
        let seq = *read_offer(&offer).unwrap().entries.keys().next().unwrap();
        let records = |hash: &[u8], sender_key: &[u8]| {
            let mut bytes = header(RECORDS_MAGIC);
            bytes.extend_from_slice(&1u32.to_be_bytes());
            bytes.extend_from_slice(&seq.to_be_bytes());
            write_short(&mut bytes, b"alice").unwrap();
            write_short(&mut bytes, b"phone").unwrap();
            bytes.extend_from_slice(&3u64.to_be_bytes());
            write_short(&mut bytes, hash).unwrap();
            write_short(&mut bytes, sender_key).unwrap();
            bytes.extend_from_slice(&0u16.to_be_bytes());
            bytes.extend_from_slice(&4u32.to_be_bytes());
            bytes.extend_from_slice(b"said");
            bytes
        };
        let refused = |hash: &[u8], sender_key: &[u8]| {
            let b = Device::new();
            let refused = b.store.sync_apply(PEER_KEY, &offer, Some(&records(hash, sender_key)), None, limits());
            assert!(!b.has("m"));
            matches!(refused, Err(CryptoError::Malformed(_)))
        };
        for length in [1, 31, 33, 64, 255] {
            assert!(refused(&vec![7; length], &[]), "a hash of {length}");
            assert!(refused(&ORIGIN.hash, &vec![7; length]), "a key of {length}");
        }
        assert!(refused(&[], KEY), "a key and no hash");
        let keyless = Origin {
            sender_key: None,
            ..ORIGIN
        };
        for (hash, sender_key, origin) in [
            (&[][..], &[][..], None),
            (&ORIGIN.hash, &[], Some(keyless)),
            (&ORIGIN.hash, KEY, Some(ORIGIN)),
        ] {
            let b = Device::new();
            b.store.sync_apply(PEER_KEY, &offer, Some(&records(hash, sender_key)), None, limits()).unwrap();
            assert!(b.has("m"));
            assert_eq!(b.store.origin(GROUP, "m").unwrap(), origin);
        }
    }

    #[test]
    fn a_store_that_kept_no_certificates_does_from_then_on() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        let store = Store::open(&path, &[1; 32]).unwrap();
        store.put_decrypted(&message(GROUP, "old", 1), &ORIGIN).unwrap();
        store
            .connection
            .execute_batch(
                "ALTER TABLE rd_message_origins DROP COLUMN sender_certificate; DROP TABLE rd_sender_certificates",
            )
            .unwrap();
        drop(store);

        let store = Store::open(&path, &[1; 32]).unwrap();
        assert_eq!(store.origin(GROUP, "old").unwrap(), Some(ORIGIN));
        let certified = Origin {
            certificate: Some(b"certificate".to_vec()),
            ..ORIGIN
        };
        for id in ["a", "b"] {
            store.put_decrypted(&message(GROUP, id, 2), &certified).unwrap();
            assert_eq!(store.origin(GROUP, id).unwrap().as_ref(), Some(&certified));
        }
        let kept: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM rd_sender_certificates", [], |row| row.get(0))
            .unwrap();
        assert_eq!(kept, 1, "one row, however many messages");
    }

    #[test]
    fn a_store_that_has_the_log_but_no_origins_is_given_the_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        let store = Store::open(&path, &[1; 32]).unwrap();
        store.put_message(&message(GROUP, "m", 1)).unwrap();
        store.connection.execute_batch("DROP TABLE rd_message_origins").unwrap();
        drop(store);

        let store = Store::open(&path, &[1; 32]).unwrap();
        assert_eq!(store.origin(GROUP, "m").unwrap(), None);
        store.put_decrypted(&message(GROUP, "next", 2), &ORIGIN).unwrap();
        assert_eq!(store.origin(GROUP, "next").unwrap(), Some(ORIGIN));
    }

    /// `pull` under `key`, for a peer that is not the one `PEER_KEY` stands for.
    fn pull_as(key: &[u8], to: &Device, from: &Device) -> usize {
        let mut taken = 0;
        loop {
            let after = to.store.sync_received(key, &from.store.sync_store_id().unwrap()).unwrap();
            let offer = from.store.sync_offer(after, None, NOW).unwrap();
            let want = to.store.sync_want(&offer.bytes, limits()).unwrap();
            let records = want.map(|want| from.store.sync_records(&want).unwrap());
            let applied = to.store.sync_apply(key, &offer.bytes, records.as_deref(), None, limits()).unwrap();
            taken += applied.messages;
            if !applied.more {
                return taken;
            }
        }
    }

    #[test]
    fn a_peer_naming_another_devices_store_does_not_move_the_position_kept_for_that_device() {
        let (honest, hostile, reader) = (Device::new(), Device::new(), Device::new());
        honest.store.put_message(&message(GROUP, "honest", 1)).unwrap();
        for at in 0..20 {
            hostile.store.put_message(&message(OTHER_GROUP, &format!("h{at}"), at)).unwrap();
        }
        // The hostile device says it is the honest one's store, with a log that is far ahead.
        let honest_id = honest.store.sync_store_id().unwrap();
        hostile
            .store
            .connection
            .execute("UPDATE rd_meta SET value = ?1 WHERE key = ?2", params![honest_id, META_STORE_ID])
            .unwrap();
        assert_eq!(hostile.store.sync_store_id().unwrap(), honest_id);

        let hostile_key = [0x66; 32];
        assert_eq!(pull_as(&hostile_key, &reader, &hostile), 20);
        assert_eq!(reader.store.sync_received(&hostile_key, &honest_id).unwrap(), 20);
        // What the honest device's position is does not change, and its history still comes in.
        assert_eq!(reader.store.sync_received(PEER_KEY, &honest_id).unwrap(), 0);
        assert_eq!(messages_taken(&pull(&reader, &honest, limits())), 1);
        assert!(reader.has("honest"));
    }

    #[test]
    fn a_sync_key_that_is_not_32_bytes_is_refused() {
        let (a, b) = (Device::new(), Device::new());
        let offer = a.store.sync_offer(0, None, NOW).unwrap();
        for key in [&[][..], &[0x55; 31], &[0x55; 33]] {
            assert!(b.store.sync_received(key, &a.store.sync_store_id().unwrap()).is_err());
            assert!(b.store.sync_apply(key, &offer.bytes, None, None, limits()).is_err());
        }
    }

    #[test]
    fn a_peer_key_keeps_positions_for_a_few_stores_only_and_the_oldest_goes() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m", 1)).unwrap();
        let offer_for = |store_id: [u8; STORE_ID_LENGTH]| {
            a.store
                .connection
                .execute("UPDATE rd_meta SET value = ?1 WHERE key = ?2", params![store_id.as_slice(), META_STORE_ID])
                .unwrap();
            a.store.sync_offer(0, None, NOW).unwrap().bytes
        };
        let id = |n: u8| [n; STORE_ID_LENGTH];
        let limit = MAX_STORES_PER_PEER as u8;
        for n in 0..limit + 10 {
            b.store.sync_apply(PEER_KEY, &offer_for(id(n)), None, None, limits()).unwrap();
        }
        // Another key's positions are not touched by it.
        let other_key = [0x66; 32];
        b.store.sync_apply(&other_key, &offer_for(id(0)), None, None, limits()).unwrap();

        let kept: i64 = b
            .store
            .connection
            .query_row("SELECT COUNT(*) FROM rd_sync_positions WHERE peer_key = ?1", [PEER_KEY], |row| row.get(0))
            .unwrap();
        assert_eq!(kept, MAX_STORES_PER_PEER);
        // Only the newest are kept. A store of the oldest is read again from 0, which costs nothing but work.
        let head = a.store.sync_head().unwrap();
        assert_eq!(head, 1);
        for n in 0..10 {
            assert_eq!(b.store.sync_received(PEER_KEY, &id(n)).unwrap(), 0, "store {n}");
        }
        for n in 10..limit + 10 {
            assert_eq!(b.store.sync_received(PEER_KEY, &id(n)).unwrap(), head, "store {n}");
        }
        assert_eq!(b.store.sync_received(&other_key, &id(0)).unwrap(), head);
    }

    #[test]
    fn a_restart_forgets_the_positions_of_every_key() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m", 1)).unwrap();
        let id = a.store.sync_store_id().unwrap();
        pull(&b, &a, limits());
        pull_as(&[0x66; 32], &b, &a);
        assert!(b.store.sync_received(PEER_KEY, &id).unwrap() > 0);
        assert!(b.store.sync_received(&[0x66; 32], &id).unwrap() > 0);
        b.store.sync_restart().unwrap();
        assert_eq!(b.store.sync_received(PEER_KEY, &id).unwrap(), 0);
        assert_eq!(b.store.sync_received(&[0x66; 32], &id).unwrap(), 0);
    }

    #[test]
    fn a_store_from_an_earlier_build_with_positions_by_store_id_alone_opens_and_works() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        let store = Store::open(&path, &[1; 32]).unwrap();
        store
            .connection
            .execute_batch(
                "DROP TABLE rd_sync_positions;
                 CREATE TABLE rd_sync_peers (store_id BLOB PRIMARY KEY, received INTEGER NOT NULL);
                 INSERT INTO rd_sync_peers VALUES (x'01010101010101010101010101010101', 99);",
            )
            .unwrap();
        drop(store);

        let b = Device {
            store: Store::open(&path, &[1; 32]).unwrap(),
            _dir: dir,
        };
        let old_table: i64 = b
            .store
            .connection
            .query_row("SELECT COUNT(*) FROM sqlite_master WHERE name = 'rd_sync_peers'", [], |row| row.get(0))
            .unwrap();
        assert_eq!(old_table, 0);
        assert_eq!(b.store.sync_received(PEER_KEY, &[1; STORE_ID_LENGTH]).unwrap(), 0);
        let a = Device::new();
        a.store.put_message(&message(GROUP, "m", 1)).unwrap();
        assert_eq!(messages_taken(&pull(&b, &a, limits())), 1);
        assert!(b.has("m"));
    }

    #[test]
    fn synced_messages_are_queued_for_search() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m", 1)).unwrap();
        sync(&a, &b);
        assert_eq!(b.store.search_pending(10).unwrap().len(), 1);
    }

    #[test]
    fn a_store_made_again_is_read_from_the_start() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m1", 1)).unwrap();
        sync(&a, &b);
        let replaced = Device::new();
        replaced.store.put_message(&message(GROUP, "m2", 2)).unwrap();
        assert_ne!(a.store.sync_store_id().unwrap(), replaced.store.sync_store_id().unwrap());
        assert_eq!(messages_taken(&pull(&b, &replaced, limits())), 1);
    }

    #[test]
    fn erasing_the_newest_messages_does_not_lower_the_head_and_a_pull_still_finishes() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "keep", 1)).unwrap();
        a.store.put_message(&message(GROUP, "gone", 2)).unwrap();
        a.store.set_message_expiry(GROUP, "gone", NOW - 1).unwrap();
        let head = a.store.sync_head().unwrap();
        pull(&b, &a, limits());
        assert_eq!(b.store.sync_received(PEER_KEY, &a.store.sync_store_id().unwrap()).unwrap(), head);

        assert_eq!(a.store.forget_expired(NOW).unwrap(), 1);
        assert_eq!(a.store.sync_head().unwrap(), head);

        // The peer that had read it all has nothing more to read and is not ahead of anything.
        let steps = pull(&b, &a, limits());
        assert_eq!(steps.len(), 1);
        assert!(!steps[0].more);
        assert_eq!(b.store.sync_received(PEER_KEY, &a.store.sync_store_id().unwrap()).unwrap(), head);

        // A new peer reads what is left in one step and ends at the head, not at the last row left.
        let c = Device::new();
        let steps = pull(&c, &a, limits());
        assert_eq!(steps.len(), 1);
        assert_eq!(messages_taken(&steps), 1);
        assert_eq!(c.store.sync_received(PEER_KEY, &a.store.sync_store_id().unwrap()).unwrap(), head);
    }

    #[test]
    fn a_store_restored_from_a_copy_offers_its_new_entries_again_to_a_peer_that_asks_from_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        let copy = dir.path().join("copy.db");
        let open = || Store::open(&path, &[1; 32]).unwrap();

        let store = open();
        store.put_message(&message(GROUP, "m1", 1)).unwrap();
        drop(store);
        std::fs::copy(&path, &copy).unwrap();

        // The original goes further, and a peer reads all of it.
        let store = open();
        store.put_message(&message(GROUP, "m2", 2)).unwrap();
        store.put_message(&message(GROUP, "m3", 3)).unwrap();
        let id = store.sync_store_id().unwrap();
        let peer = Device::new();
        let original = Device {
            _dir: tempfile::tempdir().unwrap(),
            store,
        };
        pull(&peer, &original, limits());
        assert_eq!(peer.store.sync_received(PEER_KEY, &id).unwrap(), 3);
        drop(original);

        // Back to the copy: the same id, a lower head, and the position 2 given out again.
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(dir.path().join(format!("s.db{suffix}")));
        }
        std::fs::copy(&copy, &path).unwrap();
        let store = open();
        assert_eq!(store.sync_store_id().unwrap(), id);
        assert_eq!(store.sync_head().unwrap(), 1);
        store.put_message(&message(GROUP, "n1", 4)).unwrap();
        let restored = Device {
            _dir: tempfile::tempdir().unwrap(),
            store,
        };

        // From where it was, the peer passes over the new entry for good; the offer at least tells it that it
        // is ahead, which brings its position down to the head.
        let offer = restored.store.sync_offer(3, None, NOW).unwrap();
        assert_eq!(offer.entries, 0);
        assert!(!offer.more);
        assert_eq!(peer.store.sync_apply(PEER_KEY, &offer.bytes, None, None, limits()).unwrap().received, 2);
        assert!(!peer.has("n1"));
        peer.store.connection.execute("UPDATE rd_sync_positions SET received = 3", []).unwrap();

        // From the start, it is offered them and takes them.
        let offer = restored.store.sync_offer(0, None, NOW).unwrap();
        let want = peer.store.sync_want(&offer.bytes, limits()).unwrap().unwrap();
        let records = restored.store.sync_records(&want).unwrap();
        let applied = peer.store.sync_apply(PEER_KEY, &offer.bytes, Some(&records), None, limits()).unwrap();
        assert_eq!(applied.messages, 1);
        assert!(!applied.more);
        assert!(peer.has("n1"));
        // The position came down to what the offer said, so a normal pull is now up to date.
        assert_eq!(peer.store.sync_received(PEER_KEY, &id).unwrap(), 2);
        assert_eq!(messages_taken(&pull(&peer, &restored, limits())), 0);
    }

    #[test]
    fn a_peer_whose_position_is_above_the_head_settles_at_the_head() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m1", 1)).unwrap();
        a.store.put_message(&message(GROUP, "m2", 2)).unwrap();
        pull(&b, &a, limits());
        let id = a.store.sync_store_id().unwrap();
        assert_eq!(b.store.sync_received(PEER_KEY, &id).unwrap(), 2);

        // The peer thinks it has read to 50, which is more than there is.
        b.store
            .connection
            .execute("UPDATE rd_sync_positions SET received = 50", [])
            .unwrap();
        let offer = a.store.sync_offer(50, None, NOW).unwrap();
        assert_eq!(offer.entries, 0);
        assert!(!offer.more);
        let applied = b.store.sync_apply(PEER_KEY, &offer.bytes, None, None, limits()).unwrap();
        assert!(!applied.more);
        assert_eq!(applied.received, 2);
        assert_eq!(b.store.sync_received(PEER_KEY, &id).unwrap(), 2);

        // Taken from a position of 50 as well as from one of 2 (the peer is made to think it is ahead).
        b.store
            .connection
            .execute("UPDATE rd_sync_positions SET received = 50", [])
            .unwrap();
        let steps = pull(&b, &a, limits());
        assert_eq!(steps.len(), 1);
        assert_eq!(b.store.sync_received(PEER_KEY, &id).unwrap(), 2);
    }

    #[test]
    fn records_nobody_offered_are_not_taken() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m1", 1)).unwrap();
        let offer = a.store.sync_offer(0, None, NOW).unwrap();
        a.store.put_message(&message(GROUP, "m2", 2)).unwrap();
        let wider = a.store.sync_offer(0, None, NOW).unwrap();
        let want = b.store.sync_want(&wider.bytes, limits()).unwrap().unwrap();
        let records = a.store.sync_records(&want).unwrap();
        let applied = b.store.sync_apply(PEER_KEY, &offer.bytes, Some(&records), None, limits()).unwrap();
        assert_eq!(applied.messages, 1);
        assert!(!b.has("m2"));
    }

    #[test]
    fn damaged_bytes_are_refused() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m", 1)).unwrap();
        a.store.pin_identity(BOB, KEY, 1).unwrap();
        let offer = a.store.sync_offer(0, None, NOW).unwrap().bytes;
        let want = b.store.sync_want(&offer, limits()).unwrap().unwrap();
        let records = a.store.sync_records(&want).unwrap();
        for length in 0..offer.len() {
            assert!(b.store.sync_want(&offer[..length], limits()).is_err(), "offer of {length}");
        }
        for length in 0..want.len() {
            assert!(a.store.sync_records(&want[..length]).is_err(), "want of {length}");
        }
        for length in 0..records.len() {
            let cut = Some(&records[..length]);
            assert!(b.store.sync_apply(PEER_KEY, &offer, cut, None, limits()).is_err(), "records of {length}");
        }
        let mut longer = offer.clone();
        longer.push(0);
        assert!(b.store.sync_want(&longer, limits()).is_err());
        assert!(b.store.sync_want(&want, limits()).is_err(), "another kind of message");
        assert!(!b.has("m"));
    }

    #[test]
    fn ids_the_format_cannot_carry_do_not_stop_the_steps_after_them() {
        let (a, b) = (Device::new(), Device::new());
        // Written by a build that did not check the ids: empty, longer than the reader takes, and longer than a
        // length byte carries. `delete_message` writes none of these any more.
        for id in [String::new(), "x".repeat(65), "x".repeat(256)] {
            a.store
                .connection
                .execute(
                    "INSERT INTO rd_forgotten (group_id, message_id, forgotten_at) VALUES (?1, ?2, ?3)",
                    params![GROUP, id, 1],
                )
                .unwrap();
        }
        a.store.pin_identity(BOB, &[5; 65], 2).unwrap();
        a.store.put_message(&message(GROUP, "normal", 3)).unwrap();

        let steps = pull(&b, &a, limits());
        assert!(!steps.last().unwrap().more);
        assert_eq!(messages_taken(&steps), 1);
        assert!(b.has("normal"));
        assert!(b.store.pinned_identity(BOB).unwrap().is_none());
    }

    #[test]
    fn a_pin_or_profile_key_of_the_wrong_shape_is_not_offered() {
        let (a, b) = (Device::new(), Device::new());
        // A one-byte key, and an id that is not the one canonical spelling.
        a.store.pin_identity(BOB, &[5], 1).unwrap();
        a.store.replace_identity(&BOB.to_uppercase(), KEY, 1).unwrap();
        a.store.remember_profile_key(&BOB.to_uppercase(), KEY, 1).unwrap();
        a.store.pin_identity(CAROL, KEY, 1).unwrap();

        pull(&b, &a, limits());
        assert!(b.store.pinned_identity(BOB).unwrap().is_none());
        assert!(b.store.pinned_identity(&BOB.to_uppercase()).unwrap().is_none());
        assert!(b.store.profile_key(&BOB.to_uppercase()).unwrap().is_none());
        assert!(b.store.pinned_identity(CAROL).unwrap().is_some());
    }

    #[test]
    fn a_hand_made_pin_of_the_wrong_shape_is_not_stored_and_the_rest_of_the_step_comes_in() {
        let (a, b) = (Device::new(), Device::new());
        a.store.put_message(&message(GROUP, "m", 1)).unwrap();
        let store_id = a.store.sync_store_id().unwrap();
        let real = a.store.sync_offer(0, None, NOW).unwrap();
        let message_seq = *read_offer(&real.bytes).unwrap().entries.keys().next().unwrap();
        let entries = [
            (
                message_seq,
                Entry::Message {
                    group_id: GROUP.to_vec(),
                    message_id: "m".into(),
                    sent_at: 1,
                    expires_at: None,
                },
            ),
            (
                message_seq + 1,
                Entry::Pin {
                    user_id: BOB.into(),
                    identity_key: vec![5],
                    verified: false,
                    first_seen: 1,
                },
            ),
            (
                message_seq + 2,
                Entry::ProfileKey {
                    user_id: BOB.into(),
                    key: vec![4; 31],
                    learned_at: 1,
                },
            ),
            (
                message_seq + 3,
                Entry::Pin {
                    user_id: CAROL.into(),
                    identity_key: KEY.to_vec(),
                    verified: true,
                    first_seen: 1,
                },
            ),
        ];
        let mut offer = header(OFFER_MAGIC);
        offer.extend_from_slice(&store_id);
        offer.extend_from_slice(&0u64.to_be_bytes());
        offer.extend_from_slice(&(message_seq + 3).to_be_bytes());
        offer.push(0);
        offer.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (seq, entry) in &entries {
            write_entry(&mut offer, *seq, entry).unwrap();
        }

        let want = b.store.sync_want(&offer, limits()).unwrap().unwrap();
        let records = a.store.sync_records(&want).unwrap();
        let applied = b.store.sync_apply(PEER_KEY, &offer, Some(&records), None, limits()).unwrap();
        assert_eq!((applied.messages, applied.people), (1, 1));
        assert!(b.has("m"));
        assert!(b.store.pinned_identity(BOB).unwrap().is_none());
        assert!(b.store.profile_key(BOB).unwrap().is_none());
        assert!(b.store.pinned_identity(CAROL).unwrap().unwrap().verified);
        assert_eq!(b.store.sync_received(PEER_KEY, &store_id).unwrap(), message_seq + 3);
    }

    #[test]
    fn a_tombstone_for_an_id_the_format_cannot_carry_is_not_written() {
        let long = "x".repeat(300);
        let a = Device::new();
        a.store.delete_message(GROUP, "").unwrap();
        a.store.delete_message(GROUP, &long).unwrap();
        assert_eq!(rows(&a.store, "rd_forgotten"), 0);
        assert_eq!(rows(&a.store, "rd_sync_log"), 0);

        // What the store holds under such an id is still erased.
        a.store.put_message(&message(GROUP, &long, 1)).unwrap();
        a.store.delete_message(GROUP, &long).unwrap();
        assert!(!a.has(&long));
        assert_eq!(rows(&a.store, "rd_forgotten"), 0);
    }

    #[test]
    fn a_channel_accepted_again_is_offered_what_was_passed_over() {
        let (a, b) = (Device::new(), Device::new());
        b.store.put_message(&message(GROUP, "m", 1)).unwrap();
        a.store.delete_group_messages(GROUP).unwrap();
        let peer = b.store.sync_store_id().unwrap();
        pull(&a, &b, limits());
        assert!(!a.has("m"));
        assert!(a.store.sync_received(PEER_KEY, &peer).unwrap() > 0);

        a.store.sync_accept(GROUP).unwrap();
        assert!(!a.store.sync_refuses(GROUP).unwrap());
        assert_eq!(a.store.sync_received(PEER_KEY, &peer).unwrap(), 0);
        assert_eq!(messages_taken(&pull(&a, &b, limits())), 1);
        assert!(a.has("m"));
    }

    #[test]
    fn a_channel_stays_refused_when_the_peers_positions_cannot_be_reset() {
        let (a, b) = (Device::new(), Device::new());
        b.store.put_message(&message(GROUP, "m", 1)).unwrap();
        a.store.delete_group_messages(GROUP).unwrap();
        let peer = b.store.sync_store_id().unwrap();
        pull(&a, &b, limits());

        // The second write fails: the first must be undone with it.
        a.store
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER refuse_restart BEFORE DELETE ON rd_sync_positions BEGIN SELECT RAISE(ABORT, 'x'); END",
            )
            .unwrap();
        assert!(a.store.sync_accept(GROUP).is_err());
        assert!(a.store.sync_refuses(GROUP).unwrap());
        assert!(a.store.sync_received(PEER_KEY, &peer).unwrap() > 0);
    }

    /// `a` has passed over a message of `b`'s (its channel is refused), then takes an offer of what is newer, and
    /// `event` happens before the offer is applied. Gives the peer's store id and what the step said.
    fn step_cut_across(a: &Device, b: &Device, event: impl Fn(&Device)) -> (Vec<u8>, SyncApplied) {
        b.store.put_message(&message(OTHER_GROUP, "passed", 1)).unwrap();
        a.store.delete_group_messages(OTHER_GROUP).unwrap();
        let peer = b.store.sync_store_id().unwrap();
        pull(a, b, limits());
        assert!(a.store.message(OTHER_GROUP, "passed").unwrap().is_none());
        let at = a.store.sync_received(PEER_KEY, &peer).unwrap();
        assert!(at > 0);

        b.store.put_message(&message(GROUP, "newer", 2)).unwrap();
        let offer = b.store.sync_offer(at, None, NOW).unwrap();
        let want = a.store.sync_want(&offer.bytes, limits()).unwrap().unwrap();
        let records = b.store.sync_records(&want).unwrap();
        event(a);
        assert_eq!(a.store.sync_received(PEER_KEY, &peer).unwrap(), 0);
        let applied = a.store.sync_apply(PEER_KEY, &offer.bytes, Some(&records), None, limits()).unwrap();
        (peer, applied)
    }

    /// What `a` is left with after such a step: the messages are in, the position is still 0, and the next pull
    /// brings what had been passed over.
    fn assert_nothing_is_passed_over_for_good(a: &Device, b: &Device, peer: &[u8], applied: &SyncApplied) {
        assert_eq!(applied.messages, 1);
        assert!(a.has("newer"));
        assert_eq!(applied.received, 0);
        assert!(applied.more, "not level: the caller goes on from the position kept");
        assert_eq!(a.store.sync_received(PEER_KEY, peer).unwrap(), 0);

        pull(a, b, limits());
        assert!(a.store.message(OTHER_GROUP, "passed").unwrap().is_some());
        assert_eq!(a.store.sync_received(PEER_KEY, peer).unwrap(), b.store.sync_head().unwrap());
    }

    #[test]
    fn a_restart_in_the_middle_of_a_step_does_not_lose_what_was_passed_over() {
        let (a, b) = (Device::new(), Device::new());
        let (peer, applied) = step_cut_across(&a, &b, |a| {
            a.store.connection.execute("DELETE FROM rd_sync_refused", []).unwrap();
            a.store.sync_restart().unwrap();
        });
        assert_nothing_is_passed_over_for_good(&a, &b, &peer, &applied);
    }

    #[test]
    fn accepting_a_channel_in_the_middle_of_a_step_does_not_lose_what_was_passed_over() {
        let (a, b) = (Device::new(), Device::new());
        let (peer, applied) = step_cut_across(&a, &b, |a| a.store.sync_accept(OTHER_GROUP).unwrap());
        assert_nothing_is_passed_over_for_good(&a, &b, &peer, &applied);
    }

    #[test]
    fn releasing_messages_in_the_middle_of_a_step_does_not_lose_what_was_passed_over() {
        let (a, b) = (Device::new(), Device::new());
        let (peer, applied) = step_cut_across(&a, &b, |a| {
            a.store.connection.execute("DELETE FROM rd_sync_refused", []).unwrap();
            a.store.hold_decrypted(&held(message(GROUP, "held", 9)), &ORIGIN).unwrap();
            assert_eq!(a.store.release_held_messages("alice", b"changed").unwrap(), 1);
        });
        assert_nothing_is_passed_over_for_good(&a, &b, &peer, &applied);
    }

    #[test]
    fn a_resumed_pull_goes_on_from_the_position_kept() {
        let (a, b) = (Device::new(), Device::new());
        for i in 0..3 {
            b.store.put_message(&message(GROUP, &format!("m{i}"), i)).unwrap();
        }
        let peer = b.store.sync_store_id().unwrap();
        // A step that was asked for and never applied changes nothing, so the next one starts from the same place.
        let offer = b.store.sync_offer(0, None, NOW).unwrap();
        a.store.sync_want(&offer.bytes, limits()).unwrap();
        assert_eq!(a.store.sync_received(PEER_KEY, &peer).unwrap(), 0);

        assert_eq!(messages_taken(&pull(&a, &b, limits())), 3);
        b.store.put_message(&message(GROUP, "m3", 3)).unwrap();
        let steps = pull(&a, &b, limits());
        assert_eq!(steps.len(), 1);
        assert_eq!((steps[0].messages, steps[0].received, steps[0].more), (1, 4, false));
        assert_eq!(a.store.sync_received(PEER_KEY, &peer).unwrap(), 4);
    }

    #[test]
    fn an_offer_whose_entries_are_not_after_where_it_starts_is_refused() {
        let b = Device::new();
        b.store.put_message(&message(GROUP, "m1", 1)).unwrap();
        b.store.put_message(&message(GROUP, "m2", 2)).unwrap();
        let offer = b.store.sync_offer(0, None, NOW).unwrap();
        assert!(read_offer(&offer.bytes).is_ok());

        // `after` is the 16 bytes after the header and the store id; the entries are at 1 and 2.
        let at = header(OFFER_MAGIC).len() + STORE_ID_LENGTH;
        for after in [1u64, 2, 3] {
            let mut bytes = offer.bytes.clone();
            bytes[at..at + 8].copy_from_slice(&after.to_be_bytes());
            assert!(read_offer(&bytes).is_err(), "after {after}");
        }
        // A head below `after` is honest only with nothing to offer.
        let behind = b.store.sync_offer(50, None, NOW).unwrap();
        assert!(read_offer(&behind.bytes).is_ok());
        let mut bytes = offer.bytes.clone();
        bytes[at..at + 8].copy_from_slice(&50u64.to_be_bytes());
        assert!(read_offer(&bytes).is_err());
    }

    fn rows(store: &Store, table: &str) -> i64 {
        store
            .connection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))
            .unwrap()
    }
}
