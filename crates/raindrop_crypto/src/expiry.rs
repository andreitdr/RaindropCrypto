//! Forgetting messages on time: those that disappear, and, if the person asks, everything older than a while.
//!
//! The message cache ([`crate::store`]) is the only copy of a message's plaintext on a device, so this is
//! where it goes. A message in a channel whose messages disappear carries the time the server will remove it;
//! the client records it ([`Store::set_message_expiry`]) and, from then on, [`Store::forget_expired`] erases the
//! message, its held copy and what there is of it to search, all in one transaction, once the time has
//! passed. [`Store::forget_sent_before`] does the same for everything sent before a time, for a person who
//! wants their device to keep less.

use rusqlite::{Connection, params};

use crate::error::Result;
use crate::search;
use crate::store::Store;

/// How many messages one pass forgets before looking again.
const BATCH: usize = 500;

/// Creates the table of message expiry times in a store that has not had it.
pub(crate) fn create(connection: &Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS rd_message_expiry (
             group_id   BLOB NOT NULL,
             message_id TEXT NOT NULL,
             expires_at INTEGER NOT NULL,
             PRIMARY KEY (group_id, message_id)
         );
         CREATE INDEX IF NOT EXISTS rd_message_expiry_by_time ON rd_message_expiry (expires_at);",
    )?;
    Ok(())
}

/// Erases one message's plaintext, held copy, search entry, expiry and what it was decrypted from, inside
/// `connection`'s transaction.
pub(crate) fn forget(connection: &Connection, group_id: &[u8], message_id: &str) -> Result<()> {
    for table in ["rd_messages", "rd_held_messages", "rd_message_expiry", "rd_message_origins"] {
        connection.execute(
            &format!("DELETE FROM {table} WHERE group_id = ?1 AND message_id = ?2"),
            params![group_id, message_id],
        )?;
    }
    search::forget_message(connection, group_id, message_id)
}

impl Store {
    /// Records when a message (or an update to one) disappears, in Unix milliseconds. Recording it again
    /// replaces the time.
    pub fn set_message_expiry(&self, group_id: &[u8], message_id: &str, expires_at_unix_ms: i64) -> Result<()> {
        self.connection.execute(
            "INSERT INTO rd_message_expiry (group_id, message_id, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (group_id, message_id) DO UPDATE SET expires_at = excluded.expires_at",
            params![group_id, message_id, expires_at_unix_ms],
        )?;
        Ok(())
    }

    /// Erases every message whose time came at or before `now_unix_ms`. Returns how many.
    pub fn forget_expired(&self, now_unix_ms: i64) -> Result<u32> {
        self.forget_where(
            "SELECT group_id, message_id FROM rd_message_expiry WHERE expires_at <= ?1 LIMIT ?2",
            now_unix_ms,
        )
    }

    /// Erases every message sent before `sent_before_unix_ms`, cached or held. Returns how many. Nothing
    /// brings them back: the server's copy is ciphertext this device can no longer open.
    pub fn forget_sent_before(&self, sent_before_unix_ms: i64) -> Result<u32> {
        self.forget_where(
            "SELECT group_id, message_id FROM rd_messages WHERE sent_at < ?1
             UNION SELECT group_id, message_id FROM rd_held_messages WHERE sent_at < ?1
             LIMIT ?2",
            sent_before_unix_ms,
        )
    }

    /// Whether this store holds any message, cached or held: all that [`Self::forget_sent_before`] could
    /// ever erase. A device with none has nothing to lose to keeping messages for less long.
    pub fn has_messages(&self) -> Result<bool> {
        Ok(self.connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM rd_messages) OR EXISTS (SELECT 1 FROM rd_held_messages)",
            [],
            |row| row.get(0),
        )?)
    }

    fn forget_where(&self, select: &str, bound: i64) -> Result<u32> {
        let mut forgotten = 0u32;
        loop {
            let due: Vec<(Vec<u8>, String)> = {
                let mut statement = self.connection.prepare(select)?;
                let rows = statement.query_map(params![bound, BATCH as i64], |row| Ok((row.get(0)?, row.get(1)?)))?;
                rows.collect::<std::result::Result<_, _>>()?
            };
            if due.is_empty() {
                return Ok(forgotten);
            }
            let transaction = self.connection.unchecked_transaction()?;
            for (group_id, message_id) in &due {
                forget(&transaction, group_id, message_id)?;
            }
            transaction.commit()?;
            forgotten += due.len() as u32;
            if due.len() < BATCH {
                return Ok(forgotten);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::CachedMessage;

    const GROUP: &[u8] = &[1; 16];

    fn message(id: &str, sent_at: i64) -> CachedMessage {
        CachedMessage {
            group_id: GROUP.to_vec(),
            message_id: id.into(),
            sender_user_id: "alice".into(),
            sender_device_id: "a1".into(),
            epoch: 1,
            sent_at_unix_ms: sent_at,
            payload: b"hello".to_vec(),
        }
    }

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("store.db"), &[4; 32]).unwrap();
        (dir, store)
    }

    fn cached(store: &Store) -> Vec<String> {
        let mut ids: Vec<_> = store.messages(GROUP, None, 100).unwrap().into_iter().map(|m| m.message_id).collect();
        ids.sort();
        ids
    }

    #[test]
    fn a_message_is_forgotten_once_its_time_has_come_and_not_before() {
        let (_dir, store) = store();
        for (id, sent) in [("m1", 10), ("m2", 20), ("m3", 30)] {
            store.put_message(&message(id, sent)).unwrap();
        }
        store.set_message_expiry(GROUP, "m1", 1_000).unwrap();
        store.set_message_expiry(GROUP, "m2", 5_000).unwrap();
        store.set_message_expiry(GROUP, "m2", 2_000).unwrap();

        assert_eq!(store.forget_expired(999).unwrap(), 0);
        assert_eq!(store.forget_expired(1_000).unwrap(), 1);
        assert_eq!(cached(&store), ["m2", "m3"]);
        assert_eq!(store.forget_expired(10_000).unwrap(), 1);
        assert_eq!(cached(&store), ["m3"]);
        assert_eq!(store.forget_expired(i64::MAX).unwrap(), 0);
    }

    #[test]
    fn a_forgotten_message_cannot_be_found() {
        let (_dir, store) = store();
        store.put_message(&message("m1", 10)).unwrap();
        store
            .index_for_search(&[search::SearchEntry {
                group_id: GROUP.to_vec(),
                message_id: "m1".into(),
                content: search::SearchContent::Message { text: "rainbow".into(), files: String::new() },
            }])
            .unwrap();
        assert_eq!(store.search("rainbow", &[GROUP.to_vec()], 10, 0).unwrap().len(), 1);

        store.set_message_expiry(GROUP, "m1", 5).unwrap();
        assert_eq!(store.forget_expired(5).unwrap(), 1);
        assert!(store.search("rainbow", &[GROUP.to_vec()], 10, 0).unwrap().is_empty());
        assert!(store.message(GROUP, "m1").unwrap().is_none());
    }

    #[test]
    fn everything_sent_before_a_time_can_be_forgotten() {
        let (_dir, store) = store();
        for (id, sent) in [("old", 10), ("older", 5), ("new", 100)] {
            store.put_message(&message(id, sent)).unwrap();
        }
        assert_eq!(store.forget_sent_before(50).unwrap(), 2);
        assert_eq!(cached(&store), ["new"]);
        assert_eq!(store.forget_sent_before(50).unwrap(), 0);
    }

    #[test]
    fn a_store_has_messages_while_it_holds_one_cached_or_held() {
        let (_dir, store) = store();
        assert!(!store.has_messages().unwrap());

        store.put_message(&message("m1", 10)).unwrap();
        assert!(store.has_messages().unwrap());
        assert_eq!(store.forget_sent_before(50).unwrap(), 1);
        assert!(!store.has_messages().unwrap());

        let held = crate::store::HeldMessage { message: message("m2", 10), sender_identity_key: vec![9; 32] };
        store.hold_message(&held).unwrap();
        assert!(store.has_messages().unwrap());
        assert_eq!(store.forget_sent_before(50).unwrap(), 1);
        assert!(!store.has_messages().unwrap());
    }

    #[test]
    fn deleting_a_message_takes_its_expiry_with_it() {
        let (_dir, store) = store();
        store.put_message(&message("m1", 10)).unwrap();
        store.set_message_expiry(GROUP, "m1", 5).unwrap();
        store.delete_message(GROUP, "m1").unwrap();
        // Nothing left to count: the expiry went with the message.
        assert_eq!(store.forget_expired(i64::MAX).unwrap(), 0);
    }
}
