//! Searching the messages this device has read.
//!
//! The server cannot search what it cannot read, so the index is here, in the same encrypted file as
//! the message cache it is made from ([`crate::store`]). It is SQLite's FTS5 with `secure-delete` on, so
//! that what is taken out of the index is overwritten rather than left in it.
//!
//! **The core does not know what a message says**: the cache holds payloads in the client's encoding.
//! So the client does the reading, and the store makes sure it misses nothing. Every message that enters
//! the cache, however it gets there, is queued by a trigger; the client takes what is queued
//! ([`Store::search_pending`]), decodes it, and hands back the words ([`Store::index_for_search`]).
//! Nothing has to run in the background: it can wait until somebody searches.
//!
//! What leaves the cache leaves the index with it, in the same transaction.

use rusqlite::{Connection, OptionalExtension, ToSql, TransactionBehavior, params, params_from_iter};

use crate::error::Result;
use crate::store::{CachedMessage, Store};

/// What a matching word in a [`SearchHit::snippet`] is between.
pub const MATCH_START: char = '\u{1}';
pub const MATCH_END: char = '\u{2}';

/// More words than this in one search and the rest are left out.
const MAX_TERMS: usize = 16;

/// What a queued message turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchContent {
    /// A message: its text, and the names of the files it carries.
    Message { text: String, files: String },
    /// An edit of another message, to say this instead. It counts only if the same user sent both.
    Edit { target_message_id: String, text: String },
    /// Nothing to find: a reaction, or something the client cannot read.
    Nothing,
}

/// A queued message, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchEntry {
    pub group_id: Vec<u8>,
    pub message_id: String,
    pub content: SearchContent,
}

/// A message that matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub group_id: Vec<u8>,
    pub message_id: String,
    pub sender_user_id: String,
    pub sent_at_unix_ms: i64,
    /// The part of it that matched, each matching word between [`MATCH_START`] and [`MATCH_END`].
    pub snippet: String,
}

/// Creates what searching needs in a store that has not had it, and queues everything already in the
/// cache, oldest first so that a message comes before its edits.
pub(crate) fn create(connection: &mut Connection) -> Result<()> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let exists = transaction
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE name = 'rd_search_queue'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !exists {
        transaction.execute_batch(
            "CREATE TABLE rd_search_queue (
                 seq        INTEGER PRIMARY KEY AUTOINCREMENT,
                 group_id   BLOB NOT NULL,
                 message_id TEXT NOT NULL
             );
             CREATE INDEX rd_search_queue_by_message ON rd_search_queue (group_id, message_id);

             CREATE TABLE rd_search_docs (
                 doc            INTEGER PRIMARY KEY,
                 group_id       BLOB NOT NULL,
                 message_id     TEXT NOT NULL,
                 sender_user_id TEXT NOT NULL,
                 sent_at        INTEGER NOT NULL,
                 edit_id        TEXT,
                 edited_at      INTEGER NOT NULL DEFAULT 0,
                 UNIQUE (group_id, message_id)
             );
             CREATE INDEX rd_search_docs_by_message ON rd_search_docs (message_id);
             CREATE INDEX rd_search_docs_by_edit ON rd_search_docs (edit_id);

             CREATE TABLE rd_search_edits (
                 group_id          BLOB NOT NULL,
                 message_id        TEXT NOT NULL,
                 target_message_id TEXT NOT NULL,
                 PRIMARY KEY (group_id, message_id)
             );
             CREATE INDEX rd_search_edits_by_target ON rd_search_edits (target_message_id);

             CREATE VIRTUAL TABLE rd_search USING fts5(text, files, tokenize = 'unicode61 remove_diacritics 2');
             INSERT INTO rd_search (rd_search, rank) VALUES ('secure-delete', 1);

             CREATE TRIGGER rd_messages_queue_for_search AFTER INSERT ON rd_messages BEGIN
                 INSERT INTO rd_search_queue (group_id, message_id) VALUES (new.group_id, new.message_id);
             END;

             INSERT INTO rd_search_queue (group_id, message_id)
                 SELECT group_id, message_id FROM rd_messages ORDER BY sent_at, message_id;",
        )?;
    }
    transaction.commit()?;
    Ok(())
}

/// Takes a message out of the index, with the rest of `delete_message`'s transaction. If it was the edit
/// another message was indexed by, that one is queued to be read again.
pub(crate) fn forget_message(connection: &Connection, group_id: &[u8], message_id: &str) -> Result<()> {
    connection.execute(
        "INSERT INTO rd_search_queue (group_id, message_id)
             SELECT group_id, message_id FROM rd_search_docs WHERE edit_id = ?1",
        [message_id],
    )?;
    forget_docs(
        connection,
        "(group_id = ?1 AND message_id = ?2) OR edit_id = ?2",
        params![group_id, message_id],
    )?;
    for table in ["rd_search_queue", "rd_search_edits"] {
        connection.execute(
            &format!("DELETE FROM {table} WHERE group_id = ?1 AND message_id = ?2"),
            params![group_id, message_id],
        )?;
    }
    Ok(())
}

/// Takes every message of a group out of the index.
pub(crate) fn forget_group(connection: &Connection, group_id: &[u8]) -> Result<()> {
    forget_docs(connection, "group_id = ?1", params![group_id])?;
    for table in ["rd_search_queue", "rd_search_edits"] {
        connection.execute(&format!("DELETE FROM {table} WHERE group_id = ?1"), [group_id])?;
    }
    Ok(())
}

fn forget_docs(connection: &Connection, which: &str, params: &[&dyn ToSql]) -> Result<()> {
    connection.execute(
        &format!("DELETE FROM rd_search WHERE rowid IN (SELECT doc FROM rd_search_docs WHERE {which})"),
        params,
    )?;
    connection.execute(&format!("DELETE FROM rd_search_docs WHERE {which}"), params)?;
    Ok(())
}

impl Store {
    /// Up to `limit` cached messages that have not been read for searching yet, in the order they arrived.
    pub fn search_pending(&self, limit: u32) -> Result<Vec<CachedMessage>> {
        let mut statement = self.connection.prepare(
            "SELECT m.group_id, m.message_id, m.sender_user_id, m.sender_device_id, m.epoch, m.sent_at, m.payload
             FROM rd_search_queue q
             JOIN rd_messages m ON m.group_id = q.group_id AND m.message_id = q.message_id
             ORDER BY q.seq
             LIMIT ?1",
        )?;
        let rows = statement.query_map([limit], Self::read_message)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Puts what the client made of queued messages in the index and takes them off the queue, all of them
    /// or none. Who sent each and when is what the cache says, whatever the client thinks.
    pub fn index_for_search(&self, entries: &[SearchEntry]) -> Result<()> {
        let transaction = self.connection.unchecked_transaction()?;
        for entry in entries {
            match &entry.content {
                SearchContent::Message { text, files } => {
                    let added = transaction.execute(
                        "INSERT OR IGNORE INTO rd_search_docs (group_id, message_id, sender_user_id, sent_at)
                             SELECT group_id, message_id, sender_user_id, sent_at FROM rd_messages
                             WHERE group_id = ?1 AND message_id = ?2",
                        params![entry.group_id, entry.message_id],
                    )?;
                    if added > 0 {
                        transaction.execute(
                            "INSERT INTO rd_search (rowid, text, files) VALUES (?1, ?2, ?3)",
                            params![transaction.last_insert_rowid(), text, files],
                        )?;
                        // Edits of it that were read first.
                        transaction.execute(
                            "INSERT INTO rd_search_queue (group_id, message_id)
                                 SELECT e.group_id, e.message_id FROM rd_search_edits e
                                 JOIN rd_messages m ON m.group_id = e.group_id AND m.message_id = e.message_id
                                 WHERE e.target_message_id = ?1
                                 ORDER BY m.sent_at, m.message_id",
                            [&entry.message_id],
                        )?;
                    }
                }
                SearchContent::Edit {
                    target_message_id,
                    text,
                } => edit(&transaction, entry, target_message_id, text)?,
                SearchContent::Nothing => {}
            }
            transaction.execute(
                "DELETE FROM rd_search_queue WHERE group_id = ?1 AND message_id = ?2",
                params![entry.group_id, entry.message_id],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// The messages that have every word of `query`, or a word that starts with it, newest first: those in
    /// `channels` (the sixteen bytes each one's group ids start with), `limit` of them after the first
    /// `offset`. Case and accents make no difference.
    pub fn search(&self, query: &str, channels: &[Vec<u8>], limit: u32, offset: u32) -> Result<Vec<SearchHit>> {
        let Some(query) = match_query(query) else {
            return Ok(Vec::new());
        };
        if channels.is_empty() {
            return Ok(Vec::new());
        }
        let places = vec!["?"; channels.len()].join(", ");
        let mut statement = self.connection.prepare(&format!(
            "SELECT d.group_id, d.message_id, d.sender_user_id, d.sent_at,
                    snippet(rd_search, -1, char(1), char(2), '…', 24)
             FROM rd_search
             JOIN rd_search_docs d ON d.doc = rd_search.rowid
             WHERE rd_search MATCH ? AND substr(d.group_id, 1, 16) IN ({places})
             ORDER BY d.sent_at DESC, d.message_id DESC
             LIMIT ? OFFSET ?"
        ))?;
        let mut values: Vec<&dyn ToSql> = vec![&query];
        values.extend(channels.iter().map(|channel| channel as &dyn ToSql));
        values.push(&limit);
        values.push(&offset);
        let rows = statement.query_map(params_from_iter(values), |row| {
            Ok(SearchHit {
                group_id: row.get(0)?,
                message_id: row.get(1)?,
                sender_user_id: row.get(2)?,
                sent_at_unix_ms: row.get(3)?,
                snippet: row.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }
}

/// Makes `target` say `text`, if whoever sent the edit sent it too, in the same channel (a later generation
/// of its group has a longer id), and has not edited it since. An edit cannot leave a message with nothing.
///
/// What it edits is noted either way, for when that is read later, or again.
fn edit(connection: &Connection, entry: &SearchEntry, target: &str, text: &str) -> Result<()> {
    connection.execute(
        "INSERT OR IGNORE INTO rd_search_edits (group_id, message_id, target_message_id)
             SELECT group_id, message_id, ?3 FROM rd_messages WHERE group_id = ?1 AND message_id = ?2",
        params![entry.group_id, entry.message_id, target],
    )?;
    let doc: Option<(i64, i64)> = connection
        .query_row(
            "SELECT d.doc, e.sent_at
             FROM rd_messages e
             JOIN rd_search_docs d ON d.message_id = ?3
                                  AND d.sender_user_id = e.sender_user_id
                                  AND substr(d.group_id, 1, 16) = substr(e.group_id, 1, 16)
                                  AND d.edited_at <= e.sent_at
             JOIN rd_search s ON s.rowid = d.doc AND (?4 <> '' OR s.files <> '')
             WHERE e.group_id = ?1 AND e.message_id = ?2",
            params![entry.group_id, entry.message_id, target, text],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((doc, sent_at)) = doc {
        connection.execute("UPDATE rd_search SET text = ?2 WHERE rowid = ?1", params![doc, text])?;
        connection.execute(
            "UPDATE rd_search_docs SET edit_id = ?2, edited_at = ?3 WHERE doc = ?1",
            params![doc, entry.message_id, sent_at],
        )?;
    }
    Ok(())
}

/// What a person typed, as an FTS5 query: every word quoted, so none of it is taken for syntax, and good
/// for any word it is the start of. `None` when there is nothing in it to look for.
fn match_query(query: &str) -> Option<String> {
    let terms: Vec<String> = query
        .split_whitespace()
        .filter(|term| term.chars().any(char::is_alphanumeric))
        .take(MAX_TERMS)
        .map(|term| format!("\"{}\"*", term.replace('"', "\"\"")))
        .collect();
    (!terms.is_empty()).then(|| terms.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: [u8; 16] = [7; 16];

    fn open() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.db"), &[9; 32]).unwrap();
        (dir, store)
    }

    fn put_in(store: &Store, group: &[u8], id: &str, sender: &str, at: i64) {
        store
            .put_message(&CachedMessage {
                group_id: group.to_vec(),
                message_id: id.into(),
                sender_user_id: sender.into(),
                sender_device_id: "d".into(),
                epoch: 1,
                sent_at_unix_ms: at,
                payload: id.as_bytes().to_vec(),
            })
            .unwrap();
    }

    fn put(store: &Store, id: &str, sender: &str, at: i64) {
        put_in(store, &CHANNEL, id, sender, at);
    }

    fn entry(id: &str, content: SearchContent) -> SearchEntry {
        SearchEntry {
            group_id: CHANNEL.to_vec(),
            message_id: id.into(),
            content,
        }
    }

    fn text(id: &str, text: &str) -> SearchEntry {
        entry(
            id,
            SearchContent::Message {
                text: text.into(),
                files: String::new(),
            },
        )
    }

    fn edited(id: &str, target: &str, text: &str) -> SearchEntry {
        entry(
            id,
            SearchContent::Edit {
                target_message_id: target.into(),
                text: text.into(),
            },
        )
    }

    /// Puts a message from alice in the cache and in the index.
    fn say(store: &Store, id: &str, at: i64, words: &str) {
        put(store, id, "alice", at);
        store.index_for_search(&[text(id, words)]).unwrap();
    }

    fn found(store: &Store, query: &str) -> Vec<String> {
        store
            .search(query, &[CHANNEL.to_vec()], 50, 0)
            .unwrap()
            .into_iter()
            .map(|hit| hit.message_id)
            .collect()
    }

    fn pending(store: &Store) -> Vec<String> {
        store
            .search_pending(100)
            .unwrap()
            .into_iter()
            .map(|m| m.message_id)
            .collect()
    }

    #[test]
    fn every_message_that_enters_the_cache_is_queued_once() {
        let (_dir, store) = open();
        put(&store, "m1", "alice", 1);
        put(&store, "m2", "bob", 2);
        put(&store, "m1", "alice", 1);
        assert_eq!(pending(&store), ["m1", "m2"]);
        assert_eq!(store.search_pending(1).unwrap().len(), 1);

        store
            .index_for_search(&[text("m1", "hello"), entry("m2", SearchContent::Nothing)])
            .unwrap();
        assert!(pending(&store).is_empty());

        // A message id that is free again is not mistaken for one already read.
        store.delete_message(&CHANNEL, "m2").unwrap();
        put(&store, "m3", "bob", 3);
        assert_eq!(pending(&store), ["m3"]);
    }

    #[test]
    fn a_store_from_before_searching_queues_what_it_has_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        let store = Store::open(&path, &[9; 32]).unwrap();
        store
            .connection
            .execute_batch(
                "DROP TRIGGER rd_messages_queue_for_search; DROP TABLE rd_search;
                 DROP TABLE rd_search_docs; DROP TABLE rd_search_queue; DROP TABLE rd_search_edits;",
            )
            .unwrap();
        put(&store, "later", "alice", 20);
        put(&store, "sooner", "alice", 10);
        drop(store);

        let store = Store::open(&path, &[9; 32]).unwrap();
        assert_eq!(pending(&store), ["sooner", "later"]);
        drop(store);
        // And only the once.
        let store = Store::open(&path, &[9; 32]).unwrap();
        assert_eq!(pending(&store).len(), 2);
    }

    #[test]
    fn messages_released_after_an_identity_change_are_queued_in_order() {
        let (_dir, store) = open();
        for (id, at) in [("edit", 2), ("original", 1)] {
            store
                .hold_message(&crate::store::HeldMessage {
                    message: CachedMessage {
                        group_id: CHANNEL.to_vec(),
                        message_id: id.into(),
                        sender_user_id: "bob".into(),
                        sender_device_id: "d".into(),
                        epoch: 1,
                        sent_at_unix_ms: at,
                        payload: vec![],
                    },
                    sender_identity_key: b"new".to_vec(),
                })
                .unwrap();
        }
        assert!(pending(&store).is_empty());
        store.release_held_messages("bob", b"new").unwrap();
        assert_eq!(pending(&store), ["original", "edit"]);
    }

    #[test]
    fn finds_every_word_in_any_order_case_or_accent_newest_first() {
        let (_dir, store) = open();
        say(&store, "m1", 1, "Meeting tomorrow at the Café");
        say(&store, "m2", 2, "tomorrow we meet");
        say(&store, "m3", 3, "nothing to see");

        assert_eq!(found(&store, "tomorrow"), ["m2", "m1"]);
        assert_eq!(found(&store, "TOMORROW mee"), ["m2", "m1"]);
        assert_eq!(found(&store, "tomorrow cafe"), ["m1"]);
        assert_eq!(found(&store, "café"), ["m1"]);
        assert_eq!(found(&store, "morrow"), Vec::<String>::new());
        assert_eq!(store.search("o", &[CHANNEL.to_vec()], 1, 1).unwrap().len(), 0);
        assert_eq!(store.search("to", &[CHANNEL.to_vec()], 1, 1).unwrap()[0].message_id, "m2");
    }

    #[test]
    fn what_is_typed_is_never_taken_for_syntax() {
        let (_dir, store) = open();
        say(&store, "m1", 1, r#"say "hi" AND don't text:x (or) c++ a-b NEAR"#);
        for query in [
            "\"", "\"\"", "\"hi", "hi\"", "AND", "OR", "NOT", "NEAR", "text:x", "files:", "(", "(or)", "*", "^say",
            "-", "a-b", "c++", "don't", "{text}", "hi*", "\u{0}", "say AND NOT hi", "'; DROP TABLE rd_meta; --",
        ] {
            store.search(query, &[CHANNEL.to_vec()], 5, 0).unwrap();
        }
        assert_eq!(found(&store, "don't"), ["m1"]);
        assert_eq!(found(&store, "AND"), ["m1"]);
        assert!(found(&store, "").is_empty());
        assert!(found(&store, " ?! ").is_empty());
        assert!(found(&store, &"word ".repeat(10_000)).is_empty());
    }

    #[test]
    fn marks_what_matched() {
        let (_dir, store) = open();
        say(&store, "m1", 1, "the quick brown fox");
        let hit = &store.search("qui", &[CHANNEL.to_vec()], 5, 0).unwrap()[0];
        assert_eq!(hit.snippet, format!("the {MATCH_START}quick{MATCH_END} brown fox"));
        assert_eq!((hit.sender_user_id.as_str(), hit.sent_at_unix_ms), ("alice", 1));
    }

    #[test]
    fn looks_only_in_the_channels_it_is_told_to_every_generation_of_them() {
        let (_dir, store) = open();
        let later: Vec<u8> = [&CHANNEL[..], &[0, 0, 0, 0, 0, 0, 0, 1]].concat();
        let other = [8u8; 16];
        for (group, id) in [(&CHANNEL[..], "m1"), (&later[..], "m2"), (&other[..], "m3")] {
            put_in(&store, group, id, "alice", 1);
            store
                .index_for_search(&[SearchEntry {
                    group_id: group.to_vec(),
                    ..text(id, "hello")
                }])
                .unwrap();
        }
        assert_eq!(found(&store, "hello"), ["m2", "m1"]);
        assert_eq!(store.search("hello", &[other.to_vec()], 5, 0).unwrap().len(), 1);
        assert_eq!(
            store
                .search("hello", &[CHANNEL.to_vec(), other.to_vec()], 5, 0)
                .unwrap()
                .len(),
            3
        );
        assert!(store.search("hello", &[], 5, 0).unwrap().is_empty());
    }

    #[test]
    fn files_are_found_by_name() {
        let (_dir, store) = open();
        put(&store, "m1", "alice", 1);
        store
            .index_for_search(&[entry(
                "m1",
                SearchContent::Message {
                    text: "here".into(),
                    files: "budget_2026.xlsx".into(),
                },
            )])
            .unwrap();
        assert_eq!(found(&store, "xlsx"), ["m1"]);
        assert_eq!(found(&store, "here budget"), ["m1"]);
    }

    #[test]
    fn an_edit_replaces_what_is_found_if_the_author_made_it() {
        let (_dir, store) = open();
        say(&store, "m1", 1, "wrong words");
        put(&store, "e1", "alice", 5);
        put(&store, "e2", "mallory", 6);
        store
            .index_for_search(&[edited("e1", "m1", "right words"), edited("e2", "m1", "forged words")])
            .unwrap();
        assert!(pending(&store).is_empty());
        assert!(found(&store, "wrong").is_empty());
        assert!(found(&store, "forged").is_empty());
        assert_eq!(found(&store, "right"), ["m1"]);

        // One made before it, read after it, changes nothing.
        put(&store, "e0", "alice", 3);
        store.index_for_search(&[edited("e0", "m1", "stale words")]).unwrap();
        assert_eq!(found(&store, "right"), ["m1"]);

        // Nor can one empty a message, or edit one that is not here.
        put(&store, "e3", "alice", 8);
        put(&store, "e4", "alice", 9);
        store
            .index_for_search(&[edited("e3", "m1", ""), edited("e4", "nowhere", "x")])
            .unwrap();
        assert_eq!(found(&store, "right"), ["m1"]);
    }

    #[test]
    fn an_edit_in_a_later_generation_of_the_group_counts_and_in_another_channel_does_not() {
        let (_dir, store) = open();
        say(&store, "m1", 1, "before");
        let later: Vec<u8> = [&CHANNEL[..], &[0, 0, 0, 0, 0, 0, 0, 1]].concat();
        put_in(&store, &[8; 16], "e1", "alice", 2);
        put_in(&store, &later, "e2", "alice", 3);
        let in_group = |group: &[u8], e: SearchEntry| SearchEntry {
            group_id: group.to_vec(),
            ..e
        };
        store
            .index_for_search(&[in_group(&[8; 16], edited("e1", "m1", "elsewhere"))])
            .unwrap();
        assert_eq!(found(&store, "before"), ["m1"]);
        store
            .index_for_search(&[in_group(&later, edited("e2", "m1", "after"))])
            .unwrap();
        assert_eq!(found(&store, "after"), ["m1"]);
    }

    #[test]
    fn what_is_deleted_is_not_found_whether_or_not_it_was_indexed_yet() {
        let (_dir, store) = open();
        say(&store, "m1", 1, "regret");
        put(&store, "m2", "alice", 2);
        store.delete_message(&CHANNEL, "m1").unwrap();
        store.delete_message(&CHANNEL, "m2").unwrap();
        assert!(found(&store, "regret").is_empty());
        assert!(pending(&store).is_empty());

        // Read before it was deleted, indexed after.
        store.index_for_search(&[text("m2", "regret")]).unwrap();
        assert!(found(&store, "regret").is_empty());

        say(&store, "m3", 3, "regret");
        store.delete_group_messages(&CHANNEL).unwrap();
        assert!(found(&store, "regret").is_empty());
    }

    #[test]
    fn an_edit_taken_back_is_not_found_and_its_message_is_read_again() {
        let (_dir, store) = open();
        say(&store, "m1", 1, "original");
        put(&store, "e1", "alice", 2);
        store.index_for_search(&[edited("e1", "m1", "edited")]).unwrap();

        store.delete_message(&CHANNEL, "e1").unwrap();
        assert!(found(&store, "edited").is_empty());
        assert_eq!(pending(&store), ["m1"]);
        store.index_for_search(&[text("m1", "original")]).unwrap();
        assert_eq!(found(&store, "original"), ["m1"]);
    }

    #[test]
    fn an_edit_read_before_its_message_still_counts() {
        let (_dir, store) = open();
        put(&store, "e1", "alice", 5);
        store.index_for_search(&[edited("e1", "m1", "right words")]).unwrap();
        say(&store, "m1", 1, "wrong words");
        assert_eq!(pending(&store), ["e1"]);
        store.index_for_search(&[edited("e1", "m1", "right words")]).unwrap();
        assert!(pending(&store).is_empty());
        assert!(found(&store, "wrong").is_empty());
        assert_eq!(found(&store, "right"), ["m1"]);
    }

    #[test]
    fn the_edit_before_the_one_taken_back_counts_again() {
        let (_dir, store) = open();
        say(&store, "m1", 1, "first");
        put(&store, "e1", "alice", 2);
        put(&store, "e2", "alice", 3);
        let edits = [edited("e1", "m1", "second"), edited("e2", "m1", "third")];
        store.index_for_search(&edits).unwrap();
        store.delete_message(&CHANNEL, "e2").unwrap();
        store.index_for_search(&[text("m1", "first")]).unwrap();
        assert_eq!(pending(&store), ["e1"]);
        store.index_for_search(&edits[..1]).unwrap();
        assert!(found(&store, "first").is_empty());
        assert_eq!(found(&store, "second"), ["m1"]);
    }

    #[test]
    fn neither_the_index_nor_what_left_it_can_be_read_from_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        let store = Store::open(&path, &[9; 32]).unwrap();
        say(&store, "m1", 1, "xylophonemarker");
        assert_eq!(found(&store, "xylophonemarker"), ["m1"]);
        store.delete_message(&CHANNEL, "m1").unwrap();

        // Not even with the key: the pages it was on were overwritten.
        let left: i64 = store
            .connection
            .query_row(
                "SELECT count(*) FROM rd_search_data WHERE instr(block, CAST('xylophonemarker' AS BLOB)) > 0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
        drop(store);

        for file in ["s.db", "s.db-wal"] {
            if let Ok(raw) = std::fs::read(dir.path().join(file)) {
                assert!(!raw.windows(15).any(|w| w == b"xylophonemarker"), "{file}");
            }
        }
    }
}
