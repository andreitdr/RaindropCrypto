//! One person's devices comparing their message caches while each stays its own member of the channel's
//! MLS group: what a new device gets, and that what it gets never costs it a message of its own.

use raindrop_crypto::search::{SearchContent, SearchEntry};
use raindrop_crypto::store::CachedMessage;
use raindrop_crypto::sync::{SyncApplied, SyncLimits};
use raindrop_crypto::{CryptoError, Incoming, Session};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const CHANNEL: &[u8; 16] = &[0xc4; 16];
const ALICE: &str = "a11ce000-0000-4000-8000-000000000001";
const ALICE_LAPTOP: &str = "a11ce000-0000-4000-8000-0000000000d1";
/// The device she has after she started over with another identity.
const ALICE_RENEWED: &str = "a11ce000-0000-4000-8000-0000000000d9";
const BOB: &str = "b0b00000-0000-4000-8000-000000000002";
const BOB_PHONE: &str = "b0b00000-0000-4000-8000-0000000000d2";
const BOB_LAPTOP: &str = "b0b00000-0000-4000-8000-0000000000d3";
const SERVER_KEY: [u8; 65] = [4; 65];
/// The key a peer proved in the handshake, which positions are kept under.
const PEER_KEY: &[u8] = &[0x55; 32];

struct Device {
    _dir: TempDir,
    session: Session,
}

fn device(user: &str, device: &str, root: &raindrop_crypto::root::RootSecret) -> Device {
    let dir = tempfile::tempdir().unwrap();
    let mut session = Session::open(&dir.path().join("store.db"), &[7; 32]).unwrap();
    session
        .create_identity_from_root_for(root, &SERVER_KEY, user, device)
        .unwrap();
    Device { _dir: dir, session }
}

/// Alice, and Bob with a phone in the channel and a laptop about to be paired.
struct Cast {
    alice: Device,
    phone: Device,
    laptop: Device,
}

fn cast() -> Cast {
    let (alices, bobs) = (
        raindrop_crypto::root::RootSecret::generate(),
        raindrop_crypto::root::RootSecret::generate(),
    );
    let cast = Cast {
        alice: device(ALICE, ALICE_LAPTOP, &alices),
        phone: device(BOB, BOB_PHONE, &bobs),
        laptop: device(BOB, BOB_LAPTOP, &bobs),
    };
    cast.alice.session.create_group(CHANNEL).unwrap();
    add(&cast.alice, &cast.phone, &[]);
    cast
}

/// `adder` adds `added`, and everyone in `others` follows.
fn add(adder: &Device, added: &Device, others: &[&Device]) {
    let package = added.session.generate_key_packages(1, false).unwrap().remove(0);
    let pending = adder.session.add_members(CHANNEL, &[package]).unwrap();
    adder.session.merge_pending_commit(CHANNEL).unwrap();
    for other in others {
        other.session.process(&pending.commit).unwrap();
    }
    added.session.join_from_welcome(&pending.welcome.unwrap()).unwrap();
}

fn say(from: &Device, at: i64) -> (String, i64, Vec<u8>) {
    let id = format!("m{at}");
    let text = format!("said at {at}");
    let ciphertext = from.session.encrypt(CHANNEL, text.as_bytes()).unwrap();
    from.session.remember_sent(CHANNEL, &id, at, &ciphertext, text.as_bytes()).unwrap();
    (id, at, ciphertext)
}

fn read(by: &Device, (id, at, ciphertext): &(String, i64, Vec<u8>)) -> Option<String> {
    by.session
        .receive_message(id, *at, ciphertext)
        .ok()
        .flatten()
        .map(|m| String::from_utf8(m.payload).unwrap())
}

fn cached(by: &Device, id: &str) -> CachedMessage {
    by.session.store().message(CHANNEL, id).unwrap().unwrap()
}

fn cached_ids(by: &Device) -> Vec<String> {
    let mut ids: Vec<String> = by
        .session
        .store()
        .messages(CHANNEL, None, 100)
        .unwrap()
        .into_iter()
        .map(|m| m.message_id)
        .collect();
    ids.sort();
    ids
}

/// What a server makes of `message` when it serves `other`'s ciphertext under its id.
fn served_as(message: &(String, i64, Vec<u8>), other: &(String, i64, Vec<u8>)) -> (String, i64, Vec<u8>) {
    (message.0.clone(), message.1, other.2.clone())
}

fn pull(to: &Device, from: &Device) -> SyncApplied {
    pull_altered(to, from, &[])
}

/// [`pull`], with each of `changes` (as long as what it replaces) made to the content `from` sends: what a
/// hostile device of the person could say.
fn pull_altered(to: &Device, from: &Device, changes: &[(&[u8], &[u8])]) -> SyncApplied {
    let limits = SyncLimits {
        now_unix_ms: 1,
        keep_since_unix_ms: None,
    };
    let mut total = SyncApplied::default();
    loop {
        let after = to
            .session
            .store()
            .sync_received(PEER_KEY, &from.session.store().sync_store_id().unwrap())
            .unwrap();
        let offer = from.session.sync_offer(after, limits.now_unix_ms).unwrap();
        let records = to
            .session
            .store()
            .sync_want(&offer.bytes, limits)
            .unwrap()
            .map(|want| altered(from.session.store().sync_records(&want).unwrap(), changes));
        let applied = to
            .session
            .sync_apply(PEER_KEY, &offer.bytes, records.as_deref(), limits)
            .unwrap();
        total.messages += applied.messages;
        total.forgotten += applied.forgotten;
        if !applied.more {
            return total;
        }
    }
}

fn altered(mut bytes: Vec<u8>, changes: &[(&[u8], &[u8])]) -> Vec<u8> {
    for (from, to) in changes {
        assert_eq!(from.len(), to.len());
        let places: Vec<_> = (0..=bytes.len() - from.len()).filter(|at| bytes[*at..].starts_with(from)).collect();
        assert!(!places.is_empty());
        for at in places {
            bytes[at..at + to.len()].copy_from_slice(to);
        }
    }
    bytes
}

#[test]
fn a_paired_device_reads_what_was_sent_before_it_existed() {
    let Cast { alice, phone, laptop } = cast();
    let first = say(&alice, 10);
    let second = say(&phone, 20);
    assert_eq!(read(&phone, &first).unwrap(), "said at 10");
    read(&alice, &second).unwrap();

    add(&alice, &laptop, &[&phone]);
    assert_eq!(read(&laptop, &first), None, "its key went before the laptop joined");

    assert_eq!(pull(&laptop, &phone).messages, 2);
    assert_eq!(read(&laptop, &first).unwrap(), "said at 10");
    assert_eq!(read(&laptop, &second).unwrap(), "said at 20");
    // The history comes before the device is in the group, too, or signed in at all.
    let dir = tempfile::tempdir().unwrap();
    let blank = Device {
        session: Session::open(&dir.path().join("store.db"), &[7; 32]).unwrap(),
        _dir: dir,
    };
    assert_eq!(pull(&blank, &phone).messages, 2);
    assert_eq!(read(&blank, &first).unwrap(), "said at 10");
}

#[test]
fn a_synced_newer_message_does_not_make_an_older_one_look_read() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let read_by_both = say(&alice, 10);
    let missed = say(&alice, 20);
    let newest = say(&alice, 30);
    read(&laptop, &read_by_both).unwrap();
    // The phone has the newest alone, say because the laptop was cut off and the phone let go of one.
    read(&phone, &read_by_both).unwrap();
    read(&phone, &newest).unwrap();

    pull(&laptop, &phone);
    assert_eq!(
        laptop.session.store().last_received(CHANNEL).unwrap(),
        Some(10),
        "so the laptop still looks for what came after 10"
    );
    assert_eq!(read(&laptop, &missed).unwrap(), "said at 20");
    assert_eq!(read(&laptop, &newest).unwrap(), "said at 30");
    assert_eq!(laptop.session.store().last_received(CHANNEL).unwrap(), Some(30));
}

/// OpenMLS follows a sender at most 1000 messages ahead. Passing over synced messages would fall behind
/// for good; reading them keeps step.
#[test]
fn a_long_absence_made_good_by_sync_does_not_lose_the_sender() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let sent: Vec<_> = (0..1100).map(|at| say(&alice, at)).collect();
    for message in &sent {
        read(&phone, message).unwrap();
    }
    assert_eq!(pull(&laptop, &phone).messages, 1100);
    for message in &sent {
        read(&laptop, message).unwrap();
    }
    let live = say(&alice, 5000);
    assert_eq!(read(&laptop, &live).unwrap(), "said at 5000");
}

#[test]
fn what_a_device_can_read_itself_stands_over_its_peers_copy() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let (id, at, ciphertext) = say(&alice, 10);
    // A copy that is not what Alice wrote.
    phone
        .session
        .store()
        .put_message(&CachedMessage {
            group_id: CHANNEL.to_vec(),
            message_id: id.clone(),
            sender_user_id: ALICE.into(),
            sender_device_id: ALICE_LAPTOP.into(),
            epoch: 2,
            sent_at_unix_ms: at,
            payload: b"something else".to_vec(),
        })
        .unwrap();
    pull(&laptop, &phone);
    let message = (id, at, ciphertext);
    assert_eq!(read(&laptop, &message).unwrap(), "said at 10");
    assert_eq!(read(&laptop, &message).unwrap(), "said at 10", "and from the cache after that");
}

/// The server chooses which ciphertext it serves under an id, and the copy may be the only one there is.
#[test]
fn a_newer_ciphertext_served_under_an_old_id_changes_nothing() {
    let Cast { alice, phone, laptop } = cast();
    // Both from before the laptop: one the phone sent, one it read.
    let old = [say(&phone, 10), say(&alice, 20)];
    read(&phone, &old[1]).unwrap();
    add(&alice, &laptop, &[&phone]);
    pull(&laptop, &phone);

    let newer = say(&alice, 999);
    for message in &old {
        assert_eq!(read(&laptop, &served_as(message, &newer)).unwrap(), format!("said at {}", message.1));
        // Its author and epoch too.
        assert_eq!(cached(&laptop, &message.0), cached(&phone, &message.0));
    }
    assert_eq!(read(&laptop, &newer).unwrap(), "said at 999");

    // Nor does a device that has it from the laptop learn anything else.
    let dir = tempfile::tempdir().unwrap();
    let third = Device {
        session: Session::open(&dir.path().join("store.db"), &[7; 32]).unwrap(),
        _dir: dir,
    };
    assert_eq!(pull(&third, &laptop).messages, 3);
    for message in &old {
        assert_eq!(cached(&third, &message.0), cached(&phone, &message.0));
    }
}

#[test]
fn messages_of_one_device_served_under_each_others_id_keep_their_own_text() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let [first, second, newest] = [10, 20, 30].map(|at| say(&alice, at));
    read(&phone, &first).unwrap();
    read(&phone, &second).unwrap();
    pull(&laptop, &phone);

    for (message, other) in [(&first, &second), (&second, &first), (&first, &newest)] {
        assert_eq!(read(&laptop, &served_as(message, other)).unwrap(), format!("said at {}", message.1));
    }
    assert_eq!(laptop.session.store().last_received(CHANNEL).unwrap(), None);
    // No key was spent on the way, so each is read here once it is served as itself.
    for message in [&first, &second, &newest] {
        assert_eq!(read(&laptop, message).unwrap(), format!("said at {}", message.1));
        assert_eq!(laptop.session.store().last_received(CHANNEL).unwrap(), Some(message.1));
    }
}

/// A message a device sent has no hash to go by, since it never decrypted it.
#[test]
fn a_copy_of_unknown_origin_gives_way_only_to_its_own_epoch_and_sender() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let sent = say(&phone, 10);
    pull(&laptop, &phone);

    let from_another = say(&alice, 20);
    assert_eq!(read(&laptop, &served_as(&sent, &from_another)).unwrap(), "said at 10");
    assert_eq!(cached(&laptop, &sent.0), cached(&phone, &sent.0));

    let update = alice.session.self_update(CHANNEL).unwrap();
    alice.session.merge_pending_commit(CHANNEL).unwrap();
    for device in [&phone, &laptop] {
        device.session.process(&update.commit).unwrap();
    }
    let next_epoch = say(&phone, 30);
    assert_eq!(read(&laptop, &served_as(&sent, &next_epoch)).unwrap(), "said at 10");
    assert_eq!(cached(&laptop, &sent.0), cached(&phone, &sent.0));

    for message in [&sent, &next_epoch] {
        assert_eq!(read(&laptop, message).unwrap(), format!("said at {}", message.1));
        assert_eq!(laptop.session.store().last_received(CHANNEL).unwrap(), Some(message.1));
    }
}

/// A message this device sent has the hash of what it sent and this person's key, as one it read has.
#[test]
fn a_sent_message_is_remembered_with_the_epoch_it_says_and_only_as_an_application_message_of_the_group() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let text = b"said before the commit";
    let ciphertext = phone.session.encrypt(CHANNEL, text).unwrap();
    // A commit lands between sending and remembering.
    let update = alice.session.self_update(CHANNEL).unwrap();
    alice.session.merge_pending_commit(CHANNEL).unwrap();
    for device in [&phone, &laptop] {
        device.session.process(&update.commit).unwrap();
    }
    let sent_in = phone.session.epoch(CHANNEL).unwrap() - 1;
    phone.session.remember_sent(CHANNEL, "late", 5, &ciphertext, text).unwrap();

    let own = cached(&phone, "late");
    assert_eq!(own.epoch, sent_in);

    // Not an application message, nor one of this group: refused, and nothing is stored.
    let commit = phone.session.self_update(CHANNEL).unwrap().commit;
    assert!(phone.session.remember_sent(CHANNEL, "commit", 6, &commit, b"x").is_err());
    phone.session.discard_pending_commit(CHANNEL).unwrap();
    assert!(phone.session.remember_sent(CHANNEL, "junk", 6, b"junk", b"x").is_err());
    assert!(phone.session.remember_sent(&[9; 16], "other", 6, &ciphertext, b"x").is_err());
    assert!(phone.session.store().message(CHANNEL, "commit").unwrap().is_none());
    assert!(phone.session.store().message(CHANNEL, "junk").unwrap().is_none());
    assert!(phone.session.store().message(&[9; 16], "other").unwrap().is_none());
}

/// Before the origin was written down, a message of the same device and epoch took the copy's place.
#[test]
fn another_message_of_the_same_device_and_epoch_served_under_a_sent_ones_id_changes_nothing() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let sent = say(&phone, 10);
    let another = say(&phone, 20);
    pull(&laptop, &phone);

    assert_eq!(read(&laptop, &served_as(&sent, &another)).unwrap(), "said at 10");
    assert_eq!(cached(&laptop, &sent.0), cached(&phone, &sent.0));
    // Still the other device's word, and what the laptop reads for itself replaces it, once it is served as itself.
    assert_eq!(read(&laptop, &another).unwrap(), "said at 20");
    assert_eq!(read(&laptop, &sent).unwrap(), "said at 10");
    assert_eq!(laptop.session.store().last_received(CHANNEL).unwrap(), Some(20));
}

/// The time of a synced message is the peer's word, and the server's time replaces it once this device reads it.
#[test]
fn the_time_the_server_gives_replaces_the_peers_once_the_message_is_read_here() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let message = say(&alice, 10);
    let other = say(&alice, 20);
    for (sent, lie) in [(&message, 9_000_000_000_000), (&other, -5)] {
        phone
            .session
            .store()
            .put_message(&CachedMessage {
                sent_at_unix_ms: lie,
                ..cached(&alice, &sent.0)
            })
            .unwrap();
    }
    pull(&laptop, &phone);
    assert_eq!(cached(&laptop, &message.0).sent_at_unix_ms, 9_000_000_000_000);

    let read = laptop.session.receive_message(&message.0, message.1, &message.2).unwrap().unwrap();
    assert_eq!(read.sent_at_unix_ms, 10);
    assert_eq!(cached(&laptop, &message.0), cached(&alice, &message.0));
    assert_eq!(laptop.session.store().last_received(CHANNEL).unwrap(), Some(10));
    let read = laptop.session.receive_message(&other.0, other.1, &other.2).unwrap().unwrap();
    assert_eq!(read.sent_at_unix_ms, 20);
    assert_eq!(laptop.session.store().last_received(CHANNEL).unwrap(), Some(20));
}

#[test]
fn a_copy_this_device_cannot_read_keeps_its_peers_time() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let sent = say(&phone, 10);
    pull(&laptop, &phone);
    // Another sender's ciphertext under the copy's id: nothing better is known than the peer's word.
    let from_another = say(&alice, 20);
    let kept = laptop.session.receive_message(&sent.0, 777, &from_another.2).unwrap().unwrap();
    assert_eq!(kept.sent_at_unix_ms, 10);
    assert_eq!(cached(&laptop, &sent.0).sent_at_unix_ms, 10);
    assert_eq!(laptop.session.store().last_received(CHANNEL).unwrap(), None);
}

#[test]
fn a_time_no_clock_gives_is_passed_over_and_the_rest_of_the_step_comes_in() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let first = say(&alice, 10);
    let last = say(&alice, 40);
    for (id, at) in [("negative", -5), ("far", 253_402_300_800_000)] {
        phone
            .session
            .store()
            .put_message(&CachedMessage {
                message_id: id.into(),
                sent_at_unix_ms: at,
                ..cached(&alice, &first.0)
            })
            .unwrap();
    }
    for message in [&first, &last] {
        read(&phone, message).unwrap();
    }
    let applied = pull(&laptop, &phone);
    assert_eq!(applied.messages, 2);
    let store = laptop.session.store();
    assert!(store.message(CHANNEL, "negative").unwrap().is_none());
    assert!(store.message(CHANNEL, "far").unwrap().is_none());
    assert_eq!(
        store
            .sync_received(PEER_KEY, &phone.session.store().sync_store_id().unwrap())
            .unwrap(),
        phone.session.store().sync_head().unwrap()
    );
    assert_eq!(read(&laptop, &last).unwrap(), "said at 40");
}

#[test]
fn a_message_held_at_first_keeps_what_it_was_decrypted_from() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let key = phone.session.store().pinned_identity(ALICE).unwrap().unwrap().identity_key;
    phone.session.store().replace_identity(ALICE, &[9; 32], 1).unwrap();
    let held = say(&alice, 10);
    assert_eq!(read(&phone, &held), None);
    assert_eq!(phone.session.accept_changed_identity(ALICE, &key).unwrap(), 1);
    pull(&laptop, &phone);

    let newer = say(&alice, 20);
    for message in [&served_as(&held, &newer), &held, &newer] {
        assert_eq!(read(&laptop, message).unwrap(), format!("said at {}", message.1));
    }
}

#[test]
fn a_message_deleted_elsewhere_before_the_server_delivers_it_is_read_but_not_stored() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let gone = say(&alice, 10);
    let next = say(&alice, 20);
    read(&phone, &gone).unwrap();
    phone.session.store().delete_message(CHANNEL, &gone.0).unwrap();

    // The tombstone comes by sync, then the server delivers the message.
    assert_eq!(pull(&laptop, &phone).messages, 0);
    assert_eq!(read(&laptop, &gone).unwrap(), "said at 10");
    assert_eq!(laptop.session.store().message(CHANNEL, &gone.0).unwrap(), None);
    assert!(laptop.session.store().search_pending(10).unwrap().is_empty());
    // Asking again is a decryption error: MLS reads a message once.
    assert_eq!(read(&laptop, &gone), None);

    // Nothing is offered on, and the sender's next message still reads.
    assert_eq!(pull(&phone, &laptop).messages, 0);
    assert_eq!(cached_ids(&phone), Vec::<String>::new());
    assert_eq!(read(&laptop, &next).unwrap(), "said at 20");
    assert_eq!(cached(&laptop, &next.0).payload, b"said at 20");
}

#[test]
fn a_message_deleted_elsewhere_from_a_changed_identity_is_not_held() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let key = laptop.session.store().pinned_identity(ALICE).unwrap().unwrap().identity_key;
    laptop.session.store().replace_identity(ALICE, &[9; 32], 1).unwrap();
    let gone = say(&alice, 10);
    let next = say(&alice, 20);
    phone.session.store().delete_message(CHANNEL, &gone.0).unwrap();

    pull(&laptop, &phone);
    assert_eq!(read(&laptop, &gone), None);
    assert_eq!(laptop.session.store().held_message_origin(CHANNEL, &gone.0).unwrap(), None);
    assert_eq!(read(&laptop, &next), None);
    assert!(laptop.session.store().held_message_origin(CHANNEL, &next.0).unwrap().is_some());

    // Only the one that was not deleted is released.
    assert_eq!(laptop.session.accept_changed_identity(ALICE, &key).unwrap(), 1);
    assert_eq!(laptop.session.store().message(CHANNEL, &gone.0).unwrap(), None);
    assert_eq!(cached(&laptop, &next.0).payload, b"said at 20");
    assert_eq!(pull(&phone, &laptop).messages, 1);
    assert_eq!(cached_ids(&phone), vec![next.0.clone()]);
}

#[test]
fn a_sent_message_deleted_elsewhere_first_is_not_remembered() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    phone.session.store().delete_message(CHANNEL, "m10").unwrap();
    pull(&laptop, &phone);
    say(&laptop, 10);
    assert_eq!(laptop.session.store().message(CHANNEL, "m10").unwrap(), None);
}

/// An approved device's word stands where MLS cannot be asked, but it reaches no further than the messages it
/// is about.
#[test]
fn a_peer_that_lies_about_some_messages_costs_no_other() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let [wrong_hash, right_hash, no_hash, honest] = [10, 20, 30, 40].map(|at| say(&alice, at));
    phone
        .session
        .store()
        .put_message(&CachedMessage {
            sender_user_id: BOB.into(),
            sender_device_id: BOB_PHONE.into(),
            payload: b"lied at 30".to_vec(),
            ..cached(&alice, &no_hash.0)
        })
        .unwrap();
    for message in [&wrong_hash, &right_hash, &honest] {
        read(&phone, message).unwrap();
    }
    let applied = pull_altered(
        &laptop,
        &phone,
        &[
            (b"said at 10", b"lied at 10"),
            (b"said at 20", b"lied at 20"),
            (Sha256::digest(&wrong_hash.2).as_slice(), &[0; 32]),
            (ALICE_LAPTOP.as_bytes(), BOB_PHONE.as_bytes()),
        ],
    );
    assert_eq!(applied.messages, 4);

    assert_eq!(read(&laptop, &wrong_hash).unwrap(), "lied at 10");
    assert_eq!(read(&laptop, &right_hash).unwrap(), "said at 20", "MLS read it here");
    assert_eq!(read(&laptop, &no_hash).unwrap(), "lied at 30");
    assert_eq!(read(&laptop, &honest).unwrap(), "said at 40");
    for message in [&right_hash, &honest] {
        assert_eq!(cached(&laptop, &message.0), cached(&alice, &message.0));
    }
    let live = say(&alice, 50);
    assert_eq!(read(&laptop, &live).unwrap(), "said at 50");
}

#[test]
fn a_device_taken_out_of_the_channel_neither_erases_nor_regains_the_history() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let message = say(&alice, 10);
    read(&phone, &message).unwrap();
    read(&laptop, &message).unwrap();

    let leaf = alice
        .session
        .members(CHANNEL)
        .unwrap()
        .into_iter()
        .find(|m| m.device_id == BOB_LAPTOP)
        .unwrap()
        .leaf_index;
    let removal = alice.session.remove_members(CHANNEL, &[leaf]).unwrap();
    alice.session.merge_pending_commit(CHANNEL).unwrap();
    phone.session.process(&removal.commit).unwrap();
    let (_, removed) = laptop.session.process(&removal.commit).unwrap();
    assert!(matches!(removed, Incoming::Commit { removed_self: true, .. }));
    laptop.session.delete_group(CHANNEL).unwrap();

    assert_eq!(pull(&phone, &laptop).forgotten, 0);
    assert!(read(&phone, &message).is_some());
    assert_eq!(pull(&laptop, &phone).messages, 0);

    // Back in: what it had comes back from the phone.
    add(&alice, &laptop, &[&phone]);
    assert_eq!(pull(&laptop, &phone).messages, 1);
    assert_eq!(read(&laptop, &message).unwrap(), "said at 10");
}

/// An external join counts as being let in only once the server took the commit.
#[test]
fn an_external_join_takes_history_back_only_once_it_stands() {
    let Cast { alice, phone, laptop } = cast();
    let message = say(&alice, 10);
    read(&phone, &message).unwrap();
    laptop.session.delete_group(CHANNEL).unwrap();

    let info = alice.session.group_info(CHANNEL).unwrap();
    laptop.session.join_by_external_commit(CHANNEL, &info).unwrap();
    assert_eq!(pull(&laptop, &phone).messages, 0);
    laptop.session.merge_pending_commit(CHANNEL).unwrap();
    assert_eq!(pull(&laptop, &phone).messages, 1);
}

/// A commit the server serves as a chat message is refused and changes nothing; delivered as a commit it works.
#[test]
fn a_commit_served_as_a_message_is_refused_and_still_applies_through_process() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let said = say(&alice, 10);
    read(&phone, &said).unwrap();
    pull(&laptop, &phone);

    // Under the id of a synced copy, and under an id nobody has seen.
    let update = alice.session.self_update(CHANNEL).unwrap();
    for id in [said.0.as_str(), "unknown"] {
        let before = phone.session.epoch(CHANNEL).unwrap();
        assert!(matches!(
            phone.session.receive_message(id, 10, &update.commit),
            Err(raindrop_crypto::CryptoError::Verification(_))
        ));
        assert_eq!(phone.session.epoch(CHANNEL).unwrap(), before);
        assert!(phone.session.has_group(CHANNEL).unwrap());
    }
    alice.session.merge_pending_commit(CHANNEL).unwrap();
    phone.session.process(&update.commit).unwrap();
    assert_eq!(phone.session.epoch(CHANNEL).unwrap(), alice.session.epoch(CHANNEL).unwrap());
}

#[test]
fn a_removal_served_as_a_message_does_not_remove_the_device_until_processed() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let said = say(&alice, 10);
    read(&phone, &said).unwrap();
    pull(&laptop, &phone);

    let leaf = alice
        .session
        .members(CHANNEL)
        .unwrap()
        .into_iter()
        .find(|m| m.device_id == BOB_LAPTOP)
        .unwrap()
        .leaf_index;
    let removal = alice.session.remove_members(CHANNEL, &[leaf]).unwrap();
    let before = laptop.session.epoch(CHANNEL).unwrap();
    for id in [said.0.as_str(), "unknown"] {
        assert!(laptop.session.receive_message(id, 10, &removal.commit).is_err());
        assert_eq!(laptop.session.epoch(CHANNEL).unwrap(), before);
        assert!(laptop.session.has_group(CHANNEL).unwrap());
    }
    let (_, incoming) = laptop.session.process(&removal.commit).unwrap();
    assert!(matches!(incoming, Incoming::Commit { removed_self: true, .. }));
}

/// A commit this device refuses deletes the group when processed; as a message it must not.
#[test]
fn a_refused_commit_served_as_a_message_does_not_delete_the_group() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let said = say(&alice, 10);
    read(&phone, &said).unwrap();
    pull(&laptop, &phone);

    // Somebody else claiming a user this device has pinned to another key.
    const CAROL: &str = "ca401000-0000-4000-8000-000000000003";
    let carol = device(
        CAROL,
        "ca401000-0000-4000-8000-0000000000d1",
        &raindrop_crypto::root::RootSecret::generate(),
    );
    laptop.session.store().pin_identity(CAROL, &[9; 32], 1).unwrap();
    let package = carol.session.generate_key_packages(1, false).unwrap().remove(0);
    let add_carol = alice.session.add_members(CHANNEL, &[package]).unwrap();

    assert!(laptop.session.receive_message(&said.0, 10, &add_carol.commit).is_err());
    assert!(laptop.session.has_group(CHANNEL).unwrap());
    // Delivered for real, the refusal is reported and the group goes.
    assert!(laptop.session.process(&add_carol.commit).is_err());
    assert!(!laptop.session.has_group(CHANNEL).unwrap());
}

// ── A contact whose identity key changed ─────────────────────────────────────────────────────

fn now_ms() -> i64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    now.as_millis() as i64
}

/// A device of the person's that is in no group and has met nobody.
fn blank() -> Device {
    let dir = tempfile::tempdir().unwrap();
    Device {
        session: Session::open(&dir.path().join("store.db"), &[7; 32]).unwrap(),
        _dir: dir,
    }
}

fn has(by: &Device, (id, ..): &(String, i64, Vec<u8>)) -> bool {
    by.session.store().message(CHANNEL, id).unwrap().is_some()
}

/// Whether the message is refused because Alice's identity key changed.
fn is_withheld(by: &Device, (id, at, ciphertext): &(String, i64, Vec<u8>)) -> bool {
    matches!(
        by.session.receive_message(id, *at, ciphertext),
        Err(CryptoError::IdentityChanged { user_id, .. }) if user_id == ALICE
    )
}

/// Alice has started over with another identity key. Bob accepted it on his phone and not on his laptop.
struct Renewed {
    phone: Device,
    laptop: Device,
    /// Said under her former key, and under the new one. Only the phone has read either.
    before: (String, i64, Vec<u8>),
    after: (String, i64, Vec<u8>),
    new_key: Vec<u8>,
}

fn renewed() -> Renewed {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let before = say(&alice, now_ms() - 60_000);
    read(&phone, &before).unwrap();

    let alice = device(ALICE, ALICE_RENEWED, &raindrop_crypto::root::RootSecret::generate());
    let new_key = alice.session.device().unwrap().user_identity_key.clone();
    phone.session.accept_changed_identity(ALICE, &new_key).unwrap();
    let package = alice.session.generate_key_packages(1, false).unwrap().remove(0);
    let pending = phone.session.add_members(CHANNEL, &[package]).unwrap();
    phone.session.merge_pending_commit(CHANNEL).unwrap();
    // The laptop leaves the group over the commit, which is how it comes to ask.
    assert!(laptop.session.process(&pending.commit).is_err());
    alice.session.join_from_welcome(&pending.welcome.unwrap()).unwrap();

    let after = say(&alice, now_ms() + 60_000);
    read(&phone, &after).unwrap();
    Renewed {
        phone,
        laptop,
        before,
        after,
        new_key,
    }
}

#[test]
fn what_one_device_accepted_does_not_bring_in_messages_another_still_refuses() {
    let Renewed {
        phone,
        laptop,
        before,
        after,
        new_key,
    } = renewed();
    assert_eq!(pull(&laptop, &phone).messages, 1);
    assert!(has(&laptop, &before), "said under the key the laptop knows");
    assert!(!has(&laptop, &after));
    assert_eq!(pull(&laptop, &phone).messages, 0);
    // The question is the one the commit raised, and none is made of what was passed over.
    let pending = laptop.session.pending_identity_changes().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!((pending[0].held_messages, pending[0].left_group_ids.len()), (0, 1));
    assert_ne!(laptop.session.store().pinned_identity(ALICE).unwrap().unwrap().identity_key, new_key);

    laptop.session.accept_changed_identity(ALICE, &new_key).unwrap();
    assert_eq!(pull(&laptop, &phone).messages, 1);
    for message in [&before, &after] {
        assert_eq!(cached(&laptop, &message.0), cached(&phone, &message.0));
    }
}

#[test]
fn messages_under_a_former_key_come_to_a_device_that_already_has_the_new_one() {
    let Renewed {
        phone,
        laptop,
        before,
        after,
        new_key,
    } = renewed();
    laptop.session.accept_changed_identity(ALICE, &new_key).unwrap();
    assert_eq!(pull(&laptop, &phone).messages, 2);
    assert!(has(&laptop, &before) && has(&laptop, &after));

    // The laptop's log has the pin before any message, so a new device gets it first, with the time it was accepted.
    let third = blank();
    assert_eq!(pull(&third, &laptop).messages, 2);
    let pin = |device: &Device| device.session.store().pinned_identity(ALICE).unwrap().unwrap();
    assert_eq!(pin(&third), pin(&laptop));
    assert_eq!(pin(&third).identity_key, new_key);
    for message in [&before, &after] {
        assert_eq!(cached(&third, &message.0), cached(&phone, &message.0));
    }
}

#[test]
fn a_copy_read_here_under_a_key_this_device_refuses_is_held_until_it_is_accepted() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let at = now_ms() + 60_000;
    let message = say(&alice, at);
    read(&phone, &message).unwrap();
    phone.session.store().set_message_expiry(CHANNEL, &message.0, at + 1000).unwrap();
    assert_eq!(pull(&laptop, &phone).messages, 1);
    let store = laptop.session.store();
    store
        .index_for_search(&[SearchEntry {
            group_id: CHANNEL.to_vec(),
            message_id: message.0.clone(),
            content: SearchContent::Message {
                text: "rainbow".into(),
                files: String::new(),
            },
        }])
        .unwrap();
    let found = || store.search("rainbow", &[CHANNEL.to_vec()], 10, 0).unwrap().len();
    assert_eq!(found(), 1);

    let key = store.pinned_identity(ALICE).unwrap().unwrap().identity_key;
    store.replace_identity(ALICE, &[9; 32], 1).unwrap();
    assert!(is_withheld(&laptop, &message));
    assert!(is_withheld(&laptop, &message), "asked for again, it is the same question");
    assert!(!has(&laptop, &message));
    assert_eq!(found(), 0);
    assert!(store.search_pending(10).unwrap().is_empty());
    let held = store.held_messages(CHANNEL).unwrap();
    assert_eq!((held.len(), &held[0].sender_identity_key), (1, &key));
    assert_eq!(held[0].message, cached(&phone, &message.0));
    let pending = laptop.session.pending_identity_changes().unwrap();
    assert_eq!((pending.len(), pending[0].held_messages), (1, 1));
    // No device gets it from here, nor does it come back from the one that has it.
    assert_eq!(pull(&blank(), &laptop).messages, 0);
    store.sync_restart().unwrap();
    assert_eq!(pull(&laptop, &phone).messages, 0);
    assert!(!has(&laptop, &message));
    assert_eq!(store.last_received(CHANNEL).unwrap(), None);

    assert_eq!(laptop.session.accept_changed_identity(ALICE, &key).unwrap(), 1);
    assert_eq!(cached(&laptop, &message.0), cached(&phone, &message.0));
    assert_eq!(read(&laptop, &message).unwrap(), format!("said at {at}"));
    assert_eq!(store.last_received(CHANNEL).unwrap(), Some(at), "read here");
    assert_eq!(store.search_pending(10).unwrap().len(), 1);
    assert_eq!(pull(&blank(), &laptop).messages, 1);
    assert_eq!(store.forget_expired(at + 1000).unwrap(), 1);
    // Her keys kept step through all of it.
    let next = say(&alice, at + 1);
    assert_eq!(read(&laptop, &next).unwrap(), format!("said at {}", at + 1));
}

#[test]
fn a_copy_from_before_the_pin_stays_the_other_devices_word_when_it_is_read_here() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let [old, late] = [10_000, 20_000].map(|at| say(&alice, at));
    for message in [&old, &late] {
        read(&phone, message).unwrap();
    }
    pull(&laptop, &phone);
    let store = laptop.session.store();
    store.replace_identity(ALICE, &[9; 32], 20).unwrap();

    for _ in 0..2 {
        assert_eq!(read(&laptop, &old).unwrap(), "said at 10000");
    }
    assert_eq!(store.last_received(CHANNEL).unwrap(), None);
    assert!(laptop.session.pending_identity_changes().unwrap().is_empty());
    // A server that gives the other an early time does not make it history.
    assert!(is_withheld(&laptop, &(late.0.clone(), 5, late.2.clone())));
    assert!(has(&laptop, &old) && !has(&laptop, &late));
}

/// A copy with no hash to go by does not go because the server serves somebody else's message under its id.
#[test]
fn a_refused_message_served_under_another_copys_id_does_not_take_that_copy_away() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let at = now_ms() + 60_000;
    let sent = say(&phone, at);
    pull(&laptop, &phone);
    laptop.session.store().replace_identity(ALICE, &[9; 32], 1).unwrap();

    let refused = say(&alice, at + 1);
    assert_eq!(read(&laptop, &served_as(&sent, &refused)).unwrap(), format!("said at {at}"));
    assert_eq!(cached(&laptop, &sent.0), cached(&phone, &sent.0));
    assert!(laptop.session.store().held_messages(CHANNEL).unwrap().is_empty());
}

/// Only a key MLS has proven here may become a question: the person might accept it.
#[test]
fn a_key_a_peer_makes_up_for_a_contact_raises_no_question() {
    let Cast { alice, phone, laptop } = cast();
    add(&alice, &laptop, &[&phone]);
    let message = say(&alice, now_ms() + 60_000);
    read(&phone, &message).unwrap();
    let pin = laptop.session.store().pinned_identity(ALICE).unwrap().unwrap();

    let applied = pull_altered(&laptop, &phone, &[(&pin.identity_key, &[0xee; 32])]);
    assert_eq!(applied.messages, 0);
    assert!(!has(&laptop, &message));
    assert!(laptop.session.store().held_messages(CHANNEL).unwrap().is_empty());
    assert!(laptop.session.pending_identity_changes().unwrap().is_empty());
    assert_eq!(laptop.session.store().pinned_identity(ALICE).unwrap().unwrap(), pin);
    // The laptop still reads it for itself.
    assert_eq!(read(&laptop, &message).unwrap(), format!("said at {}", message.1));
}

/// The certificate `by` has for the sender of a message.
fn certificate(by: &Device, message: &(String, i64, Vec<u8>)) -> Option<Vec<u8>> {
    by.session.sender_certificates(&[cached(by, &message.0)]).unwrap().remove(0)
}

#[test]
fn a_synced_message_brings_its_senders_certificate() {
    let Cast { alice, phone, laptop } = cast();
    let message = say(&alice, 10);
    read(&phone, &message).unwrap();
    // The laptop is in no group, so it has it from the phone or not at all.
    assert_eq!(pull(&laptop, &phone).messages, 1);
    let alices = alice.session.device().unwrap().certificate.clone();
    assert_eq!(certificate(&laptop, &message), Some(alices.clone()));

    // And hands it on.
    let third = blank();
    assert_eq!(pull(&third, &laptop).messages, 1);
    assert_eq!(certificate(&third, &message), Some(alices));
}

#[test]
fn a_peer_cannot_pass_off_another_certificate() {
    let Cast { alice, phone, laptop } = cast();
    let message = say(&alice, 10);
    read(&phone, &message).unwrap();
    let alices = alice.session.device().unwrap().clone();
    // The message comes in all the same, with nothing to check it against.
    for (part, other) in [
        (alices.device_signature_key.as_slice(), [7; 32].as_slice()),
        (&alices.certificate[alices.certificate.len() - 64..], &[7; 64]),
    ] {
        let to = blank();
        assert_eq!(pull_altered(&to, &phone, &[(part, other)]).messages, 1);
        assert_eq!(certificate(&to, &message), None);
    }
    // Nor one that is genuine, but of another device.
    let bobs = phone.session.device().unwrap().certificate.clone();
    assert_eq!(bobs.len(), alices.certificate.len());
    assert_eq!(pull_altered(&laptop, &phone, &[(&alices.certificate, &bobs)]).messages, 1);
    assert_eq!(certificate(&laptop, &message), None);
}
