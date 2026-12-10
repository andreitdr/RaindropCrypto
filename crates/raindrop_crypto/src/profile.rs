//! Profiles: a member's picture and a short line about themselves, which the server stores and cannot
//! read.
//!
//! There is no group that spans a whole server, so a profile is not sent through MLS. Each member
//! seals theirs under a **profile key** of their own and stores the blob on the server; the key travels
//! inside their encrypted messages, so whoever has read a message from them can open it. The server
//! sees that a member has a profile, its size and when it changed, never what it holds.
//!
//! The key is derived from the root secret and the server's identity key ([`RootSecret::profile_key`]),
//! so every device the person has paired holds the same one with nothing to sync, and two servers get
//! unrelated keys. Other members' keys are kept in the store ([`Store::remember_profile_key`]).
//!
//! ```text
//! profile:  "RDPF" | version: u8 = 1 | nonce: 24 bytes | ciphertext of the caller's bytes
//! ```
//!
//! XChaCha20-Poly1305, with the bytes before the nonce and the owner's user id as associated data, so
//! a server cannot pass one member's profile off as another's.

use rusqlite::{OptionalExtension, params};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::root::{self, RootSecret};
use crate::store::Store;

const PROFILE_KEY_CONTEXT: &[u8] = b"raindrop/root/profile-key/v1\n";
const PROFILE_MAGIC: &[u8; 4] = b"RDPF";

/// How long a profile key is.
pub const PROFILE_KEY_LENGTH: usize = 32;

impl RootSecret {
    /// The key this root seals its profile on the server whose identity key is `server_key` under. The
    /// same on every device that holds the root, and unrelated to the key for any other server.
    pub fn profile_key(&self, server_key: &[u8]) -> Result<Zeroizing<[u8; PROFILE_KEY_LENGTH]>> {
        root::check_server_key(server_key)?;
        Ok(root::derive::<PROFILE_KEY_LENGTH>(self.as_bytes(), PROFILE_KEY_CONTEXT, server_key))
    }
}

/// Seals `plaintext`, the client's encoding of a profile, as `user_id`'s.
pub fn seal_profile(key: &[u8], user_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    root::seal(root::header(PROFILE_MAGIC), &key_of(key)?, user_id.as_bytes(), plaintext)
}

/// Opens `user_id`'s sealed profile. A blob sealed under another key, for another member, or changed in
/// any way fails with [`CryptoError::Verification`].
pub fn open_profile(key: &[u8], user_id: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    root::open(PROFILE_MAGIC, root::FIXED_HEADER, &key_of(key)?, user_id.as_bytes(), blob).map_err(|e| match e {
        CryptoError::BackupLocked => CryptoError::Verification("the profile does not open with this key".into()),
        other => other,
    })
}

fn key_of(key: &[u8]) -> Result<[u8; PROFILE_KEY_LENGTH]> {
    key.try_into()
        .map_err(|_| CryptoError::Malformed(format!("a profile key is {PROFILE_KEY_LENGTH} bytes")))
}

/// Creates the table of other members' profile keys in a store that has not had it.
pub(crate) fn create(connection: &rusqlite::Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS rd_profile_keys (
             user_id    TEXT PRIMARY KEY,
             key        BLOB NOT NULL,
             learned_at INTEGER NOT NULL
         );",
    )?;
    Ok(())
}

impl Store {
    /// Keeps `key` as `user_id`'s profile key, read from a message they were proven to send. Returns
    /// whether it is new: the first one learned of them, or a different one from before.
    pub fn remember_profile_key(&self, user_id: &str, key: &[u8], now_unix: i64) -> Result<bool> {
        key_of(key)?;
        if self.profile_key(user_id)?.as_deref().map(|k| k.as_slice()) == Some(key) {
            return Ok(false);
        }
        self.connection.execute(
            "INSERT INTO rd_profile_keys (user_id, key, learned_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (user_id) DO UPDATE SET key = excluded.key, learned_at = excluded.learned_at",
            params![user_id, key, now_unix],
        )?;
        Ok(true)
    }

    /// `user_id`'s profile key, if a message from them has carried one.
    pub fn profile_key(&self, user_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self
            .connection
            .query_row(
                "SELECT key FROM rd_profile_keys WHERE user_id = ?1",
                params![user_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?
            .map(Zeroizing::new))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER_A: [u8; 32] = [7; 32];
    const SERVER_B: [u8; 32] = [8; 32];
    const ALICE: &str = "6f1c2a8e-0000-4000-8000-000000000001";
    const BOB: &str = "6f1c2a8e-0000-4000-8000-000000000002";

    #[test]
    fn every_device_with_the_root_derives_the_same_key_for_a_server() {
        let root = RootSecret::generate();
        let copy = RootSecret::from_bytes(root.as_bytes()).unwrap();
        assert_eq!(*root.profile_key(&SERVER_A).unwrap(), *copy.profile_key(&SERVER_A).unwrap());
    }

    #[test]
    fn keys_differ_between_servers_and_from_the_vault_key() {
        let root = RootSecret::generate();
        let a = root.profile_key(&SERVER_A).unwrap();
        assert_ne!(*a, *root.profile_key(&SERVER_B).unwrap());
        assert_ne!(*a, *root::derive::<32>(root.as_bytes(), b"raindrop/root/vault-key/v1\n", &SERVER_A));
    }

    #[test]
    fn refuses_a_short_server_key() {
        assert!(RootSecret::generate().profile_key(&[1; 8]).is_err());
    }

    #[test]
    fn a_sealed_profile_opens_with_its_key_for_its_owner() {
        let key = RootSecret::generate().profile_key(&SERVER_A).unwrap();
        let blob = seal_profile(key.as_slice(), ALICE, b"picture and about").unwrap();
        assert_eq!(&blob[..4], b"RDPF");
        assert_eq!(open_profile(key.as_slice(), ALICE, &blob).unwrap().as_slice(), b"picture and about");
    }

    #[test]
    fn a_profile_does_not_open_as_another_members_or_under_another_key() {
        let key = RootSecret::generate().profile_key(&SERVER_A).unwrap();
        let other = RootSecret::generate().profile_key(&SERVER_A).unwrap();
        let blob = seal_profile(key.as_slice(), ALICE, b"about").unwrap();

        assert!(matches!(open_profile(key.as_slice(), BOB, &blob), Err(CryptoError::Verification(_))));
        assert!(matches!(open_profile(other.as_slice(), ALICE, &blob), Err(CryptoError::Verification(_))));

        let mut tampered = blob.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(matches!(open_profile(key.as_slice(), ALICE, &tampered), Err(CryptoError::Verification(_))));
        assert!(matches!(open_profile(key.as_slice(), ALICE, b"RDVT"), Err(CryptoError::Malformed(_))));
    }

    #[test]
    fn refuses_a_key_of_the_wrong_length() {
        assert!(matches!(seal_profile(&[1; 16], ALICE, b"x"), Err(CryptoError::Malformed(_))));
    }

    #[test]
    fn the_store_keeps_the_latest_key_and_says_when_it_changed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("store.db"), &[3; 32]).unwrap();

        assert!(store.profile_key(ALICE).unwrap().is_none());
        assert!(store.remember_profile_key(ALICE, &[1; 32], 10).unwrap());
        assert!(!store.remember_profile_key(ALICE, &[1; 32], 11).unwrap());
        assert!(store.remember_profile_key(ALICE, &[2; 32], 12).unwrap());
        assert_eq!(store.profile_key(ALICE).unwrap().unwrap().as_slice(), &[2; 32]);
        assert!(store.profile_key(BOB).unwrap().is_none());
        assert!(store.remember_profile_key(BOB, &[9; 8], 13).is_err());
    }
}
