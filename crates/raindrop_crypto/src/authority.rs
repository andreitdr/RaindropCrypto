//! The **recovery authority**: what tells a person apart from somebody holding one of their devices.
//!
//! Every paired device holds the root secret, the recovery seed and the authenticator's secret, so a
//! device stolen while unlocked can prove everything its owner can, but for one thing: it never kept the
//! 24 recovery words. On each server the person therefore has an Ed25519 **authority key** whose
//! private half only the words can open, and replacing the account's identity needs its signature
//! ([`Replacement`]). So does putting an authority for new words in its place ([`Rotation`]), which is
//! what makes the old words useless.
//!
//! - The words make an X25519 key pair. Devices keep the public half ([`RecoveryRecipient`]), which can
//!   seal and not open.
//! - For each server a device makes a random authority key, seals the private half to the recipient and
//!   forgets it ([`RecoveryRecipient::new_authority`]). So a server joined later needs no words typed,
//!   and nothing two servers store can be linked.
//! - The server keeps the public half, the sealed half and the name to fetch them by
//!   ([`RecoverySeed::authority_lookup_id`]).
//!
//! ```text
//! sealed authority:  "RDRA" | version: u8 = 1 | sender_key: 32 | nonce: 24 | ciphertext of the 32-byte seed
//! ```
//!
//! Sealing is X25519 with a fresh sender key, HKDF-SHA256 over the shared secret bound to both public
//! keys, then XChaCha20-Poly1305 with everything before the nonce, the server's identity key, the account
//! id and the authority's public key as associated data: a server cannot pass one account's authority,
//! or another server's, off as this one.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::random;
use crate::recovery::RecoveryKey;
use crate::root::{FIXED_HEADER, RecoverySeed, check_server_key, derive, header, hex, open, seal};

const RECIPIENT_CONTEXT: &[u8] = b"raindrop/recovery/authority/v1\n";
const SEAL_CONTEXT: &[u8] = b"raindrop/recovery/authority-seal/v1\n";
const LOOKUP_CONTEXT: &[u8] = b"raindrop/recovery/authority-lookup/v1\n";
const REPLACEMENT_CONTEXT: &[u8] = b"raindrop/identity-replacement/v1\n";
const ROTATION_CONTEXT: &[u8] = b"raindrop/recovery-authority-rotation/v1\n";
const MAGIC: &[u8; 4] = b"RDRA";
const SEALED_HEADER: usize = FIXED_HEADER + 32;

impl RecoverySeed {
    /// The name the authority is stored under on one server: 32 hex characters, unrelated to the sealed
    /// root's [`RecoverySeed::lookup_id`], so that overwriting the one does not hide the other.
    pub fn authority_lookup_id(&self, server_key: &[u8]) -> Result<String> {
        check_server_key(server_key)?;
        Ok(hex(derive::<16>(self.as_bytes(), LOOKUP_CONTEXT, server_key).as_slice()))
    }
}

/// The public half of the key the recovery words make: devices keep it, and can only seal with it.
pub struct RecoveryRecipient([u8; 32]);

/// A person's authority on one server, as the server stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAuthority {
    pub lookup_id: String,
    /// Ed25519. What the server checks a replacement against.
    pub public_key: [u8; 32],
    pub sealed_key: Vec<u8>,
}

/// What an identity replacement puts in place, all of it signed.
pub struct Replacement<'a> {
    pub server_key: &'a [u8],
    pub user_id: &'a str,
    /// The nonce the server issued for this sign-in.
    pub nonce: &'a [u8],
    /// The new device's certificate, which carries the new identity key.
    pub certificate: &'a [u8],
    /// The authority that takes over, sealed for the new recovery words.
    pub next: &'a RecoveryAuthority,
}

impl Replacement<'_> {
    /// The exact bytes the authority signs: the context, then every field length-prefixed, the two
    /// that can be long as their SHA-256.
    pub fn signed_bytes(&self) -> Result<Vec<u8>> {
        signed_fields(
            REPLACEMENT_CONTEXT,
            &[
                self.server_key,
                self.user_id.as_bytes(),
                self.nonce,
                Sha256::digest(self.certificate).as_slice(),
                self.next.lookup_id.as_bytes(),
                self.next.public_key.as_slice(),
                Sha256::digest(&self.next.sealed_key).as_slice(),
            ],
        )
    }

    /// Checks `signature` the way the server does.
    pub fn verify(&self, authority_key: &[u8; 32], signature: &[u8]) -> Result<()> {
        verify(authority_key, &self.signed_bytes()?, signature)
    }
}

/// A new authority taking the current one's place with the identity unchanged, all of it signed.
///
/// No nonce is needed: the signature names the authority it retires, which is random and gone once the
/// server has acted, so it is good only once.
pub struct Rotation<'a> {
    pub server_key: &'a [u8],
    pub user_id: &'a str,
    /// The public half of the authority that signs and goes.
    pub current_key: &'a [u8],
    /// The authority that takes over, sealed for the new recovery words.
    pub next: &'a RecoveryAuthority,
}

impl Rotation<'_> {
    /// The exact bytes the authority signs, laid out as [`Replacement::signed_bytes`] under another
    /// context, so neither signature can pass for the other.
    pub fn signed_bytes(&self) -> Result<Vec<u8>> {
        signed_fields(
            ROTATION_CONTEXT,
            &[
                self.server_key,
                self.user_id.as_bytes(),
                self.current_key,
                self.next.lookup_id.as_bytes(),
                self.next.public_key.as_slice(),
                Sha256::digest(&self.next.sealed_key).as_slice(),
            ],
        )
    }

    /// Checks `signature` the way the server does.
    pub fn verify(&self, authority_key: &[u8; 32], signature: &[u8]) -> Result<()> {
        verify(authority_key, &self.signed_bytes()?, signature)
    }
}

fn signed_fields(context: &[u8], fields: &[&[u8]]) -> Result<Vec<u8>> {
    let mut out = context.to_vec();
    for field in fields {
        let length = u16::try_from(field.len())
            .map_err(|_| CryptoError::Malformed("a field signed by a recovery authority is too long".into()))?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

fn verify(authority_key: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<()> {
    let refused = || CryptoError::Verification("the recovery authority's signature is invalid".into());
    let key = VerifyingKey::from_bytes(authority_key).map_err(|_| refused())?;
    let signature = Signature::from_slice(signature).map_err(|_| refused())?;
    key.verify_strict(message, &signature).map_err(|_| refused())
}

impl RecoveryKey {
    fn exchange_secret(&self) -> StaticSecret {
        StaticSecret::from(*derive::<32>(self.secret(), RECIPIENT_CONTEXT, &[]))
    }

    /// What a device keeps so it can make authorities these words open.
    pub fn recipient(&self) -> RecoveryRecipient {
        RecoveryRecipient(PublicKey::from(&self.exchange_secret()).to_bytes())
    }

    /// Opens the authority `sealed` for these words and signs `replacement` with it. `public_key` is
    /// what the server says the authority is: one that does not match what was sealed, and words that
    /// are not the ones it was sealed for, are both [`CryptoError::BackupLocked`].
    pub fn sign_replacement(&self, public_key: &[u8], sealed: &[u8], replacement: &Replacement) -> Result<Vec<u8>> {
        let authority = self.open_authority(public_key, sealed, replacement.server_key, replacement.user_id)?;
        Ok(authority.sign(&replacement.signed_bytes()?).to_bytes().to_vec())
    }

    /// Opens the authority `sealed` for these words and signs `rotation` with it; fails as
    /// [`RecoveryKey::sign_replacement`] does. [`Rotation::current_key`] is what the server says it is.
    pub fn sign_rotation(&self, sealed: &[u8], rotation: &Rotation) -> Result<Vec<u8>> {
        let authority = self.open_authority(rotation.current_key, sealed, rotation.server_key, rotation.user_id)?;
        Ok(authority.sign(&rotation.signed_bytes()?).to_bytes().to_vec())
    }

    fn open_authority(&self, public_key: &[u8], sealed: &[u8], server_key: &[u8], user_id: &str) -> Result<SigningKey> {
        check_server_key(server_key)?;
        if sealed.len() < SEALED_HEADER {
            return Err(CryptoError::Malformed("not a recovery authority".into()));
        }
        let secret = self.exchange_secret();
        let sender: [u8; 32] = sealed[FIXED_HEADER..SEALED_HEADER].try_into().unwrap();
        let shared = Zeroizing::new(secret.diffie_hellman(&PublicKey::from(sender)).to_bytes());
        let key = seal_key(&shared, &sender, &PublicKey::from(&secret).to_bytes())?;
        let bound_to = bound_to(server_key, user_id, public_key);

        let seed = open(MAGIC, SEALED_HEADER, &key, &bound_to, sealed)?;
        let seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(seed.as_slice().try_into().map_err(|_| CryptoError::BackupLocked)?);
        let authority = SigningKey::from_bytes(&seed);
        if authority.verifying_key().to_bytes().as_slice() != public_key {
            return Err(CryptoError::BackupLocked);
        }
        Ok(authority)
    }
}

impl RecoveryRecipient {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(bytes.try_into().map_err(|_| {
            CryptoError::Malformed("a recovery recipient is 32 bytes".into())
        })?))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Makes `user_id`'s authority for one server. The private half exists only sealed once this
    /// returns. `seed` is the recovery seed of the same words: it names the authority.
    pub fn new_authority(&self, seed: &RecoverySeed, server_key: &[u8], user_id: &str) -> Result<RecoveryAuthority> {
        let lookup_id = seed.authority_lookup_id(server_key)?;
        let secret = random::bytes::<32>();
        let public_key = SigningKey::from_bytes(&secret).verifying_key().to_bytes();

        let sender = StaticSecret::from(*random::bytes::<32>());
        let sender_public = PublicKey::from(&sender).to_bytes();
        let shared = Zeroizing::new(sender.diffie_hellman(&PublicKey::from(self.0)).to_bytes());
        let key = seal_key(&shared, &sender_public, &self.0)?;

        let mut head = header(MAGIC);
        head.extend_from_slice(&sender_public);
        Ok(RecoveryAuthority {
            lookup_id,
            public_key,
            sealed_key: seal(head, &key, &bound_to(server_key, user_id, &public_key), secret.as_slice())?,
        })
    }
}

fn bound_to(server_key: &[u8], user_id: &str, public_key: &[u8]) -> Vec<u8> {
    // The server key's length first: it is the only part whose length varies with the key type.
    let length = server_key.len() as u32;
    [&length.to_be_bytes(), server_key, public_key, user_id.as_bytes()].concat()
}

fn seal_key(shared: &[u8; 32], sender: &[u8; 32], recipient: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    // A low-order public key would make the shared secret all zeros: predictable, so refused.
    if shared.iter().all(|b| *b == 0) {
        return Err(CryptoError::Verification("invalid recovery authority key".into()));
    }
    let info = [SEAL_CONTEXT, sender.as_slice(), recipient.as_slice()].concat();
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, shared)
        .expand(&info, &mut key[..])
        .map_err(|_| CryptoError::Store("hkdf".into()))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: [u8; 65] = [4; 65];
    const OTHER_SERVER: [u8; 65] = [5; 65];
    const USER: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

    fn authority(words: &RecoveryKey) -> RecoveryAuthority {
        words
            .recipient()
            .new_authority(&RecoverySeed::from_recovery_key(words), &SERVER, USER)
            .unwrap()
    }

    fn replacement<'a>(next: &'a RecoveryAuthority) -> Replacement<'a> {
        Replacement {
            server_key: &SERVER,
            user_id: USER,
            nonce: &[7; 32],
            certificate: b"certificate",
            next,
        }
    }

    #[test]
    fn the_words_sign_and_the_public_half_verifies() {
        let (old, new) = (RecoveryKey::generate(), RecoveryKey::generate());
        let (current, next) = (authority(&old), authority(&new));
        let typed = RecoveryKey::from_words(&old.to_words()).unwrap();

        let signature = typed
            .sign_replacement(&current.public_key, &current.sealed_key, &replacement(&next))
            .unwrap();
        replacement(&next).verify(&current.public_key, &signature).unwrap();
    }

    #[test]
    fn other_words_do_not_open_it() {
        let words = RecoveryKey::generate();
        let (current, next) = (authority(&words), authority(&words));
        assert!(matches!(
            RecoveryKey::generate().sign_replacement(&current.public_key, &current.sealed_key, &replacement(&next)),
            Err(CryptoError::BackupLocked)
        ));
    }

    /// The point of the module: what a device keeps, used as if it were the words, opens nothing.
    #[test]
    fn what_a_device_keeps_does_not_open_it() {
        let words = RecoveryKey::generate();
        let (current, next) = (authority(&words), authority(&words));
        let seed = RecoverySeed::from_recovery_key(&words);
        let recipient = words.recipient();
        for held in [seed.as_bytes(), recipient.as_bytes()] {
            let mnemonic = bip39::Mnemonic::from_entropy(held).unwrap().to_string();
            let guess = RecoveryKey::from_words(&mnemonic).unwrap();
            assert!(matches!(
                guess.sign_replacement(&current.public_key, &current.sealed_key, &replacement(&next)),
                Err(CryptoError::BackupLocked)
            ));
        }
    }

    #[test]
    fn it_opens_only_for_its_own_server_account_and_key() {
        let words = RecoveryKey::generate();
        let (current, next) = (authority(&words), authority(&words));
        let sign = |key: &[u8], sealed: &[u8], r: &Replacement| words.sign_replacement(key, sealed, r);

        let elsewhere = Replacement {
            server_key: &OTHER_SERVER,
            ..replacement(&next)
        };
        assert!(sign(&current.public_key, &current.sealed_key, &elsewhere).is_err());
        let somebody = Replacement {
            user_id: "somebody-else",
            ..replacement(&next)
        };
        assert!(sign(&current.public_key, &current.sealed_key, &somebody).is_err());
        assert!(sign(&next.public_key, &current.sealed_key, &replacement(&next)).is_err());

        for at in 0..current.sealed_key.len() {
            let mut damaged = current.sealed_key.clone();
            damaged[at] ^= 1;
            assert!(sign(&current.public_key, &damaged, &replacement(&next)).is_err(), "byte {at}");
        }
        assert!(sign(&current.public_key, b"RDRA", &replacement(&next)).is_err());
    }

    #[test]
    fn the_signature_covers_every_field() {
        let words = RecoveryKey::generate();
        let (current, next) = (authority(&words), authority(&words));
        let signature = words
            .sign_replacement(&current.public_key, &current.sealed_key, &replacement(&next))
            .unwrap();
        let refused = |r: Replacement| assert!(r.verify(&current.public_key, &signature).is_err());

        refused(Replacement { server_key: &OTHER_SERVER, ..replacement(&next) });
        refused(Replacement { user_id: "somebody-else", ..replacement(&next) });
        refused(Replacement { nonce: &[8; 32], ..replacement(&next) });
        refused(Replacement { certificate: b"another", ..replacement(&next) });
        for change in 0..3 {
            let mut other = next.clone();
            match change {
                0 => other.lookup_id = "0".repeat(32),
                1 => other.public_key = [1; 32],
                _ => other.sealed_key.push(0),
            }
            refused(replacement(&other));
        }
        assert!(replacement(&next).verify(&next.public_key, &signature).is_err());
    }

    fn rotation<'a>(current: &'a RecoveryAuthority, next: &'a RecoveryAuthority) -> Rotation<'a> {
        Rotation {
            server_key: &SERVER,
            user_id: USER,
            current_key: &current.public_key,
            next,
        }
    }

    #[test]
    fn the_words_hand_over_to_new_words() {
        let (old, new) = (RecoveryKey::generate(), RecoveryKey::generate());
        let (current, next) = (authority(&old), authority(&new));
        let signature = old
            .sign_rotation(&current.sealed_key, &rotation(&current, &next))
            .unwrap();
        rotation(&current, &next).verify(&current.public_key, &signature).unwrap();

        // The new words cannot approve their own arrival, and each opens only its own authority.
        assert!(matches!(
            new.sign_rotation(&current.sealed_key, &rotation(&current, &next)),
            Err(CryptoError::BackupLocked)
        ));
        assert!(old.sign_rotation(&next.sealed_key, &rotation(&next, &current)).is_err());
        assert!(new.sign_rotation(&next.sealed_key, &rotation(&next, &current)).is_ok());
    }

    #[test]
    fn a_rotation_signature_covers_every_field_and_is_no_replacement() {
        let words = RecoveryKey::generate();
        let (current, next, third) = (authority(&words), authority(&words), authority(&words));
        let signature = words
            .sign_rotation(&current.sealed_key, &rotation(&current, &next))
            .unwrap();
        let refused = |r: Rotation| assert!(r.verify(&current.public_key, &signature).is_err());

        refused(Rotation { server_key: &OTHER_SERVER, ..rotation(&current, &next) });
        refused(Rotation { user_id: "somebody-else", ..rotation(&current, &next) });
        refused(Rotation { current_key: &third.public_key, ..rotation(&current, &next) });
        for change in 0..3 {
            let mut other = next.clone();
            match change {
                0 => other.lookup_id = "0".repeat(32),
                1 => other.public_key = [1; 32],
                _ => other.sealed_key.push(0),
            }
            refused(rotation(&current, &other));
        }
        assert!(replacement(&next).verify(&current.public_key, &signature).is_err());
        let replacing = words
            .sign_replacement(&current.public_key, &current.sealed_key, &replacement(&next))
            .unwrap();
        refused(rotation(&current, &third));
        assert!(rotation(&current, &next).verify(&current.public_key, &replacing).is_err());
    }

    #[test]
    fn two_servers_get_unrelated_authorities() {
        let words = RecoveryKey::generate();
        let seed = RecoverySeed::from_recovery_key(&words);
        let a = authority(&words);
        let b = words.recipient().new_authority(&seed, &OTHER_SERVER, USER).unwrap();
        assert_ne!(a.lookup_id, b.lookup_id);
        assert_ne!(a.public_key, b.public_key);
        assert_ne!(a.lookup_id, seed.lookup_id(&SERVER).unwrap());
    }
}
