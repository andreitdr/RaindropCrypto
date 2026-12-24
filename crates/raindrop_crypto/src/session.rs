//! One device's end-to-end encryption state on one server: its identity, its MLS groups, and the
//! local store. Everything the client does with encryption goes through a [`Session`].
//!
//! The session never talks to the network. It turns intentions ("send this", "add these devices")
//! into bytes for the caller to deliver, and turns delivered bytes into plaintext or state changes.
//! That keeps the transport, meaning Raindrop's delivery service and its ordering rules, out of the
//! crypto code, and keeps this crate testable with no server at all.
//!
//! ## Commits
//!
//! Any change to a group (adding or removing devices, rotating keys) produces a *pending* commit.
//! The caller sends it to the server, which accepts exactly one commit per epoch. When the server
//! accepts, call [`Session::merge_pending_commit`]. When it answers that another commit won, call
//! [`Session::discard_pending_commit`], process the winning commit, and try again if still needed.
//!
//! The server also fans a commit back out to its author. [`Session::process`] merges that echo only
//! when it is byte for byte the commit this device still holds as pending; an "own" commit it does
//! not hold is [`CryptoError::ResyncRequired`], and the caller resets the group ([`Session::reset_group`],
//! which keeps the cached messages) and rejoins it.
//!
//! ## Refusals after decryption
//!
//! OpenMLS spends a message's key as it decrypts it, before Raindrop checks who sent it, so a refusal
//! cannot be undone by trying again. An application message from a sender whose identity key changed
//! is therefore *held* ([`Session::receive_message`]) until the user accepts the new key
//! ([`Session::accept_changed_identity`]). A commit that fails the checks is refused for good, and
//! refusing a commit is leaving the group: the group is deleted (its cached messages are kept), and
//! the caller rejoins by external commit, which checks every member again.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, VerifyingKey};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer as _;
use sha2::{Digest, Sha256};

use crate::error::{CryptoError, Result, mls};
use crate::identity::{DeviceCertificate, UserIdentity, check_id};
use crate::provider::RaindropProvider;
use crate::root::RootSecret;
use crate::store::{CachedMessage, HeldMessage, PendingIdentityChange, PinnedIdentity, Store};
use crate::sync::{Origin, SyncApplied, SyncLimits, SyncOffer};
use crate::validation::{CredentialValidator, PinnedIdentityValidator, certificate_of};

/// X25519, AES-128-GCM, SHA-256, Ed25519: MLS's mandatory-to-implement suite. Kept as a single
/// constant so a post-quantum suite can be introduced as a new group parameter later.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Application messages are padded to a multiple of this many bytes, so their size says less about
/// what they contain.
const PADDING: usize = 256;

/// How many past epochs' keys are kept, so a message sent just before a commit still decrypts when
/// it arrives just after. Small on purpose: every kept epoch is forward secrecy postponed.
const MAX_PAST_EPOCHS: usize = 2;

const META_USER_ID: &str = "identity.user_id";
const META_DEVICE_ID: &str = "identity.device_id";
const META_DEVICE_KEY: &str = "identity.device_signature_public";
const META_CERTIFICATE: &str = "identity.device_certificate";
/// The identity that is to take this one's place once the server has accepted it
/// ([`Session::stage_identity_from_root_for`]).
const META_STAGED_DEVICE_KEY: &str = "staged.device_signature_public";
const META_STAGED_CERTIFICATE: &str = "staged.device_certificate";
/// Secrets older builds kept here and nothing reads any more: the account's identity secret, which is
/// derived from the root when a device certifies itself, and the parts of an unfinished device link.
/// Deleted on opening, so a store made by such a build does not go on holding them.
const RETIRED_META: [&str; 4] = [
    "identity.uik_secret",
    "link.offer",
    "link.exchange_secret",
    "link.code_secret",
];
/// Followed by the group id in hex: SHA-256 of the exact commit bytes this device's pending commit
/// for that group was serialised to, so its echo can be told from a commit merely claiming to be it.
const META_PENDING_COMMIT_PREFIX: &str = "pending_commit.";

/// Prefixed to the server's nonce before signing, so the signature is good for nothing else.
const SESSION_BINDING_CONTEXT: &[u8] = b"raindrop/session-binding/v1\n";

/// Prefixed to the server's identity key and its nonce before a device signs them to sign in, so the
/// signature is good for that server and nothing else.
const AUTH_CONTEXT: &[u8] = b"raindrop/auth/v1\n";

/// Prefixed to a message's canonical encoding before its sender's device signs it (see
/// `sign_message_attestation`), so an attestation is never mistaken for any other signature.
const MESSAGE_ATTESTATION_CONTEXT: &[u8] = b"raindrop/message-attestation/v1\n";

/// The same, for a message that carries files: its canonical encoding goes on to list each file's id
/// and ciphertext hash, a different layout, so it is signed under its own context.
const MESSAGE_ATTESTATION_V2_CONTEXT: &[u8] = b"raindrop/message-attestation/v2\n";

/// This device's public identity, as the server and other users see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub user_id: String,
    pub device_id: String,
    pub user_identity_key: Vec<u8>,
    pub device_signature_key: Vec<u8>,
    /// [`DeviceCertificate::to_bytes`]; upload it with the device.
    pub certificate: Vec<u8>,
}

/// An identity key this person pinned, as their vault carries it from one device to the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPin {
    pub user_id: String,
    pub identity_key: Vec<u8>,
    pub verified: bool,
}

/// A change to a group, waiting for the server to accept it.
#[derive(Debug, Clone)]
pub struct PendingCommit {
    /// The MLS commit, for everyone already in the group.
    pub commit: Vec<u8>,
    /// For devices the commit adds, if any.
    pub welcome: Option<Vec<u8>>,
    /// The epoch the group will be in once this commit is merged.
    pub epoch_after: u64,
}

/// A device's place in a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    pub leaf_index: u32,
    pub user_id: String,
    pub device_id: String,
}

/// What an incoming group message turned out to be.
#[derive(Debug, Clone)]
pub enum Incoming {
    /// Somebody's message. Its plaintext payload is also written to the local message cache when
    /// processed through [`Session::receive_message`].
    Application {
        sender: GroupMember,
        epoch: u64,
        payload: Vec<u8>,
    },
    /// A commit moved the group to a new epoch. `removed_self` means this device is no longer in it.
    Commit {
        epoch: u64,
        added: Vec<GroupMember>,
        removed: Vec<GroupMember>,
        removed_self: bool,
    },
    /// Never returned: Raindrop changes groups only by commit, and `process` refuses standalone
    /// proposals. Kept so the bridge's `ProcessedKind` does not change.
    Proposal,
    /// This device's own application message echoed back; its plaintext is already in the cache.
    OwnMessage { epoch: u64 },
}

pub struct Session {
    store: Store,
    provider: RaindropProvider,
    device: Option<Device>,
}

struct Device {
    identity: DeviceIdentity,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
}

impl Session {
    /// Opens (creating on first use) the encrypted store at `path`, and loads this device's identity
    /// if it has one yet.
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self> {
        let store = Store::open(path, key)?;
        for retired in RETIRED_META {
            store.delete_meta(retired)?;
        }
        let provider = RaindropProvider::open(path, key)?;
        let mut session = Self {
            store,
            provider,
            device: None,
        };
        session.device = session.load_device()?;
        session.restore_own_pin()?;
        Ok(session)
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Keeps `key` as `user_id`'s profile key ([`crate::profile`]); whether it is new.
    pub fn remember_profile_key(&self, user_id: &str, key: &[u8]) -> Result<bool> {
        self.store.remember_profile_key(user_id, key, now_unix())
    }

    pub fn device(&self) -> Option<&DeviceIdentity> {
        self.device.as_ref().map(|d| &d.identity)
    }

    // ── Identity ─────────────────────────────────────────────────────────────────────────────

    /// A brand-new user: generates their identity key and this, their first device.
    pub fn create_identity(&mut self, user_id: &str, device_id: &str) -> Result<DeviceIdentity> {
        self.install_identity(UserIdentity::generate(), user_id, device_id)
    }

    /// This device's identity on the server whose identity key is `server_key`, derived from the
    /// person's root secret: the account id and identity key are the ones every other device of
    /// theirs derives, the device key is new, and the device certifies itself. Returns the identity
    /// to register; `user_id` in it is the account to sign in to.
    pub fn create_identity_from_root(
        &mut self,
        root: &RootSecret,
        server_key: &[u8],
        device_id: &str,
    ) -> Result<DeviceIdentity> {
        let account = root.account(server_key)?;
        self.install_identity(account.identity, &account.user_id, device_id)
    }

    /// As [`Session::create_identity_from_root`], for an account whose id is not the one the root
    /// derives: one the server's owner let a new identity reclaim, which keeps its old id. The
    /// identity key is still the root's for this server, so every device of the person certifies
    /// itself the same way; only the id it is certified for comes from outside.
    pub fn create_identity_from_root_for(
        &mut self,
        root: &RootSecret,
        server_key: &[u8],
        user_id: &str,
        device_id: &str,
    ) -> Result<DeviceIdentity> {
        check_id(user_id)?;
        let account = root.account(server_key)?;
        self.install_identity(account.identity, user_id, device_id)
    }

    /// Prepares a new identity for this device, beside the one it has: the person is replacing their root,
    /// or this device is being paired again after they did. The device goes on being who it was until
    /// [`Session::commit_staged_identity`], because the server may refuse, or not answer.
    ///
    /// Asking again for the same account and root returns what was staged before, so a replacement
    /// whose answer was lost can be taken up with the key the server may already know. Anything else
    /// staged is replaced.
    pub fn stage_identity_from_root_for(
        &self,
        root: &RootSecret,
        server_key: &[u8],
        user_id: &str,
        device_id: &str,
    ) -> Result<DeviceIdentity> {
        check_id(user_id)?;
        let identity = root.account(server_key)?.identity;
        if let Some(staged) = self.staged_identity()? {
            if staged.user_id == user_id && staged.user_identity_key == identity.public_key() {
                return Ok(staged);
            }
            self.discard_staged_identity()?;
        }

        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(mls)?;
        let certificate = identity.certify_device(user_id, device_id, signer.public(), now_unix())?;
        signer.store(self.provider.storage()).map_err(mls)?;
        self.store.swap_meta(
            &[
                (META_STAGED_DEVICE_KEY, signer.public()),
                (META_STAGED_CERTIFICATE, &certificate.to_bytes()?),
            ],
            &[],
        )?;
        Ok(self.require_staged()?.identity)
    }

    /// The identity staged on this device, if one is waiting.
    pub fn staged_identity(&self) -> Result<Option<DeviceIdentity>> {
        Ok(self.load_staged()?.map(|device| device.identity))
    }

    /// [`Session::sign_auth_challenge`], as the staged identity.
    pub fn sign_auth_challenge_staged(&self, server_key: &[u8], nonce: &[u8]) -> Result<Vec<u8>> {
        sign_auth(&self.require_staged()?, server_key, nonce)
    }

    /// Makes the staged identity this device's own, once the server has accepted it. The message cache,
    /// held messages and the identities pinned here all stay. Every group's MLS state goes, since this
    /// device's place in it was the old identity's: the caller joins each again
    /// ([`Session::join_by_external_commit`]). A crash part way leaves the identity staged, and
    /// committing again finishes it.
    pub fn commit_staged_identity(&mut self) -> Result<DeviceIdentity> {
        let staged = self.require_staged()?;
        for group in self.store.mls_groups()? {
            self.reset_group(group.as_slice())?;
        }
        self.store.delete_mls_key_packages()?;

        let retired = self.store.get_meta(META_DEVICE_KEY)?;
        let identity = &staged.identity;
        // Before the switch: not pinned would refuse this device's own groups, and a crash in between is
        // put right on opening (`restore_own_pin`).
        self.pin_own(&identity.user_id, &identity.user_identity_key)?;
        self.store.swap_meta(
            &[
                (META_USER_ID, identity.user_id.as_bytes()),
                (META_DEVICE_ID, identity.device_id.as_bytes()),
                (META_DEVICE_KEY, &identity.device_signature_key),
                (META_CERTIFICATE, &identity.certificate),
            ],
            &[META_STAGED_DEVICE_KEY, META_STAGED_CERTIFICATE],
        )?;
        self.device = self.load_device()?;
        if let Some(retired) = retired {
            SignatureKeyPair::delete(self.provider.storage(), &retired, CIPHERSUITE.signature_algorithm())
                .map_err(mls)?;
        }
        Ok(self.require_device()?.identity.clone())
    }

    /// The leaves in a group that are this person's own devices from before they replaced their
    /// identity. Remove them ([`Session::remove_members`]) right after joining, whatever the server's
    /// roster says: until then whoever holds such a device could read what is sent.
    pub fn retired_members(&self, group_id: &[u8]) -> Result<Vec<u32>> {
        let mut leaves = Vec::new();
        for member in self.load_group(group_id)?.members() {
            let certificate = certificate_of(&member.credential, &member.signature_key)?;
            if self.is_own_retired(&certificate)? {
                leaves.push(member.index.u32());
            }
        }
        Ok(leaves)
    }

    /// Whether a certificate is for this person under an identity key that is not theirs any more. A
    /// device knows its own identity key for certain, so any other key under its own user id is one the
    /// person replaced (or somebody else's claim to be them). The one exception is the key
    /// staged here: those devices are already on the identity this one is about to take, and removing
    /// them would be wrong, so until the commit they are refused like any unknown key.
    fn is_own_retired(&self, certificate: &DeviceCertificate) -> Result<bool> {
        let Some(own) = self.device().filter(|own| own.user_id == certificate.user_id) else {
            return Ok(false);
        };
        if own.user_identity_key == certificate.user_identity_key {
            return Ok(false);
        }
        Ok(self
            .staged_identity()?
            .is_none_or(|staged| staged.user_identity_key != certificate.user_identity_key))
    }

    fn is_own_user(&self, user_id: &str) -> bool {
        self.device().is_some_and(|own| own.user_id == user_id)
    }

    /// Pins this person's own identity key, which they trust from the start.
    fn pin_own(&self, user_id: &str, identity_key: &[u8]) -> Result<()> {
        self.store.replace_identity(user_id, identity_key, now_unix())?;
        self.store.mark_verified(user_id, identity_key)
    }

    /// Puts the pin for this device's own user back to its own key, should it be anything else: a
    /// commit of a staged identity that was cut short, or a store from when another could be accepted.
    fn restore_own_pin(&self) -> Result<()> {
        let Some(own) = self.device() else { return Ok(()) };
        let pinned = self.store.pinned_identity(&own.user_id)?;
        if pinned.is_some_and(|pin| pin.identity_key == own.user_identity_key) {
            return Ok(());
        }
        self.pin_own(&own.user_id, &own.user_identity_key)
    }

    /// Checks one existing member of a group this device is joining: as any member, except that this
    /// person's own devices from before they replaced their identity are let pass. They stay in a
    /// channel's group until somebody commits their removal, and in a quiet channel that has to be this
    /// device, which must be able to join first; the caller removes them
    /// ([`Session::retired_members`]) before it sends anything. Nothing *from* such a leaf, and no
    /// commit adding one, is ever accepted.
    fn validate_existing(&self, credential: &Credential, signature_key: &[u8]) -> Result<()> {
        if self.is_own_retired(&certificate_of(credential, signature_key)?)? {
            return Ok(());
        }
        self.validator().validate(credential, signature_key).map(drop)
    }

    /// Forgets the staged identity and its key. Does nothing when there is none.
    pub fn discard_staged_identity(&self) -> Result<()> {
        // The rows go first: a crash after them leaves a key pair nothing points to, while the reverse
        // leaves rows pointing to a key that is gone.
        let key = self.store.get_meta(META_STAGED_DEVICE_KEY)?;
        self.store
            .swap_meta(&[], &[META_STAGED_DEVICE_KEY, META_STAGED_CERTIFICATE])?;
        if let Some(key) = key {
            SignatureKeyPair::delete(self.provider.storage(), &key, CIPHERSUITE.signature_algorithm())
                .map_err(mls)?;
        }
        Ok(())
    }

    /// Every identity key this device has pinned, for the person's vault: trust decisions made on
    /// one device follow them to the next.
    pub fn export_pins(&self) -> Result<Vec<VaultPin>> {
        Ok(self
            .store
            .pinned_identities()?
            .into_iter()
            .map(|p: PinnedIdentity| VaultPin {
                user_id: p.user_id,
                identity_key: p.identity_key,
                verified: p.verified,
            })
            .collect())
    }

    /// Takes pins from the vault. Only users this device has not met are added: a pin made here is
    /// never overwritten by one that came from somewhere else, so a vault can add trust but cannot
    /// swap a key this device already holds. A pin for this device's own user is passed over.
    pub fn import_pins(&self, pins: &[VaultPin]) -> Result<()> {
        let now = now_unix();
        for pin in pins {
            if self.is_own_user(&pin.user_id) || self.store.pinned_identity(&pin.user_id)?.is_some() {
                continue;
            }
            self.store.replace_identity(&pin.user_id, &pin.identity_key, now)?;
            if pin.verified {
                self.store.mark_verified(&pin.user_id, &pin.identity_key)?;
            }
        }
        Ok(())
    }

    /// The user looked at the new safety number and accepts `user_id`'s changed identity key. Every
    /// message held because it came under that key ([`Session::receive_message`]) moves into the
    /// message cache; ones held under any other key stay held. Returns how many were released. The person's
    /// other devices are compared with from the start again: what they offered under this key was passed over.
    ///
    /// It also clears the record of the groups this device left because of that key
    /// ([`Session::pending_identity_changes`]), so the caller reads `left_group_ids` first and joins
    /// those groups again afterwards. In this order — pin, held messages, left groups — a failure
    /// part way leaves something still pending, and accepting again finishes the job.
    ///
    /// For this device's own user, any key but its own is refused ([`CryptoError::Verification`]): it
    /// is one they replaced, perhaps because a device was stolen.
    pub fn accept_changed_identity(&self, user_id: &str, identity_key: &[u8]) -> Result<usize> {
        match self.device().filter(|own| own.user_id == user_id) {
            Some(own) if own.user_identity_key != identity_key => {
                return Err(CryptoError::Verification(
                    "another identity key cannot be accepted for this device's own user".into(),
                ));
            }
            Some(_) => {}
            None => self.store.replace_identity(user_id, identity_key, now_unix())?,
        }
        let released = self.store.release_held_messages(user_id, identity_key)?;
        self.store.clear_left_groups(user_id, identity_key)?;
        Ok(released)
    }

    /// Every changed identity key waiting for the user's decision: for each user and key they
    /// presented, the key pinned now, how many of their messages are held and in which groups, and
    /// which groups this device left because of it. Read from the encrypted store, so it is
    /// complete after a restart. An entry goes when the key is accepted
    /// ([`Session::accept_changed_identity`]); its groups' part also when a group is joined again,
    /// deleted ([`Session::delete_group`]) or created. This device's own user is never listed:
    /// another key for them is not theirs to accept.
    pub fn pending_identity_changes(&self) -> Result<Vec<PendingIdentityChange>> {
        let mut changes = self.store.pending_identity_changes()?;
        changes.retain(|change| !self.is_own_user(&change.user_id));
        Ok(changes)
    }

    fn install_identity(&mut self, identity: UserIdentity, user_id: &str, device_id: &str) -> Result<DeviceIdentity> {
        if self.device.is_some() {
            return Err(CryptoError::Store("this store already holds a device identity".into()));
        }

        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(mls)?;
        let certificate = identity.certify_device(user_id, device_id, signer.public(), now_unix())?;
        signer.store(self.provider.storage()).map_err(mls)?;
        self.persist_identity(&identity, &certificate, signer.public())
    }

    /// Writes an identity and certificate for a device key already in MLS storage, then loads it.
    fn persist_identity(
        &mut self,
        identity: &UserIdentity,
        certificate: &DeviceCertificate,
        signature_public: &[u8],
    ) -> Result<DeviceIdentity> {
        let user_id = certificate.user_id.as_str();
        self.store.put_meta(META_USER_ID, user_id.as_bytes())?;
        self.store.put_meta(META_DEVICE_ID, certificate.device_id.as_bytes())?;
        self.store.put_meta(META_DEVICE_KEY, signature_public)?;
        self.store.put_meta(META_CERTIFICATE, &certificate.to_bytes()?)?;

        self.pin_own(user_id, &identity.public_key())?;

        self.device = self.load_device()?;
        Ok(self.require_device()?.identity.clone())
    }

    // ── Session binding ──────────────────────────────────────────────────────────────────────

    /// Signs the server's session-binding challenge with this device's key, proving the session
    /// runs here. The server checks it against the device key in the certificate it stored.
    pub fn sign_session_challenge(&self, nonce: &[u8]) -> Result<Vec<u8>> {
        let device = self.require_device()?;
        let mut payload = SESSION_BINDING_CONTEXT.to_vec();
        payload.extend_from_slice(nonce);
        device.signer.sign(&payload).map_err(mls)
    }

    /// Signs the server's sign-in challenge with this device's key. There is no password: holding
    /// a device key the account's identity key has certified *is* the credential. The server's own
    /// identity key is signed along with its nonce, so a challenge relayed from another server
    /// produces a signature that server cannot use.
    pub fn sign_auth_challenge(&self, server_key: &[u8], nonce: &[u8]) -> Result<Vec<u8>> {
        sign_auth(self.require_device()?, server_key, nonce)
    }

    /// Signs a message attestation: the device's statement that it wrote this message, which a
    /// recipient can later reveal to moderators when reporting it. `canonical` is the message's
    /// canonical encoding (channel, client message id, time, type, body); the context string is
    /// added here so the signature is good for nothing else.
    pub fn sign_message_attestation(&self, canonical: &[u8]) -> Result<Vec<u8>> {
        self.sign_attestation(MESSAGE_ATTESTATION_CONTEXT, canonical)
    }

    /// [`Self::sign_message_attestation`] for a message that carries files, whose canonical encoding
    /// also binds each file's id and ciphertext hash — so a reporter cannot pair the author's words
    /// with somebody else's file.
    pub fn sign_message_attestation_v2(&self, canonical: &[u8]) -> Result<Vec<u8>> {
        self.sign_attestation(MESSAGE_ATTESTATION_V2_CONTEXT, canonical)
    }

    fn sign_attestation(&self, context: &[u8], canonical: &[u8]) -> Result<Vec<u8>> {
        let device = self.require_device()?;
        let mut payload = context.to_vec();
        payload.extend_from_slice(canonical);
        device.signer.sign(&payload).map_err(mls)
    }

    /// The certificate of the device that sent each of `messages`, from the same group or not: the one MLS proved
    /// as the message was decrypted, or that another of the person's devices handed over with it. A message from
    /// before certificates were kept gets that of the same device in the group now, if it is there under one
    /// key only. `None` when it is not known.
    pub fn sender_certificates(&self, messages: &[CachedMessage]) -> Result<Vec<Option<Vec<u8>>>> {
        let mut groups: HashMap<&[u8], Vec<DeviceCertificate>> = HashMap::new();
        messages
            .iter()
            .map(|message| {
                let origin = self.store.origin(&message.group_id, &message.message_id)?;
                if let Some(certificate) = origin.and_then(|origin| origin.certificate) {
                    return Ok(Some(certificate));
                }
                let members = match groups.entry(&message.group_id) {
                    Entry::Occupied(known) => known.into_mut(),
                    Entry::Vacant(unknown) => unknown.insert(self.member_certificates(&message.group_id)),
                };
                let mut theirs = members
                    .iter()
                    .filter(|m| m.user_id == message.sender_user_id && m.device_id == message.sender_device_id);
                match (theirs.next(), theirs.next()) {
                    (Some(only), None) => Ok(Some(only.to_bytes()?)),
                    _ => Ok(None),
                }
            })
            .collect()
    }

    /// The certificates of a group's members; none for a group this device is not in.
    fn member_certificates(&self, group_id: &[u8]) -> Vec<DeviceCertificate> {
        self.load_group(group_id).map_or_else(
            |_| Vec::new(),
            |group| {
                group
                    .members()
                    .filter_map(|m| certificate_of(&m.credential, &m.signature_key).ok())
                    .collect()
            },
        )
    }

    fn load_device(&self) -> Result<Option<Device>> {
        self.load_device_from(META_CERTIFICATE, META_DEVICE_KEY)
    }

    fn load_staged(&self) -> Result<Option<Device>> {
        match self.load_device_from(META_STAGED_CERTIFICATE, META_STAGED_DEVICE_KEY) {
            // Rows whose key pair is gone are a discard cut short: nothing usable is staged, and staging
            // again overwrites them.
            Err(CryptoError::NotFound(_)) => Ok(None),
            loaded => loaded,
        }
    }

    fn require_staged(&self) -> Result<Device> {
        self.load_staged()?
            .ok_or_else(|| CryptoError::NotFound("no identity is staged on this device".into()))
    }

    fn load_device_from(&self, certificate_key: &str, device_key: &str) -> Result<Option<Device>> {
        let Some(certificate_bytes) = self.store.get_meta(certificate_key)? else {
            return Ok(None);
        };
        let certificate = DeviceCertificate::from_bytes(&certificate_bytes)?;
        let public = self
            .store
            .get_meta(device_key)?
            .ok_or_else(|| CryptoError::NotFound("device signature key".into()))?;
        let signer = SignatureKeyPair::read(self.provider.storage(), &public, CIPHERSUITE.signature_algorithm())
            .ok_or_else(|| CryptoError::NotFound("device signature key pair".into()))?;

        let credential = CredentialWithKey {
            credential: BasicCredential::new(certificate_bytes.to_vec()).into(),
            signature_key: signer.public().into(),
        };
        Ok(Some(Device {
            identity: DeviceIdentity {
                user_id: certificate.user_id.clone(),
                device_id: certificate.device_id.clone(),
                user_identity_key: certificate.user_identity_key.clone(),
                device_signature_key: certificate.device_signature_key.clone(),
                certificate: certificate_bytes.to_vec(),
            },
            signer,
            credential,
        }))
    }

    fn require_device(&self) -> Result<&Device> {
        self.device
            .as_ref()
            .ok_or_else(|| CryptoError::NotFound("this device has no identity yet".into()))
    }

    fn validator(&self) -> PinnedIdentityValidator<'_> {
        PinnedIdentityValidator {
            store: &self.store,
            now_unix: now_unix(),
        }
    }

    // ── Key packages ─────────────────────────────────────────────────────────────────────────

    /// `count` one-time key packages for the server to hand out, so others can add this device to
    /// groups while it is offline. Pass `last_resort` for the single reusable one the server falls
    /// back to when the one-time ones run out.
    pub fn generate_key_packages(&self, count: usize, last_resort: bool) -> Result<Vec<Vec<u8>>> {
        let device = self.require_device()?;
        (0..count)
            .map(|_| {
                let mut builder = KeyPackage::builder();
                if last_resort {
                    builder = builder.mark_as_last_resort();
                }
                let bundle = builder
                    .build(CIPHERSUITE, &self.provider, &device.signer, device.credential.clone())
                    .map_err(mls)?;
                // Wrapped as an MLSMessage (wire format key_package), the form RFC 9420 transports
                // them in and the one the delivery service checks for.
                MlsMessageOut::from(bundle.key_package().clone())
                    .to_bytes()
                    .map_err(mls)
            })
            .collect()
    }

    // ── Groups ───────────────────────────────────────────────────────────────────────────────

    /// Starts a group with this device as its only member. Raindrop uses one group per channel, and
    /// `group_id` is the channel's id.
    pub fn create_group(&self, group_id: &[u8]) -> Result<()> {
        let device = self.require_device()?;
        MlsGroup::builder()
            .with_group_id(GroupId::from_slice(group_id))
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .padding_size(PADDING)
            .max_past_epochs(MAX_PAST_EPOCHS)
            .with_wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .build(&self.provider, &device.signer, device.credential.clone())
            .map_err(mls)?;
        self.store.sync_accept(group_id)?;
        self.store.forget_left_group(group_id)
    }

    pub fn has_group(&self, group_id: &[u8]) -> Result<bool> {
        Ok(self.load_group(group_id).is_ok())
    }

    pub fn epoch(&self, group_id: &[u8]) -> Result<u64> {
        Ok(self.load_group(group_id)?.epoch().as_u64())
    }

    /// Every device in the group, with who it belongs to.
    pub fn members(&self, group_id: &[u8]) -> Result<Vec<GroupMember>> {
        let group = self.load_group(group_id)?;
        group
            .members()
            .map(|m| member_of(&m.credential, &m.signature_key, m.index.u32()))
            .collect()
    }

    /// The signed group state a device needs to join by itself (an external commit). Upload it
    /// after every commit this device merges.
    pub fn group_info(&self, group_id: &[u8]) -> Result<Vec<u8>> {
        let device = self.require_device()?;
        let group = self.load_group(group_id)?;
        group
            .export_group_info(self.provider.crypto(), &device.signer, true)
            .map_err(mls)?
            .to_bytes()
            .map_err(mls)
    }

    /// Adds devices using the key packages the server handed out for them. Every key package's
    /// certificate is checked (and its user's identity key pinned) before anything is committed.
    pub fn add_members(&self, group_id: &[u8], key_packages: &[Vec<u8>]) -> Result<PendingCommit> {
        let device = self.require_device()?;
        let validator = self.validator();

        let key_packages = key_packages
            .iter()
            .map(|bytes| {
                let MlsMessageBodyIn::KeyPackage(key_package) = MlsMessageIn::tls_deserialize_exact(bytes)
                    .map_err(|e| CryptoError::Malformed(format!("key package: {e}")))?
                    .extract()
                else {
                    return Err(CryptoError::Malformed("not a key package message".into()));
                };
                let key_package = key_package
                    .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                    .map_err(|e| CryptoError::Verification(format!("key package: {e:?}")))?;
                let leaf = key_package.leaf_node();
                validator.validate(leaf.credential(), leaf.signature_key().as_slice())?;
                Ok(key_package)
            })
            .collect::<Result<Vec<_>>>()?;

        let mut group = self.load_group(group_id)?;
        // Only proposals this device makes here go into the commit, never a stored one.
        group.clear_pending_proposals(self.provider.storage()).map_err(mls)?;
        let (commit, welcome, _) = group
            .add_members(&self.provider, &device.signer, &key_packages)
            .map_err(mls)?;
        let commit = commit.to_bytes().map_err(mls)?;
        self.remember_pending_commit(group_id, &commit)?;
        Ok(PendingCommit {
            commit,
            welcome: Some(welcome.to_bytes().map_err(mls)?),
            epoch_after: group.epoch().as_u64() + 1,
        })
    }

    /// Removes devices, by leaf index, from the group; their keys stop working at the next epoch.
    pub fn remove_members(&self, group_id: &[u8], leaf_indices: &[u32]) -> Result<PendingCommit> {
        let device = self.require_device()?;
        let mut group = self.load_group(group_id)?;
        // Only proposals this device makes here go into the commit, never a stored one.
        group.clear_pending_proposals(self.provider.storage()).map_err(mls)?;
        let leaves: Vec<_> = leaf_indices.iter().map(|i| LeafNodeIndex::new(*i)).collect();
        let (commit, welcome, _) = group
            .remove_members(&self.provider, &device.signer, &leaves)
            .map_err(mls)?;
        let commit = commit.to_bytes().map_err(mls)?;
        self.remember_pending_commit(group_id, &commit)?;
        Ok(PendingCommit {
            commit,
            welcome: welcome.map(|w| w.to_bytes()).transpose().map_err(mls)?,
            epoch_after: group.epoch().as_u64() + 1,
        })
    }

    /// Rotates this device's keys in the group, moving everyone to a new epoch. Raindrop uses this
    /// to rekey calls when somebody leaves, and periodically.
    pub fn self_update(&self, group_id: &[u8]) -> Result<PendingCommit> {
        let device = self.require_device()?;
        let mut group = self.load_group(group_id)?;
        // Only proposals this device makes here go into the commit, never a stored one.
        group.clear_pending_proposals(self.provider.storage()).map_err(mls)?;
        let bundle = group
            .self_update(&self.provider, &device.signer, LeafNodeParameters::default())
            .map_err(mls)?;
        let commit = bundle.commit().to_bytes().map_err(mls)?;
        self.remember_pending_commit(group_id, &commit)?;
        Ok(PendingCommit {
            commit,
            welcome: None,
            epoch_after: group.epoch().as_u64() + 1,
        })
    }

    /// Joins a group by itself from its published [`Session::group_info`], without anybody online
    /// to add it. The server only accepts this from a device allowed in the channel.
    ///
    /// `expected_group_id` is the group the caller means to join (the channel's id); a group info
    /// for any other group is refused ([`CryptoError::Verification`]), and so is joining a group
    /// this device already holds, which the join would otherwise overwrite
    /// ([`CryptoError::Store`]). Every existing member's certificate is checked; OpenMLS stores
    /// and merges the group as it builds the commit, so a member that fails the check gets the
    /// group deleted again before the error returns, and nothing unvalidated stays in storage.
    ///
    /// The returned `epoch_after` is the epoch this device is already at: the group is merged here,
    /// so the caller's [`Session::merge_pending_commit`] after the server accepts the commit is a
    /// no-op that returns the same epoch. If the server refuses the commit, [`Session::reset_group`] (which keeps the cached messages, so the
    /// next attempt can start from the same history).
    pub fn join_by_external_commit(
        &self,
        expected_group_id: &[u8],
        group_info: &[u8],
    ) -> Result<(Vec<u8>, PendingCommit)> {
        let device = self.require_device()?;
        let MlsMessageBodyIn::GroupInfo(group_info) = MlsMessageIn::tls_deserialize_exact(group_info)
            .map_err(|e| CryptoError::Malformed(format!("group info: {e}")))?
            .extract()
        else {
            return Err(CryptoError::Malformed("not a group info message".into()));
        };

        if group_info.group_id().as_slice() != expected_group_id {
            return Err(CryptoError::Verification(format!(
                "group info is for group {}, not {}",
                hex(group_info.group_id().as_slice()),
                hex(expected_group_id)
            )));
        }
        if self.has_group(expected_group_id)? {
            return Err(CryptoError::Store(format!("group {} is already held by this device", hex(expected_group_id))));
        }

        let join_config = join_config();
        let (mut group, bundle) = MlsGroup::external_commit_builder()
            .with_config(join_config)
            .build_group(&self.provider, group_info, device.credential.clone())
            .map_err(mls)?
            .load_psks(self.provider.storage())
            .map_err(mls)?
            .build(self.provider.rand(), self.provider.crypto(), &device.signer, |_| true)
            .map_err(mls)?
            .finalize(&self.provider)
            .map_err(mls)?;

        let own = group.own_leaf_index();
        let checked = group
            .members()
            .filter(|m| m.index != own)
            .try_for_each(|member| self.validate_existing(&member.credential, &member.signature_key))
            .and_then(|()| bundle.commit().to_bytes().map_err(mls));
        let commit = match checked {
            Ok(commit) => commit,
            Err(refusal) => {
                // `finalize` already stored the group, at the new epoch, on a ratchet tree the
                // server supplied. Do not leave it behind.
                group.delete(self.provider.storage()).map_err(mls)?;
                self.note_left_group(expected_group_id, &refusal)?;
                return Err(refusal);
            }
        };

        let group_id = group.group_id().as_slice().to_vec();
        self.store.forget_left_group(&group_id)?;
        Ok((
            group_id,
            PendingCommit {
                commit,
                welcome: None,
                // `finalize` has merged the commit, so this is already the epoch after it.
                epoch_after: group.epoch().as_u64(),
            },
        ))
    }

    /// Joins a group this device was added to. Returns the group's id.
    pub fn join_from_welcome(&self, welcome: &[u8]) -> Result<Vec<u8>> {
        let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::tls_deserialize_exact(welcome)
            .map_err(|e| CryptoError::Malformed(format!("welcome: {e}")))?
            .extract()
        else {
            return Err(CryptoError::Malformed("not a welcome message".into()));
        };

        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config(), welcome, None).map_err(mls)?;

        for member in staged.members() {
            if let Err(refusal) = self.validate_existing(&member.credential, &member.signature_key) {
                self.note_left_group(staged.group_context().group_id().as_slice(), &refusal)?;
                return Err(refusal);
            }
        }

        let group = staged.into_group(&self.provider).map_err(mls)?;
        let group_id = group.group_id().as_slice().to_vec();
        self.store.sync_accept(&group_id)?;
        self.store.forget_left_group(&group_id)?;
        Ok(group_id)
    }

    /// The server accepted this device's commit: move to the new epoch.
    pub fn merge_pending_commit(&self, group_id: &[u8]) -> Result<u64> {
        let mut group = self.load_group(group_id)?;
        group.merge_pending_commit(&self.provider).map_err(mls)?;
        self.forget_pending_commit(group_id)?;
        // After an external join too, and only once the server let this device in.
        self.store.sync_accept(group_id)?;
        Ok(group.epoch().as_u64())
    }

    /// The server accepted another commit for this epoch instead: forget this device's.
    pub fn discard_pending_commit(&self, group_id: &[u8]) -> Result<()> {
        let mut group = self.load_group(group_id)?;
        group.clear_pending_commit(self.provider.storage()).map_err(mls)?;
        self.forget_pending_commit(group_id)
    }

    /// Drops this device's MLS state for a group (and its pending commit) but **keeps the cached and
    /// held messages**, which are the only copy of their plaintext: MLS deleted the keys that
    /// decrypted them, so ciphertext fetched again cannot be read. Use it whenever the device is
    /// going to rejoin the group ([`Session::join_by_external_commit`], [`Session::join_from_welcome`]):
    /// after [`CryptoError::ResyncRequired`], a refused or failed join, or a commit the server
    /// refused. Does nothing if the group is not held.
    pub fn reset_group(&self, group_id: &[u8]) -> Result<()> {
        if let Ok(mut group) = self.load_group(group_id) {
            group.delete(self.provider.storage()).map_err(mls)?;
        }
        self.forget_pending_commit(group_id)
    }

    /// Forgets a group entirely (the channel was deleted, or this device left it), including its
    /// cached and held messages. For a group that is going to be rejoined, use
    /// [`Session::reset_group`], which keeps them.
    pub fn delete_group(&self, group_id: &[u8]) -> Result<()> {
        self.reset_group(group_id)?;
        self.store.delete_group_messages(group_id)
    }

    /// If `refusal` is a changed identity, records that it is why this device is out of `group_id`,
    /// so the client can list the group as waiting for the user's decision, also after a restart.
    /// Any other refusal is not something the user could reverse, so nothing is recorded, and nor is
    /// another key for this device's own user, which they cannot accept.
    fn note_left_group(&self, group_id: &[u8], refusal: &CryptoError) -> Result<()> {
        if let CryptoError::IdentityChanged {
            user_id, presented_key, ..
        } = refusal
            && !self.is_own_user(user_id)
        {
            self.store
                .record_left_group(group_id, user_id, presented_key, now_unix())?;
        }
        Ok(())
    }

    /// Remembers which commit bytes this device's pending commit for the group is, replacing any
    /// earlier one (OpenMLS holds one pending commit per group, and creating one replaces it).
    fn remember_pending_commit(&self, group_id: &[u8], commit: &[u8]) -> Result<()> {
        self.store
            .put_meta(&pending_commit_key(group_id), Sha256::digest(commit).as_slice())
    }

    fn forget_pending_commit(&self, group_id: &[u8]) -> Result<()> {
        self.store.delete_meta(&pending_commit_key(group_id))
    }

    /// Whether `message` is, byte for byte, the commit this device's pending commit was sent as.
    fn is_pending_commit(&self, group_id: &[u8], message: &[u8]) -> Result<bool> {
        Ok(match self.store.get_meta(&pending_commit_key(group_id))? {
            Some(expected) => subtle_eq(&expected, Sha256::digest(message).as_slice()),
            None => false,
        })
    }

    // ── Messages ─────────────────────────────────────────────────────────────────────────────

    /// Encrypts an application payload for everyone in the group.
    pub fn encrypt(&self, group_id: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        let device = self.require_device()?;
        let mut group = self.load_group(group_id)?;
        group
            .create_message(&self.provider, &device.signer, payload)
            .map_err(mls)?
            .to_bytes()
            .map_err(mls)
    }

    /// Processes one message from the group's delivery stream: a commit, a proposal, or somebody's
    /// application message. Commits are checked (every device they add must carry a valid
    /// certificate for a correctly pinned identity) and merged before this returns.
    ///
    /// A commit that fails those checks deletes the group before the error returns: MLS has already
    /// spent the key it was decrypted with, so the group could never move past it. Rejoin by
    /// external commit once the cause (most often a changed identity to accept) is dealt with.
    ///
    /// An application message from a sender whose identity key changed is
    /// [`CryptoError::IdentityChanged`], and its plaintext is lost; [`Session::receive_message`],
    /// which knows the message's id, holds it instead.
    pub fn process(&self, message: &[u8]) -> Result<(Vec<u8>, Incoming)> {
        self.process_or_withhold(message)?
            .map(|processed| (processed.group_id, processed.incoming))
            .map_err(|withheld| withheld.error)
    }

    /// [`Session::process`], except that an application message refused for its sender's changed
    /// identity comes back decrypted, as [`Withheld`], rather than dropped.
    fn process_or_withhold(&self, message: &[u8]) -> Result<std::result::Result<Processed, Withheld>> {
        let protocol_message: ProtocolMessage = match MlsMessageIn::tls_deserialize_exact(message)
            .map_err(|e| CryptoError::Malformed(format!("mls message: {e}")))?
            .extract()
        {
            MlsMessageBodyIn::PrivateMessage(m) => m.into(),
            MlsMessageBodyIn::PublicMessage(m) => m.into(),
            _ => return Err(CryptoError::Malformed("not a group message".into())),
        };

        let group_id = protocol_message.group_id().as_slice().to_vec();
        // Readable without decrypting: whether this is a commit, a proposal or application data.
        let is_commit = protocol_message.content_type() == ContentType::Commit;
        let mut group = self.load_group(&group_id)?;
        let processed = group.process_message(&self.provider, protocol_message).map_err(mls)?;
        let epoch = processed.epoch().as_u64();
        let validator = self.validator();

        // Application messages come from a member whose leaf is in the current tree; the leaf's
        // signature key is what the certificate must be about.
        let sender_leaf = match processed.sender() {
            Sender::Member(index) => Some(*index),
            _ => None,
        };
        let credential = processed.credential().clone();
        let mut sender_certificate = None;

        let incoming = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(application) => {
                let index = sender_leaf
                    .ok_or_else(|| CryptoError::Verification("application message from a non-member".into()))?;
                let leaf = group
                    .members()
                    .find(|m| m.index == index)
                    .ok_or_else(|| CryptoError::Verification("sender is not in the group".into()))?;
                let certificate = match validator.validate(&credential, &leaf.signature_key) {
                    Ok(certificate) => certificate,
                    // MLS has spent this message's key already. Keep the plaintext aside for the
                    // user's decision instead of losing it; `validate` checked the certificate
                    // itself before the pin refused it, so reading it again cannot fail.
                    Err(error @ CryptoError::IdentityChanged { .. }) => {
                        let certificate = certificate_of(&credential, &leaf.signature_key)?;
                        // Nothing to decide about one's own other key, so nothing to keep.
                        if self.is_own_user(&certificate.user_id) {
                            return Err(CryptoError::Verification(
                                "the sender claims this device's own user under another identity key".into(),
                            ));
                        }
                        return Ok(Err(Withheld {
                            group_id,
                            sender: certificate,
                            epoch,
                            payload: application.into_bytes(),
                            error,
                        }));
                    }
                    Err(error) => return Err(error),
                };
                let sender = GroupMember {
                    leaf_index: index.u32(),
                    user_id: certificate.user_id.clone(),
                    device_id: certificate.device_id.clone(),
                };
                sender_certificate = Some(certificate);
                Incoming::Application {
                    sender,
                    epoch,
                    payload: application.into_bytes(),
                }
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let checked = (|| -> Result<Vec<GroupMember>> {
                    let mut added = Vec::new();
                    for add in staged.add_proposals() {
                        let leaf = add.add_proposal().key_package().leaf_node();
                        let certificate = validator.validate(leaf.credential(), leaf.signature_key().as_slice())?;
                        added.push(GroupMember {
                            leaf_index: u32::MAX,
                            user_id: certificate.user_id,
                            device_id: certificate.device_id,
                        });
                    }
                    for update in staged.update_proposals() {
                        let leaf = update.update_proposal().leaf_node();
                        validator.validate(leaf.credential(), leaf.signature_key().as_slice())?;
                    }
                    // The committer's own new leaf — which, for an external commit, is the device
                    // that just joined.
                    if let Some(leaf) = staged.update_path_leaf_node() {
                        validator.validate(leaf.credential(), leaf.signature_key().as_slice())?;
                    }
                    Ok(added)
                })();
                let added = match checked {
                    Ok(added) => added,
                    Err(refusal) => {
                        // Refusing a commit is leaving the group. MLS spent the key that decrypted
                        // it, so it cannot be processed again, and every later commit builds on it:
                        // the group would be stuck at this epoch for good. Drop it (but not its
                        // cached messages, the only copy of their plaintext); rejoining by external
                        // commit checks every member again.
                        self.reset_group(&group_id)?;
                        self.note_left_group(&group_id, &refusal)?;
                        return Err(refusal);
                    }
                };

                let removed = staged
                    .remove_proposals()
                    .filter_map(|remove| {
                        let index = remove.remove_proposal().removed();
                        group.member(index).and_then(|credential| {
                            let leaf = group.members().find(|m| m.index == index)?;
                            member_of(credential, &leaf.signature_key, index.u32()).ok()
                        })
                    })
                    .collect();

                let removed_self = staged.self_removed();
                group.merge_staged_commit(&self.provider, *staged).map_err(mls)?;
                // Another commit took the epoch, so this device's pending one (if any) is gone.
                self.forget_pending_commit(&group_id)?;
                Incoming::Commit {
                    epoch: group.epoch().as_u64(),
                    added,
                    removed,
                    removed_self,
                }
            }
            // Our own commit, fanned back out by the server: it was accepted, so apply it.
            ProcessedMessageContent::OwnPendingCommit => {
                group.merge_pending_commit(&self.provider).map_err(mls)?;
                self.forget_pending_commit(&group_id)?;
                Incoming::Commit {
                    epoch: group.epoch().as_u64(),
                    added: Vec::new(),
                    removed: Vec::new(),
                    removed_self: false,
                }
            }
            // Something this device sent, encrypted, so MLS cannot open it (and has no need to).
            // If it is our application message, its plaintext was kept when it was sent
            // (`remember_sent`). If it is a commit, the server accepted it — but "this device sent
            // it" is only what the sender data says, which is not authenticated (any member can
            // forge it), and MLS cannot decrypt the commit to check. So it is applied only when it
            // is byte for byte the pending commit this device made. Anything else is a commit this
            // device does not hold (one it discarded after the server took it, or a forgery): the
            // group cannot follow it, and the caller has to rejoin.
            ProcessedMessageContent::OwnPrivateMessage if is_commit => {
                if group.pending_commit().is_none() || !self.is_pending_commit(&group_id, message)? {
                    return Err(CryptoError::ResyncRequired);
                }
                group.merge_pending_commit(&self.provider).map_err(mls)?;
                self.forget_pending_commit(&group_id)?;
                Incoming::Commit {
                    epoch: group.epoch().as_u64(),
                    added: Vec::new(),
                    removed: Vec::new(),
                    removed_self: false,
                }
            }
            ProcessedMessageContent::OwnPrivateMessage => Incoming::OwnMessage { epoch },
            // Raindrop changes a group only by commit. A standalone proposal is never stored: one
            // left in the proposal store would be swept into this device's next commit without its
            // credential ever being validated (an external Add from a non-member, say).
            ProcessedMessageContent::ProposalMessage(_) | ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                return Err(CryptoError::Verification("standalone proposals are not accepted".into()));
            }
        };
        Ok(Ok(Processed {
            group_id,
            incoming,
            sender_certificate,
        }))
    }

    /// Decrypts a channel message and keeps its plaintext in the local cache — the only copy there
    /// will ever be, since the epoch key that decrypted it is soon deleted. A message already in the
    /// cache is returned from there without touching MLS, because MLS would refuse to decrypt it a
    /// second time. One another of the person's devices put there is read here too, once, while its keys
    /// last, if `message` is the ciphertext it was read from there.
    ///
    /// A message that was deleted already (its tombstone came from another of the person's devices first) is
    /// decrypted, so that the sender's keys keep step, and returned, but never stored: it is not in the cache,
    /// the search or what is offered to other devices. Asking again is then a decryption error, since MLS
    /// reads a message once. A server that still lists a deleted message gets an unreadable one, not a
    /// resurrected one.
    ///
    /// A message from a sender whose identity key changed is [`CryptoError::IdentityChanged`], every
    /// time it is asked for, and its plaintext is held (in the same encrypted store) until the user
    /// accepts the new key with [`Session::accept_changed_identity`]; from then on it is in the
    /// cache and returned from there. A message the user never accepts stays held until its group
    /// is deleted. The same goes for one another of the person's devices handed over, once it is read here: that
    /// device may have accepted the key, this one has not.
    ///
    /// Only an application message is taken. Anything else (a commit, a proposal, a welcome) is
    /// [`CryptoError::Verification`], before the cache or MLS is touched: a server could otherwise serve
    /// a commit under a message id, and the group would change (or be deleted) with the caller told
    /// nothing, or only given the cached message. Commits go through [`Session::process`]. `None` is
    /// left for this device's own application message, which MLS cannot decrypt.
    pub fn receive_message(
        &self,
        message_id: &str,
        sent_at_unix_ms: i64,
        message: &[u8],
    ) -> Result<Option<CachedMessage>> {
        let Some((group_id, epoch, ContentType::Application)) = peek_group(message)? else {
            return Err(CryptoError::Verification("not an application message".into()));
        };
        let hash: [u8; 32] = Sha256::digest(message).into();
        if let Some(cached) = self.store.message(&group_id, message_id)? {
            if self.store.is_synced(&group_id, message_id)?
                && let Some(read) = self.read_synced(&cached, epoch, sent_at_unix_ms, message, hash)?
            {
                return Ok(Some(read));
            }
            return Ok(Some(cached));
        }
        // Decrypted once already, and waiting on the user's decision.
        if let Some((user_id, presented_key)) = self.store.held_message_origin(&group_id, message_id)? {
            let pinned_key = self
                .store
                .pinned_identity(&user_id)?
                .map(|pin| pin.identity_key)
                .unwrap_or_default();
            return Err(CryptoError::IdentityChanged {
                user_id,
                pinned_key,
                presented_key,
            });
        }

        let processed = match self.process_or_withhold(message)? {
            Ok(processed) => processed,
            Err(withheld) => {
                let origin = Origin::new(hash, &withheld.sender)?;
                let (held, error) = withheld.into_held(message_id, sent_at_unix_ms);
                self.store.hold_decrypted(&held, &origin)?;
                return Err(error);
            }
        };
        match processed {
            Processed {
                group_id,
                incoming: Incoming::Application { sender, epoch, payload },
                sender_certificate: Some(certificate),
            } => {
                let cached = CachedMessage {
                    group_id,
                    message_id: message_id.to_owned(),
                    sender_user_id: sender.user_id,
                    sender_device_id: sender.device_id,
                    epoch,
                    sent_at_unix_ms,
                    payload,
                };
                self.store
                    .put_decrypted(&cached, &Origin::new(hash, &certificate)?)?;
                Ok(Some(cached))
            }
            _ => Ok(None),
        }
    }

    /// Decrypts a message another of the person's devices already gave this one ([`crate::sync`]), if this
    /// device still can. The sender's keys move on with each message, and OpenMLS follows only so far
    /// ahead, so passing over what is already cached could lose the ones after it. What this device reads
    /// for itself is also worth more than its peer's word, the time too: the copy comes back with `sent_at_unix_ms`,
    /// the time the server gave, not the peer's. `None` leaves the copy as it is.
    ///
    /// The server chooses which ciphertext it serves under an id, so this first makes sure that `message`,
    /// whose SHA-256 is `hash`, is the one the copy is of. MLS is not asked about any other: decrypting spends
    /// the key, and the message it belongs to could not be read under its own id any more.
    ///
    /// A sender whose identity key changed is [`CryptoError::IdentityChanged`], as for a message no device handed
    /// over: the copy is taken away and what MLS read is held. A copy from before this device's pin
    /// ([`Store::refuses_sender`]) is the exception. It is history, so it stays, still marked as the other
    /// device's word, because nothing this device read has taken its place.
    fn read_synced(
        &self,
        cached: &CachedMessage,
        epoch: u64,
        sent_at_unix_ms: i64,
        message: &[u8],
        hash: [u8; 32],
    ) -> Result<Option<CachedMessage>> {
        let known = self.store.origin(&cached.group_id, &cached.message_id)?;
        if known.as_ref().map_or(epoch != cached.epoch, |known| known.hash != hash) {
            return Ok(None);
        }
        let Ok(current) = self.epoch(&cached.group_id) else {
            return Ok(None);
        };
        if epoch > current || epoch + (MAX_PAST_EPOCHS as u64) < current {
            return Ok(None);
        }
        // With no hash to go by, a message from anybody else is not the one the copy is of.
        let is_this_message = |user_id: &str, device_id: &str| {
            known.is_some() || (user_id == cached.sender_user_id && device_id == cached.sender_device_id)
        };
        match self.process_or_withhold(message) {
            Ok(Ok(Processed {
                group_id,
                incoming: Incoming::Application { sender, epoch, payload },
                sender_certificate: Some(certificate),
            })) if is_this_message(&sender.user_id, &sender.device_id) => {
                let read = CachedMessage {
                    group_id,
                    message_id: cached.message_id.clone(),
                    sender_user_id: sender.user_id,
                    sender_device_id: sender.device_id,
                    epoch,
                    sent_at_unix_ms,
                    payload,
                };
                self.store
                    .confirm_synced(&read, &Origin::new(hash, &certificate)?)?;
                Ok(Some(read))
            }
            Ok(Err(withheld)) if is_this_message(&withheld.sender.user_id, &withheld.sender.device_id) => {
                let origin = Origin::new(hash, &withheld.sender)?;
                // The later of the peer's time and the server's: neither alone makes a message look older than the pin.
                let sent_at = cached.sent_at_unix_ms.max(sent_at_unix_ms);
                if !self
                    .store
                    .refuses_sender(self.own_user_id(), &withheld.sender.user_id, Some(&origin), sent_at)?
                {
                    return Ok(None);
                }
                let (held, error) = withheld.into_held(&cached.message_id, sent_at_unix_ms);
                self.store.withhold_synced(&held, &origin)?;
                Err(error)
            }
            _ => Ok(None),
        }
    }

    /// Stores this device's own message, which it cannot decrypt from the server's echo. `message` is the exact
    /// MLS message that was sent: its SHA-256 is kept as the message's origin, with this person's identity key,
    /// so that another ciphertext served under the same id on another device is not taken for it
    /// ([`Session::receive_message`]). The epoch is the one the message says, not the group's now: a commit may
    /// have landed in between. Bytes that are not an application message of `group_id` are
    /// [`CryptoError::Verification`]. Nothing is stored if the message was deleted already: another of the
    /// person's devices may have deleted it and passed that on before this one got here.
    pub fn remember_sent(
        &self,
        group_id: &[u8],
        message_id: &str,
        sent_at_unix_ms: i64,
        message: &[u8],
        payload: &[u8],
    ) -> Result<()> {
        let device = self.require_device()?;
        let Some((sent_group_id, epoch, ContentType::Application)) = peek_group(message)? else {
            return Err(CryptoError::Verification("not an application message".into()));
        };
        if sent_group_id != group_id {
            return Err(CryptoError::Verification("the message is for another group".into()));
        }
        if self.store.is_forgotten(group_id, message_id)? {
            return Ok(());
        }
        let hash: [u8; 32] = Sha256::digest(message).into();
        self.store.put_decrypted(
            &CachedMessage {
                group_id: group_id.to_vec(),
                message_id: message_id.to_owned(),
                sender_user_id: device.identity.user_id.clone(),
                sender_device_id: device.identity.device_id.clone(),
                epoch,
                sent_at_unix_ms,
                payload: payload.to_vec(),
            },
            &Origin::new(hash, &DeviceCertificate::from_bytes(&device.identity.certificate)?)?,
        )
    }

    // ── The person's other devices ───────────────────────────────────────────────────────────

    /// [`Store::sync_offer`], leaving out this person's own pin.
    pub fn sync_offer(&self, after: u64, now_unix_ms: i64) -> Result<SyncOffer> {
        self.store.sync_offer(after, self.own_user_id(), now_unix_ms)
    }

    /// [`Store::sync_received`].
    pub fn sync_received(&self, peer_key: &[u8], store_id: &[u8]) -> Result<u64> {
        self.store.sync_received(peer_key, store_id)
    }

    /// [`Store::sync_apply`], leaving this person's own pin alone.
    pub fn sync_apply(
        &self,
        peer_key: &[u8],
        offer: &[u8],
        records: Option<&[u8]>,
        limits: SyncLimits,
    ) -> Result<SyncApplied> {
        self.store.sync_apply(peer_key, offer, records, self.own_user_id(), limits)
    }

    fn own_user_id(&self) -> Option<&str> {
        self.device().map(|own| own.user_id.as_str())
    }

    /// A secret every member of the group can derive and nobody else can, for the current epoch —
    /// how a voice call gets its media key. `label` separates uses; `context` binds it further.
    pub fn export_secret(&self, group_id: &[u8], label: &str, context: &[u8], length: usize) -> Result<Vec<u8>> {
        self.load_group(group_id)?
            .export_secret(self.provider.crypto(), label, context, length)
            .map_err(mls)
    }

    fn load_group(&self, group_id: &[u8]) -> Result<MlsGroup> {
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(group_id))
            .map_err(mls)?
            .ok_or_else(|| CryptoError::NotFound(format!("group {}", hex(group_id))))
    }
}

/// Whether `signature` is the attestation of a message whose canonical encoding is `canonical`, by the device
/// `certificate` ([`DeviceCertificate::to_bytes`]) is about: what [`Session::sign_message_attestation`] made, or
/// with `with_files` what [`Session::sign_message_attestation_v2`] did. The server checks the same before it takes
/// a report, so a message that fails here could not be reported.
///
/// Says nothing of whether the certificate is the right person's: the caller has it from
/// [`Session::sender_certificates`]. One that does not verify, like a signature of the wrong length, is `false`.
/// Weak keys, under which one signature can fit any message, are refused too.
pub fn verify_message_attestation(certificate: &[u8], canonical: &[u8], signature: &[u8], with_files: bool) -> bool {
    let verify = || -> Option<()> {
        let certificate = DeviceCertificate::from_bytes(certificate).ok()?;
        certificate.verify().ok()?;
        let key = VerifyingKey::from_bytes(certificate.device_signature_key.as_slice().try_into().ok()?).ok()?;
        let mut signed = if with_files {
            MESSAGE_ATTESTATION_V2_CONTEXT.to_vec()
        } else {
            MESSAGE_ATTESTATION_CONTEXT.to_vec()
        };
        signed.extend_from_slice(canonical);
        key.verify_strict(&signed, &Signature::from_slice(signature).ok()?).ok()
    };
    verify().is_some()
}

/// Signs a sign-in challenge as `device`: the context, the server's key length-prefixed, the nonce.
fn sign_auth(device: &Device, server_key: &[u8], nonce: &[u8]) -> Result<Vec<u8>> {
    let length = u16::try_from(server_key.len())
        .map_err(|_| CryptoError::Malformed("server identity key is too long".into()))?;
    let mut payload = AUTH_CONTEXT.to_vec();
    payload.extend_from_slice(&length.to_be_bytes());
    payload.extend_from_slice(server_key);
    payload.extend_from_slice(nonce);
    device.signer.sign(&payload).map_err(mls)
}

/// What [`Session::process_or_withhold`] made of a message: what [`Session::process`] returns and, for an
/// application message, its sender's certificate, checked (`None` for anything else).
struct Processed {
    group_id: Vec<u8>,
    incoming: Incoming,
    sender_certificate: Option<DeviceCertificate>,
}

/// An application message MLS decrypted whose sender failed the identity check: what
/// [`Session::receive_message`] needs to hold it, and the refusal to return.
struct Withheld {
    group_id: Vec<u8>,
    sender: DeviceCertificate,
    epoch: u64,
    payload: Vec<u8>,
    error: CryptoError,
}

impl Withheld {
    /// The message to hold under the server's `message_id`, and the refusal to return.
    fn into_held(self, message_id: &str, sent_at_unix_ms: i64) -> (HeldMessage, CryptoError) {
        let held = HeldMessage {
            message: CachedMessage {
                group_id: self.group_id,
                message_id: message_id.to_owned(),
                sender_user_id: self.sender.user_id,
                sender_device_id: self.sender.device_id,
                epoch: self.epoch,
                sent_at_unix_ms,
                payload: self.payload,
            },
            sender_identity_key: self.sender.user_identity_key,
        };
        (held, self.error)
    }
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .padding_size(PADDING)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

fn member_of(credential: &Credential, signature_key: &[u8], leaf_index: u32) -> Result<GroupMember> {
    let certificate = crate::validation::certificate_of(credential, signature_key)?;
    Ok(GroupMember {
        leaf_index,
        user_id: certificate.user_id,
        device_id: certificate.device_id,
    })
}

/// The group, epoch and kind of content a message is for, read from its cleartext framing without
/// decrypting anything.
fn peek_group(message: &[u8]) -> Result<Option<(Vec<u8>, u64, ContentType)>> {
    let message: ProtocolMessage = match MlsMessageIn::tls_deserialize_exact(message)
        .map_err(|e| CryptoError::Malformed(format!("mls message: {e}")))?
        .extract()
    {
        MlsMessageBodyIn::PrivateMessage(m) => m.into(),
        MlsMessageBodyIn::PublicMessage(m) => m.into(),
        _ => return Ok(None),
    };
    Ok(Some((
        message.group_id().as_slice().to_vec(),
        message.epoch().as_u64(),
        message.content_type(),
    )))
}

/// Compares without an early exit, so timing says nothing about how much of it matched.
fn subtle_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn pending_commit_key(group_id: &[u8]) -> String {
    format!("{META_PENDING_COMMIT_PREFIX}{}", hex(group_id))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root::RootSecret;

    const SERVER_KEY: [u8; 65] = [4; 65];
    const ACCOUNT: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    const PHONE: &str = "d0000000-0000-4000-8000-0000000000d5";
    const LAPTOP: &str = "d0000000-0000-4000-8000-0000000000d6";

    /// A store left by a crash in the old `discard_staged_identity`, which deleted the staged key pair
    /// before its two rows: it must still open, stage afresh, commit, and discard.
    #[test]
    fn a_store_whose_staged_key_is_gone_opens_stages_and_commits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let key = [7u8; 32];
        let root = RootSecret::generate();
        let mut session = Session::open(&path, &key).unwrap();
        session.create_identity(ACCOUNT, PHONE).unwrap();
        let staged = session.stage_identity_from_root_for(&root, &SERVER_KEY, ACCOUNT, LAPTOP).unwrap();

        // The state the crash leaves: the key pair gone, its rows still pointing at it.
        let public = session.store().get_meta(META_STAGED_DEVICE_KEY).unwrap().unwrap();
        SignatureKeyPair::delete(session.provider.storage(), &public, CIPHERSUITE.signature_algorithm()).unwrap();
        drop(session);

        let mut session = Session::open(&path, &key).unwrap();
        assert!(session.device().is_some());
        assert_eq!(session.staged_identity().unwrap(), None);
        assert!(session.commit_staged_identity().is_err());

        let again = session.stage_identity_from_root_for(&root, &SERVER_KEY, ACCOUNT, LAPTOP).unwrap();
        assert_eq!(again.user_identity_key, staged.user_identity_key);
        assert_ne!(again.device_signature_key, staged.device_signature_key);
        assert_eq!(session.staged_identity().unwrap(), Some(again.clone()));
        assert_eq!(session.commit_staged_identity().unwrap(), again);
        assert_eq!(session.device(), Some(&again));
    }

    /// Discard removes the rows before the key pair, so a discarded identity leaves nothing behind
    /// that could block staging.
    #[test]
    fn discard_then_stage_works() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let key = [8u8; 32];
        let root = RootSecret::generate();
        let session = Session::open(&path, &key).unwrap();
        let first = session.stage_identity_from_root_for(&root, &SERVER_KEY, ACCOUNT, PHONE).unwrap();
        session.discard_staged_identity().unwrap();
        assert_eq!(session.staged_identity().unwrap(), None);
        assert!(session.store().get_meta(META_STAGED_DEVICE_KEY).unwrap().is_none());
        assert!(session.store().get_meta(META_STAGED_CERTIFICATE).unwrap().is_none());
        let second = session.stage_identity_from_root_for(&root, &SERVER_KEY, ACCOUNT, PHONE).unwrap();
        assert_eq!(second.user_identity_key, first.user_identity_key);
        assert_eq!(session.staged_identity().unwrap(), Some(second));
    }

    /// What a device sent is written down like what it read: the hash of the exact bytes, and the person's own key.
    #[test]
    fn a_sent_message_has_the_hash_of_what_was_sent_and_the_persons_own_key() {
        let dir = tempfile::tempdir().unwrap();
        let session = {
            let mut session = Session::open(&dir.path().join("store.db"), &[9u8; 32]).unwrap();
            session
                .create_identity_from_root_for(&RootSecret::generate(), &SERVER_KEY, ACCOUNT, PHONE)
                .unwrap();
            session
        };
        let group = [5u8; 16];
        session.create_group(&group).unwrap();
        let sent = session.encrypt(&group, b"hello").unwrap();
        session.remember_sent(&group, "m", 7, &sent, b"hello").unwrap();

        let origin = session.store().origin(&group, "m").unwrap().unwrap();
        assert_eq!(origin.hash.as_slice(), Sha256::digest(&sent).as_slice());
        let own_key = session.device().unwrap().user_identity_key.clone();
        assert_eq!(origin.sender_key.map(|key| key.to_vec()), Some(own_key));
        assert_eq!(session.store().message(&group, "m").unwrap().unwrap().epoch, session.epoch(&group).unwrap());
    }
}
