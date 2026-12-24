//! What Dart can call. A thin layer over [`raindrop_crypto::Session`]: plain data in and out, an
//! error enum Dart can switch on, and a mutex so the one session per server can be shared by the
//! isolate's calls, which flutter_rust_bridge runs on a thread pool.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use flutter_rust_bridge::frb;
use raindrop_crypto::root::RootSecret;
use raindrop_crypto::session::VaultPin;
use raindrop_crypto::search::{self, SearchContent};
use raindrop_crypto::sync::SyncLimits;
use raindrop_crypto::{CryptoError, Incoming, Session};

/// What kind of failure a [`CryptoFailure`] is. Dart shows different things for each: a changed
/// identity is a trust decision for the user, a locked store is a missing key, and everything else
/// is a bug or bad input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoFailureKind {
    /// The local store's key is wrong, or the file is not a Raindrop store.
    StoreLocked,
    /// A user's identity key differs from the one pinned for them; see `user_id`.
    IdentityChanged,
    /// Wrong recovery words or PIN, or a damaged sealed secret.
    BackupLocked,
    Verification,
    NotFound,
    Malformed,
    /// The server delivered a commit claiming to be this device's own that it does not hold: the
    /// local group has fallen off the server's. Delete the group and rejoin it.
    ResyncRequired,
    Other,
}

/// Why a call failed. A struct rather than a data-carrying enum so the generated Dart needs no
/// `freezed` build step.
#[derive(Debug)]
pub struct CryptoFailure {
    pub kind: CryptoFailureKind,
    pub message: String,
    /// For [`CryptoFailureKind::IdentityChanged`]: whose key changed.
    pub user_id: Option<String>,
    /// For [`CryptoFailureKind::IdentityChanged`]: the key this device has pinned for them, if any.
    pub pinned_key: Option<Vec<u8>>,
    /// For [`CryptoFailureKind::IdentityChanged`]: the key they presented, which
    /// `accept_changed_identity` takes to accept the change.
    pub presented_key: Option<Vec<u8>>,
}

impl From<CryptoError> for CryptoFailure {
    fn from(error: CryptoError) -> Self {
        let message = error.to_string();
        let mut failure = Self {
            kind: CryptoFailureKind::Other,
            message,
            user_id: None,
            pinned_key: None,
            presented_key: None,
        };
        failure.kind = match error {
            CryptoError::StoreLocked => CryptoFailureKind::StoreLocked,
            CryptoError::IdentityChanged {
                user_id,
                pinned_key,
                presented_key,
            } => {
                failure.user_id = Some(user_id);
                // An empty pin is "none": a held message whose user has no pin any more.
                failure.pinned_key = Some(pinned_key).filter(|key| !key.is_empty());
                failure.presented_key = Some(presented_key);
                CryptoFailureKind::IdentityChanged
            }
            CryptoError::BackupLocked => CryptoFailureKind::BackupLocked,
            CryptoError::Verification(_) => CryptoFailureKind::Verification,
            CryptoError::NotFound(_) => CryptoFailureKind::NotFound,
            CryptoError::Malformed(_) => CryptoFailureKind::Malformed,
            CryptoError::ResyncRequired => CryptoFailureKind::ResyncRequired,
            CryptoError::Store(_) | CryptoError::Io(_) | CryptoError::Mls(_) => CryptoFailureKind::Other,
        };
        failure
    }
}

impl CryptoFailure {
    fn malformed(message: &str) -> Self {
        Self {
            kind: CryptoFailureKind::Malformed,
            message: message.to_owned(),
            user_id: None,
            pinned_key: None,
            presented_key: None,
        }
    }
}

type Result<T> = std::result::Result<T, CryptoFailure>;

pub struct DeviceIdentity {
    pub user_id: String,
    pub device_id: String,
    pub user_identity_key: Vec<u8>,
    pub device_signature_key: Vec<u8>,
    pub certificate: Vec<u8>,
}

impl From<raindrop_crypto::DeviceIdentity> for DeviceIdentity {
    fn from(d: raindrop_crypto::DeviceIdentity) -> Self {
        Self {
            user_id: d.user_id,
            device_id: d.device_id,
            user_identity_key: d.user_identity_key,
            device_signature_key: d.device_signature_key,
            certificate: d.certificate,
        }
    }
}

pub struct PendingCommit {
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
    pub epoch_after: i64,
}

impl From<raindrop_crypto::PendingCommit> for PendingCommit {
    fn from(p: raindrop_crypto::PendingCommit) -> Self {
        Self {
            commit: p.commit,
            welcome: p.welcome,
            epoch_after: p.epoch_after as i64,
        }
    }
}

pub struct ExternalJoin {
    pub group_id: Vec<u8>,
    pub pending: PendingCommit,
}

pub struct GroupMember {
    pub leaf_index: u32,
    pub user_id: String,
    pub device_id: String,
}

impl From<raindrop_crypto::GroupMember> for GroupMember {
    fn from(m: raindrop_crypto::GroupMember) -> Self {
        Self {
            leaf_index: m.leaf_index,
            user_id: m.user_id,
            device_id: m.device_id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessedKind {
    /// Somebody's message: `sender` and `payload` are set.
    Application,
    /// A commit moved the group to `epoch`: `added`, `removed` and `removed_self` are set.
    Commit,
    /// A proposal, stored until somebody commits it.
    Proposal,
    /// This device's own application message echoed back.
    OwnMessage,
}

/// What a message from the delivery stream turned out to be. Flat, like [`CryptoFailure`], so the
/// generated Dart needs no build step; the Dart facade turns it into a sealed class.
pub struct ProcessedMessage {
    pub kind: ProcessedKind,
    pub group_id: Vec<u8>,
    pub epoch: i64,
    pub sender: Option<GroupMember>,
    pub payload: Option<Vec<u8>>,
    pub added: Vec<GroupMember>,
    pub removed: Vec<GroupMember>,
    pub removed_self: bool,
}

pub struct CachedMessage {
    pub group_id: Vec<u8>,
    pub message_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub epoch: i64,
    pub sent_at_unix_ms: i64,
    pub payload: Vec<u8>,
    /// The sending device's certificate, for [`verify_message_attestation`]; `None` when it is not known.
    pub sender_certificate: Option<Vec<u8>>,
}

impl CachedMessage {
    fn new(m: raindrop_crypto::store::CachedMessage, sender_certificate: Option<Vec<u8>>) -> Self {
        Self {
            group_id: m.group_id,
            message_id: m.message_id,
            sender_user_id: m.sender_user_id,
            sender_device_id: m.sender_device_id,
            epoch: m.epoch as i64,
            sent_at_unix_ms: m.sent_at_unix_ms,
            payload: m.payload,
            sender_certificate,
        }
    }

    /// Each of `messages` with its sender's certificate.
    fn all(session: &Session, messages: Vec<raindrop_crypto::store::CachedMessage>) -> Result<Vec<Self>> {
        let certificates = session.sender_certificates(&messages)?;
        Ok(messages
            .into_iter()
            .zip(certificates)
            .map(|(message, certificate)| Self::new(message, certificate))
            .collect())
    }
}

/// Whether `signature` is the attestation of the message `canonical` encodes, by the device `certificate` is about:
/// a v2 one when the message carries files. What the server checks before it takes a report.
pub fn verify_message_attestation(
    certificate: Vec<u8>,
    canonical: Vec<u8>,
    signature: Vec<u8>,
    with_files: bool,
) -> bool {
    raindrop_crypto::session::verify_message_attestation(&certificate, &canonical, &signature, with_files)
}

/// What the client read in a message waiting to be searchable, from
/// `CryptoSession::search_pending`.
pub struct SearchEntry {
    pub group_id: Vec<u8>,
    pub message_id: String,
    /// What it says; `None` when there is nothing in it to find (a reaction, or one the client cannot read).
    pub text: Option<String>,
    /// The names of the files it carries.
    pub files: String,
    /// Set for an edit: the message that says `text` instead.
    pub edit_of: Option<String>,
}

impl From<SearchEntry> for search::SearchEntry {
    fn from(e: SearchEntry) -> Self {
        Self {
            group_id: e.group_id,
            message_id: e.message_id,
            content: match (e.text, e.edit_of) {
                (None, _) => SearchContent::Nothing,
                (Some(text), None) => SearchContent::Message { text, files: e.files },
                (Some(text), Some(target_message_id)) => SearchContent::Edit {
                    target_message_id,
                    text,
                },
            },
        }
    }
}

pub struct SearchHit {
    pub group_id: Vec<u8>,
    pub message_id: String,
    pub sender_user_id: String,
    pub sent_at_unix_ms: i64,
    /// The part that matched, each matching word between U+0001 and U+0002.
    pub snippet: String,
}

impl From<search::SearchHit> for SearchHit {
    fn from(h: search::SearchHit) -> Self {
        Self {
            group_id: h.group_id,
            message_id: h.message_id,
            sender_user_id: h.sender_user_id,
            sent_at_unix_ms: h.sent_at_unix_ms,
            snippet: h.snippet,
        }
    }
}

pub struct PinnedIdentity {
    pub user_id: String,
    pub identity_key: Vec<u8>,
    pub verified: bool,
    pub first_seen_unix: i64,
}

impl From<raindrop_crypto::store::PinnedIdentity> for PinnedIdentity {
    fn from(p: raindrop_crypto::store::PinnedIdentity) -> Self {
        Self {
            user_id: p.user_id,
            identity_key: p.identity_key,
            verified: p.verified,
            first_seen_unix: p.first_seen_unix,
        }
    }
}

/// A changed identity key waiting for the user's decision: what the confirmation screen needs, and
/// what survives a restart. See `CryptoSession::pending_identity_changes`.
pub struct PendingIdentityChange {
    pub user_id: String,
    /// The key this device has pinned for the user; `None` if it has none.
    pub pinned_key: Option<Vec<u8>>,
    /// The key they presented: pass it to `accept_changed_identity` to accept the change.
    pub presented_key: Vec<u8>,
    /// How many of their messages are held under `presented_key`.
    pub held_messages: u32,
    /// The groups those held messages are in.
    pub held_group_ids: Vec<Vec<u8>>,
    /// The groups this device is out of because of this change, to join again once it is accepted.
    pub left_group_ids: Vec<Vec<u8>>,
}

impl From<raindrop_crypto::store::PendingIdentityChange> for PendingIdentityChange {
    fn from(p: raindrop_crypto::store::PendingIdentityChange) -> Self {
        Self {
            user_id: p.user_id,
            pinned_key: p.pinned_key,
            presented_key: p.presented_key,
            held_messages: u32::try_from(p.held_messages).unwrap_or(u32::MAX),
            held_group_ids: p.held_group_ids,
            left_group_ids: p.left_group_ids,
        }
    }
}

/// What a store has to tell another of the person's devices.
pub struct SyncOffer {
    /// For `sync_want` and `sync_apply` on the other device.
    pub bytes: Vec<u8>,
    pub entries: u32,
    pub more: bool,
}

/// What `sync_apply` changed.
pub struct SyncApplied {
    pub messages: u32,
    pub forgotten: u32,
    /// Pins and profile keys that were not here.
    pub people: u32,
    /// The groups whose messages changed.
    pub group_ids: Vec<Vec<u8>>,
    /// How far into the other store's log this one has now read.
    pub received: i64,
    pub more: bool,
}

/// One device's encryption state on one server. Open one per signed-in server; it is safe to call
/// from several Dart futures at once.
#[frb(opaque)]
pub struct CryptoSession {
    inner: Mutex<Session>,
}

impl CryptoSession {
    /// Opens (creating on first use) the encrypted store at `path` with the 32-byte `key`.
    pub fn open(path: String, key: Vec<u8>) -> Result<CryptoSession> {
        let key: [u8; 32] = key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoFailure::malformed("the store key is 32 bytes"))?;
        let session = Session::open(&PathBuf::from(path), &key)?;
        Ok(Self {
            inner: Mutex::new(session),
        })
    }

    #[frb(ignore)]
    fn session(&self) -> MutexGuard<'_, Session> {
        // A panic while holding the lock leaves nothing half-written that SQLite's own
        // transactions did not already roll back, so carrying on is safe.
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    // ── Identity ──

    pub fn device(&self) -> Option<DeviceIdentity> {
        self.session().device().cloned().map(Into::into)
    }

    pub fn create_identity(&self, user_id: String, device_id: String) -> Result<DeviceIdentity> {
        Ok(self.session().create_identity(&user_id, &device_id)?.into())
    }

    /// This device's identity on the server whose identity key is `server_key`, derived from the
    /// person's root secret. `user_id` in the result is the account to register or sign in to.
    pub fn create_identity_from_root(
        &self,
        root: Vec<u8>,
        server_key: Vec<u8>,
        device_id: String,
    ) -> Result<DeviceIdentity> {
        let root = RootSecret::from_bytes(&root)?;
        Ok(self
            .session()
            .create_identity_from_root(&root, &server_key, &device_id)?
            .into())
    }

    /// As [`CryptoSession::create_identity_from_root`], certified for `user_id` rather than the id
    /// the root derives: an account the server's owner let this identity reclaim keeps its old id.
    pub fn create_identity_from_root_for(
        &self,
        root: Vec<u8>,
        server_key: Vec<u8>,
        user_id: String,
        device_id: String,
    ) -> Result<DeviceIdentity> {
        let root = RootSecret::from_bytes(&root)?;
        Ok(self
            .session()
            .create_identity_from_root_for(&root, &server_key, &user_id, &device_id)?
            .into())
    }

    /// Prepares the identity that is to replace this device's own, beside it. Asking again for the same
    /// account and root returns the one already staged.
    pub fn stage_identity_from_root_for(
        &self,
        root: Vec<u8>,
        server_key: Vec<u8>,
        user_id: String,
        device_id: String,
    ) -> Result<DeviceIdentity> {
        let root = RootSecret::from_bytes(&root)?;
        Ok(self
            .session()
            .stage_identity_from_root_for(&root, &server_key, &user_id, &device_id)?
            .into())
    }

    /// The identity staged on this device, if one is waiting.
    pub fn staged_identity(&self) -> Result<Option<DeviceIdentity>> {
        Ok(self.session().staged_identity()?.map(Into::into))
    }

    /// [`CryptoSession::sign_auth_challenge`], as the staged identity.
    pub fn sign_auth_challenge_staged(&self, server_key: Vec<u8>, nonce: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.session().sign_auth_challenge_staged(&server_key, &nonce)?)
    }

    /// Makes the staged identity this device's own, once the server has accepted it. Keeps the cached
    /// messages and drops every group's state: join each again.
    pub fn commit_staged_identity(&self) -> Result<DeviceIdentity> {
        Ok(self.session().commit_staged_identity()?.into())
    }

    pub fn discard_staged_identity(&self) -> Result<()> {
        Ok(self.session().discard_staged_identity()?)
    }

    /// The leaves in a group that are this person's devices from before they replaced their identity:
    /// remove them right after joining.
    pub fn retired_members(&self, group_id: Vec<u8>) -> Result<Vec<u32>> {
        Ok(self.session().retired_members(&group_id)?)
    }

    /// Signs the server's sign-in challenge (its identity key and nonce) with this device's key.
    pub fn sign_auth_challenge(&self, server_key: Vec<u8>, nonce: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.session().sign_auth_challenge(&server_key, &nonce)?)
    }

    /// Every pinned identity, for the vault. `first_seen_unix` is not carried and comes back 0.
    pub fn export_pins(&self) -> Result<Vec<PinnedIdentity>> {
        Ok(self
            .session()
            .export_pins()?
            .into_iter()
            .map(|p| PinnedIdentity {
                user_id: p.user_id.clone(),
                identity_key: p.identity_key.clone(),
                verified: p.verified,
                first_seen_unix: 0,
            })
            .collect())
    }

    /// Takes pins from the vault; a user this device has already pinned is left as it is.
    pub fn import_pins(&self, pins: Vec<PinnedIdentity>) -> Result<()> {
        let pins: Vec<VaultPin> = pins
            .into_iter()
            .map(|p| VaultPin {
                user_id: p.user_id,
                identity_key: p.identity_key,
                verified: p.verified,
            })
            .collect();
        Ok(self.session().import_pins(&pins)?)
    }

    /// Signs the server's session-binding challenge with this device's key.
    pub fn sign_session_challenge(&self, nonce: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.session().sign_session_challenge(&nonce)?)
    }

    /// Signs a message attestation over `canonical` with this device's key.
    pub fn sign_message_attestation(&self, canonical: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.session().sign_message_attestation(&canonical)?)
    }

    /// Signs the attestation of a message that carries files (context `raindrop/message-attestation/v2`).
    pub fn sign_message_attestation_v2(&self, canonical: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.session().sign_message_attestation_v2(&canonical)?)
    }

    pub fn pinned_identity(&self, user_id: String) -> Result<Option<PinnedIdentity>> {
        Ok(self.session().store().pinned_identity(&user_id)?.map(Into::into))
    }

    /// The user looked at the new safety number and accepts `user_id`'s changed identity key.
    /// Messages held because they came under that key move into the message cache, so
    /// `cached_messages` and `receive_message` return them from now on. The record of the groups
    /// this device left because of that key is cleared too: read `pending_identity_changes` first
    /// to know which to join again.
    pub fn accept_changed_identity(&self, user_id: String, identity_key: Vec<u8>) -> Result<()> {
        self.session().accept_changed_identity(&user_id, &identity_key)?;
        Ok(())
    }

    /// Every changed identity key waiting for the user's decision, from the encrypted store (so
    /// the same after a restart): per user and presented key, the pinned key, the held messages and
    /// the groups left because of it.
    pub fn pending_identity_changes(&self) -> Result<Vec<PendingIdentityChange>> {
        Ok(self
            .session()
            .pending_identity_changes()?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Keeps `key` as `user_id`'s profile key. Call it only with a key from a message MLS proved they
    /// sent. Returns whether it is new, so their profile is worth fetching again.
    pub fn remember_profile_key(&self, user_id: String, key: Vec<u8>) -> Result<bool> {
        Ok(self.session().remember_profile_key(&user_id, &key)?)
    }

    /// `user_id`'s profile key, once a message from them has carried one.
    pub fn profile_key(&self, user_id: String) -> Result<Option<Vec<u8>>> {
        Ok(self.session().store().profile_key(&user_id)?.map(|key| key.to_vec()))
    }

    pub fn mark_verified(&self, user_id: String, identity_key: Vec<u8>) -> Result<()> {
        Ok(self.session().store().mark_verified(&user_id, &identity_key)?)
    }

    // ── Key packages and groups ──

    pub fn generate_key_packages(&self, count: u32, last_resort: bool) -> Result<Vec<Vec<u8>>> {
        Ok(self.session().generate_key_packages(count as usize, last_resort)?)
    }

    pub fn create_group(&self, group_id: Vec<u8>) -> Result<()> {
        Ok(self.session().create_group(&group_id)?)
    }

    pub fn has_group(&self, group_id: Vec<u8>) -> Result<bool> {
        Ok(self.session().has_group(&group_id)?)
    }

    pub fn epoch(&self, group_id: Vec<u8>) -> Result<i64> {
        Ok(self.session().epoch(&group_id)? as i64)
    }

    pub fn members(&self, group_id: Vec<u8>) -> Result<Vec<GroupMember>> {
        Ok(self.session().members(&group_id)?.into_iter().map(Into::into).collect())
    }

    pub fn group_info(&self, group_id: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.session().group_info(&group_id)?)
    }

    pub fn add_members(&self, group_id: Vec<u8>, key_packages: Vec<Vec<u8>>) -> Result<PendingCommit> {
        Ok(self.session().add_members(&group_id, &key_packages)?.into())
    }

    pub fn remove_members(&self, group_id: Vec<u8>, leaf_indices: Vec<u32>) -> Result<PendingCommit> {
        Ok(self.session().remove_members(&group_id, &leaf_indices)?.into())
    }

    pub fn self_update(&self, group_id: Vec<u8>) -> Result<PendingCommit> {
        Ok(self.session().self_update(&group_id)?.into())
    }

    pub fn join_by_external_commit(&self, expected_group_id: Vec<u8>, group_info: Vec<u8>) -> Result<ExternalJoin> {
        let (group_id, pending) = self.session().join_by_external_commit(&expected_group_id, &group_info)?;
        Ok(ExternalJoin {
            group_id,
            pending: pending.into(),
        })
    }

    pub fn join_from_welcome(&self, welcome: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.session().join_from_welcome(&welcome)?)
    }

    pub fn merge_pending_commit(&self, group_id: Vec<u8>) -> Result<i64> {
        Ok(self.session().merge_pending_commit(&group_id)? as i64)
    }

    pub fn discard_pending_commit(&self, group_id: Vec<u8>) -> Result<()> {
        Ok(self.session().discard_pending_commit(&group_id)?)
    }

    /// Drops the MLS state for a group about to be rejoined, keeping its cached and held messages.
    pub fn reset_group(&self, group_id: Vec<u8>) -> Result<()> {
        Ok(self.session().reset_group(&group_id)?)
    }

    /// Forgets a group entirely, cached and held messages included.
    pub fn delete_group(&self, group_id: Vec<u8>) -> Result<()> {
        Ok(self.session().delete_group(&group_id)?)
    }

    // ── Messages ──

    pub fn encrypt(&self, group_id: Vec<u8>, payload: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.session().encrypt(&group_id, &payload)?)
    }

    pub fn process(&self, message: Vec<u8>) -> Result<ProcessedMessage> {
        let (group_id, incoming) = self.session().process(&message)?;
        let mut processed = ProcessedMessage {
            kind: ProcessedKind::Proposal,
            group_id,
            epoch: 0,
            sender: None,
            payload: None,
            added: Vec::new(),
            removed: Vec::new(),
            removed_self: false,
        };
        match incoming {
            Incoming::Application { sender, epoch, payload } => {
                processed.kind = ProcessedKind::Application;
                processed.epoch = epoch as i64;
                processed.sender = Some(sender.into());
                processed.payload = Some(payload);
            }
            Incoming::Commit {
                epoch,
                added,
                removed,
                removed_self,
            } => {
                processed.kind = ProcessedKind::Commit;
                processed.epoch = epoch as i64;
                processed.added = added.into_iter().map(Into::into).collect();
                processed.removed = removed.into_iter().map(Into::into).collect();
                processed.removed_self = removed_self;
            }
            Incoming::Proposal => {}
            Incoming::OwnMessage { epoch } => {
                processed.kind = ProcessedKind::OwnMessage;
                processed.epoch = epoch as i64;
            }
        }
        Ok(processed)
    }

    pub fn receive_message(
        &self,
        message_id: String,
        sent_at_unix_ms: i64,
        message: Vec<u8>,
    ) -> Result<Option<CachedMessage>> {
        let session = self.session();
        let read = session.receive_message(&message_id, sent_at_unix_ms, &message)?;
        Ok(CachedMessage::all(&session, read.into_iter().collect())?.pop())
    }

    /// Stores this device's own message. `message` is the exact MLS message that was sent.
    pub fn remember_sent(
        &self,
        group_id: Vec<u8>,
        message_id: String,
        sent_at_unix_ms: i64,
        message: Vec<u8>,
        payload: Vec<u8>,
    ) -> Result<()> {
        Ok(self
            .session()
            .remember_sent(&group_id, &message_id, sent_at_unix_ms, &message, &payload)?)
    }

    pub fn cached_messages(
        &self,
        group_id: Vec<u8>,
        before_unix_ms: Option<i64>,
        limit: u32,
    ) -> Result<Vec<CachedMessage>> {
        let session = self.session();
        let messages = session.store().messages(&group_id, before_unix_ms, limit)?;
        CachedMessage::all(&session, messages)
    }

    pub fn forget_message(&self, group_id: Vec<u8>, message_id: String) -> Result<()> {
        Ok(self.session().store().delete_message(&group_id, &message_id)?)
    }

    // ── Forgetting on time ──

    /// Records when a cached message, or an update, disappears (Unix milliseconds); from then on
    /// [`Self::forget_expired_messages`] erases it.
    pub fn set_message_expiry(&self, group_id: Vec<u8>, message_id: String, expires_at_unix_ms: i64) -> Result<()> {
        Ok(self
            .session()
            .store()
            .set_message_expiry(&group_id, &message_id, expires_at_unix_ms)?)
    }

    /// Erases every message whose time has come by `now_unix_ms`, with its search entry. Returns how many.
    pub fn forget_expired_messages(&self, now_unix_ms: i64) -> Result<u32> {
        Ok(self.session().store().forget_expired(now_unix_ms)?)
    }

    /// Erases every message sent before `sent_before_unix_ms`, with its search entry, for good. Returns how many.
    pub fn forget_messages_sent_before(&self, sent_before_unix_ms: i64) -> Result<u32> {
        Ok(self.session().store().forget_sent_before(sent_before_unix_ms)?)
    }

    /// Whether this store holds any message, cached or held: whether keeping messages for less long could
    /// erase anything here at all.
    pub fn has_messages(&self) -> Result<bool> {
        Ok(self.session().store().has_messages()?)
    }

    // ── Searching ──

    /// Cached messages that have not been read for searching yet. Give what is in each back to
    /// [`Self::index_for_search`], which takes it off this list, and ask again until there are none.
    pub fn search_pending(&self, limit: u32) -> Result<Vec<CachedMessage>> {
        let session = self.session();
        let messages = session.store().search_pending(limit)?;
        CachedMessage::all(&session, messages)
    }

    pub fn index_for_search(&self, entries: Vec<SearchEntry>) -> Result<()> {
        let entries: Vec<_> = entries.into_iter().map(Into::into).collect();
        Ok(self.session().store().index_for_search(&entries)?)
    }

    /// The indexed messages of `channels` (each one's sixteen bytes) that have every word of `query`, or
    /// one that starts with it, newest first.
    pub fn search(&self, query: String, channels: Vec<Vec<u8>>, limit: u32, offset: u32) -> Result<Vec<SearchHit>> {
        Ok(self
            .session()
            .store()
            .search(&query, &channels, limit, offset)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    // ── The person's other devices ──

    /// This store's id, for another device to keep its position in this store's log by.
    pub fn sync_store_id(&self) -> Result<Vec<u8>> {
        Ok(self.session().store().sync_store_id()?)
    }

    /// The newest position in this store's log.
    pub fn sync_head(&self) -> Result<i64> {
        Ok(self.session().store().sync_head()? as i64)
    }

    /// How far this store has read the log of the store with `store_id`, as shown by the device with the 32-byte
    /// sync key `peer_key`.
    pub fn sync_received(&self, peer_key: Vec<u8>, store_id: Vec<u8>) -> Result<i64> {
        Ok(self.session().sync_received(&peer_key, &store_id)? as i64)
    }

    /// Compares everything again with every device, next time.
    pub fn sync_restart(&self) -> Result<()> {
        Ok(self.session().store().sync_restart()?)
    }

    /// What this store's log has after `after`, as names and times.
    pub fn sync_offer(&self, after: i64, now_unix_ms: i64) -> Result<SyncOffer> {
        let offer = self.session().sync_offer(u64::try_from(after).unwrap_or(0), now_unix_ms)?;
        Ok(SyncOffer {
            bytes: offer.bytes,
            entries: u32::try_from(offer.entries).unwrap_or(u32::MAX),
            more: offer.more,
        })
    }

    /// What to ask the other device for, of what it offered; `None` for nothing.
    pub fn sync_want(
        &self,
        offer: Vec<u8>,
        now_unix_ms: i64,
        keep_since_unix_ms: Option<i64>,
    ) -> Result<Option<Vec<u8>>> {
        let limits = SyncLimits {
            now_unix_ms,
            keep_since_unix_ms,
        };
        Ok(self.session().store().sync_want(&offer, limits)?)
    }

    /// The content of what another device asks for.
    pub fn sync_records(&self, want: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.session().store().sync_records(&want)?)
    }

    /// Takes in what was offered by the device with the 32-byte sync key `peer_key`, with the records that came for
    /// `sync_want`.
    pub fn sync_apply(
        &self,
        peer_key: Vec<u8>,
        offer: Vec<u8>,
        records: Option<Vec<u8>>,
        now_unix_ms: i64,
        keep_since_unix_ms: Option<i64>,
    ) -> Result<SyncApplied> {
        let limits = SyncLimits {
            now_unix_ms,
            keep_since_unix_ms,
        };
        let applied = self.session().sync_apply(&peer_key, &offer, records.as_deref(), limits)?;
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        Ok(SyncApplied {
            messages: count(applied.messages),
            forgotten: count(applied.forgotten),
            people: count(applied.people),
            group_ids: applied.group_ids,
            received: applied.received as i64,
            more: applied.more,
        })
    }

    /// When the newest message this device read or sent itself in a group was sent (Unix milliseconds):
    /// what came from another device does not count.
    pub fn last_received(&self, group_id: Vec<u8>) -> Result<Option<i64>> {
        Ok(self.session().store().last_received(&group_id)?)
    }

    pub fn export_secret(&self, group_id: Vec<u8>, label: String, context: Vec<u8>, length: u32) -> Result<Vec<u8>> {
        Ok(self
            .session()
            .export_secret(&group_id, &label, &context, length as usize)?)
    }
}

/// The 60-digit safety number two users compare. Symmetric in its arguments.
#[frb(sync)]
pub fn safety_number(user_a: String, key_a: Vec<u8>, user_b: String, key_b: Vec<u8>) -> String {
    raindrop_crypto::identity::safety_number(&user_a, &key_a, &user_b, &key_b)
}
