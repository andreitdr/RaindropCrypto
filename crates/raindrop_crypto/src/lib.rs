//! Raindrop's end-to-end encryption core.
//!
//! - [`session::Session`] is the entry point: one per server profile on a device.
//! - [`identity`]: user identity keys, device certificates and safety numbers.
//! - [`validation`]: who a group member really is (a trait, so plugins can add rules).
//! - [`attachment`]: the chunked format files are encrypted in before they are uploaded.
//! - [`recovery`]: the recovery key, 24 words that bring the root secret back.
//! - [`root`]: the client's one root secret, the per-server accounts derived from it, the vault.
//! - [`pairing`]: handing the root to a new device of the same person.
//! - [`store`]: the SQLCipher-encrypted local database, including the decrypted message cache.
//! - [`sync`]: making the caches of one person's devices the same.
//! - [`channel`]: the encrypted connection two of those devices do it over.
//!
//! Nothing here touches the network; see the `session` module docs for how commits flow.

pub mod attachment;
pub mod authority;
pub mod channel;
pub mod error;
pub mod expiry;
pub mod identity;
pub mod pairing;
pub mod profile;
pub mod provider;
mod random;
pub mod recovery;
pub mod root;
pub mod search;
pub mod session;
pub mod store;
pub mod sync;
pub mod validation;

pub use error::{CryptoError, Result};
pub use session::{CIPHERSUITE, DeviceIdentity, GroupMember, Incoming, PendingCommit, Session};
