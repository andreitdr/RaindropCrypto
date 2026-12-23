//! Talking to the person's other devices, for Dart: the encrypted channel between two of them, and the
//! secrets it takes. What they say to each other is [`super::session::CryptoSession`]'s `sync_*`. Dart owns
//! the sockets and passes bytes in and out.

use std::sync::{Mutex, MutexGuard};

use flutter_rust_bridge::frb;
use raindrop_crypto::channel::{self, Channel};
use raindrop_crypto::root::RootSecret;

use super::session::CryptoFailure;

type Result<T> = std::result::Result<T, CryptoFailure>;

/// A device's sync key: the secret it keeps, and what its peers know it by.
pub struct SyncKeyPair {
    pub secret: Vec<u8>,
    pub public_key: Vec<u8>,
}

/// A new sync key for this device.
pub fn new_sync_key() -> Result<SyncKeyPair> {
    let secret = channel::new_key();
    Ok(SyncKeyPair {
        public_key: channel::public_key(secret.as_slice())?.to_vec(),
        secret: secret.to_vec(),
    })
}

/// A one-time secret that lets a device being paired introduce itself.
pub fn new_sync_ticket() -> Vec<u8> {
    channel::new_ticket().to_vec()
}

/// What this person's devices recognise each other by on a network, on `day` (days since 1970).
pub fn sync_tag(root: Vec<u8>, day: u32) -> Result<Vec<u8>> {
    Ok(RootSecret::from_bytes(&root)?.sync_tag(day).to_vec())
}

/// What arriving bytes came to.
pub struct SyncReceived {
    /// Whole frames from the other device, in order.
    pub frames: Vec<Vec<u8>>,
    /// Bytes to send back now.
    pub reply: Vec<u8>,
    /// The sync key the other device proved it holds, once the channel is open. Compare it with the devices
    /// the person approved before sending anything.
    pub peer_key: Option<Vec<u8>>,
}

/// One side of one encrypted connection between two of the person's devices. Call it from one place at a
/// time, in order: each message follows the one before.
#[frb(opaque)]
pub struct SyncChannel {
    inner: Mutex<Channel>,
    opening: Vec<u8>,
}

impl SyncChannel {
    /// The side that connected. Send [`Self::opening`] first.
    pub fn dial(root: Vec<u8>, key: Vec<u8>) -> Result<SyncChannel> {
        let (channel, opening) = Channel::dial(&RootSecret::from_bytes(&root)?, &key)?;
        Ok(Self {
            inner: Mutex::new(channel),
            opening,
        })
    }

    /// The side that was connected to.
    pub fn listen(root: Vec<u8>, key: Vec<u8>) -> Result<SyncChannel> {
        Ok(Self {
            inner: Mutex::new(Channel::listen(&RootSecret::from_bytes(&root)?, &key)?),
            opening: Vec::new(),
        })
    }

    /// What the side that connected sends before anything else; empty on the other.
    pub fn opening(&self) -> Vec<u8> {
        self.opening.clone()
    }

    #[frb(ignore)]
    fn channel(&self) -> MutexGuard<'_, Channel> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Takes bytes as they arrived, in whatever pieces. After an error the channel is finished: close the
    /// connection.
    pub fn receive(&self, bytes: Vec<u8>) -> Result<SyncReceived> {
        let mut channel = self.channel();
        let received = channel.receive(&bytes)?;
        Ok(SyncReceived {
            frames: received.frames,
            reply: received.reply,
            peer_key: channel.peer_key().map(|key| key.to_vec()),
        })
    }

    /// Encrypts one frame into the bytes to send.
    pub fn send(&self, frame: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.channel().send(&frame)?)
    }
}
