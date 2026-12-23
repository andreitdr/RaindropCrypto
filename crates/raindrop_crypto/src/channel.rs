//! The encrypted connection between two of one person's devices, over any byte stream that joins them.
//!
//! Two paired devices keep each other up to date by talking directly ([`crate::sync`] is what they say).
//! What joins them is a plain socket on whatever network they share, so everything that matters is here: that
//! nobody else can read it, that nobody else can take part, and that each knows **which** device the other is.
//!
//! It is the Noise Protocol Framework, through the `snow` crate, as
//! `Noise_XXpsk0_25519_ChaChaPoly_SHA256`:
//!
//! - **The pre-shared key follows from the root secret and the day** ([`RootSecret::sync_psk`]), and the very first
//!   message is already encrypted under it. Whoever does not hold the root cannot begin a handshake, gets no
//!   answer, and learns nothing about who is listening. The day is in it because a first message can be recorded
//!   and sent again elsewhere, and whatever answers it is one of this person's devices. The listener also takes
//!   the keys of the day before and the day after, for clocks either side of midnight, so a recorded message
//!   still works on those days, and on no other.
//! - **Each device has a key of its own** ([`new_key`]), which the handshake proves to the other side. The root
//!   alone is deliberately not enough: a device that was lost has it too. [`Channel::peer_key`] says which key
//!   the other side proved, and **the caller must compare it with the devices the person approved** before it
//!   says anything.
//!
//! A [`Channel`] does no networking: it takes the bytes that arrived and returns the bytes to send. It works once.
//! After any error it is finished, and the connection with it, so that nothing is ever sent twice under one nonce.
//!
//! ```text
//! on the wire:  length: u16 (be) | one Noise message           (repeated)
//! a frame:      length: u32 (be) | the caller's bytes          (split over as many Noise messages as it takes)
//! prologue:     "raindrop/device-sync/v1\n"
//! ```

use snow::{HandshakeState, TransportState};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::random;
use crate::root::{self, RootSecret};
use crate::sync::now_unix_ms;

const PATTERN: &str = "Noise_XXpsk0_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"raindrop/device-sync/v1\n";
const PSK_CONTEXT: &[u8] = b"raindrop/device-sync/psk/v1\n";
const TAG_CONTEXT: &[u8] = b"raindrop/device-sync/tag/v1\n";

/// Bytes in a device's sync key, secret or public.
pub const KEY_LENGTH: usize = 32;
/// Bytes in a one-time ticket ([`new_ticket`]).
pub const TICKET_LENGTH: usize = 16;

/// Noise's own limit for one message, and what encrypting adds to it.
const MAX_MESSAGE: usize = 65535;
const OVERHEAD: usize = 16;
/// No handshake message is near this: a stranger cannot make a device hold more.
const MAX_HANDSHAKE_MESSAGE: usize = 256;
/// The largest frame. Sync messages are bounded at about a mebibyte, but for one very large message.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

impl RootSecret {
    /// The key a handshake between this person's devices begins under, on `day` (days since 1970, UTC).
    pub fn sync_psk(&self, day: u32) -> Zeroizing<[u8; 32]> {
        root::derive(self.as_bytes(), PSK_CONTEXT, &day.to_be_bytes())
    }

    /// What this person's devices recognise each other by on a network, on `day` (days since 1970). It says
    /// nothing to anybody else, not even that it is the same person as the day before.
    pub fn sync_tag(&self, day: u32) -> [u8; 8] {
        *root::derive(self.as_bytes(), TAG_CONTEXT, &day.to_be_bytes())
    }
}

/// A new sync key for this device. It stays on the device.
pub fn new_key() -> Zeroizing<[u8; KEY_LENGTH]> {
    random::bytes()
}

/// The public half of a device's sync key: what its peers know it by.
pub fn public_key(secret: &[u8]) -> Result<[u8; KEY_LENGTH]> {
    let secret: [u8; KEY_LENGTH] = secret
        .try_into()
        .map_err(|_| CryptoError::Malformed("a sync key is 32 bytes".into()))?;
    Ok(PublicKey::from(&StaticSecret::from(secret)).to_bytes())
}

/// A secret that lets a device whose key is not known yet introduce itself, once: it travels inside the sealed
/// pairing approval, which only the device being paired can open.
pub fn new_ticket() -> Zeroizing<[u8; TICKET_LENGTH]> {
    random::bytes()
}

/// What arriving bytes came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Received {
    /// Whole frames from the other side, in order.
    pub frames: Vec<Vec<u8>>,
    /// Bytes to send back now: the handshake's own.
    pub reply: Vec<u8>,
}

enum State {
    /// Nothing has arrived yet: a state for each day whose key is taken. The first message leaves one, or none.
    Listening(Vec<HandshakeState>),
    Handshake(Box<HandshakeState>),
    Open(Box<TransportState>),
    Finished,
}

/// One side of one connection.
pub struct Channel {
    state: State,
    /// Arrived, and not yet a whole Noise message.
    arrived: Vec<u8>,
    /// Decrypted, and not yet a whole frame.
    frame: Vec<u8>,
    peer_key: Option<[u8; KEY_LENGTH]>,
}

impl Channel {
    /// The side that connected. Returns the channel and the first bytes to send.
    pub fn dial(root: &RootSecret, secret: &[u8]) -> Result<(Self, Vec<u8>)> {
        Self::dial_on(today(), root, secret)
    }

    /// [`Self::dial`] on `day` (days since 1970, UTC).
    pub fn dial_on(day: u32, root: &RootSecret, secret: &[u8]) -> Result<(Self, Vec<u8>)> {
        let handshake = new_handshake(&root.sync_psk(day), secret, true)?;
        let mut channel = Self::new(State::Handshake(Box::new(handshake)));
        let first = channel.write_handshake()?;
        Ok((channel, first))
    }

    /// The side that was connected to. It says nothing until the other has proved it holds the root. The day is
    /// settled here, so make it when the connection arrives, not before.
    pub fn listen(root: &RootSecret, secret: &[u8]) -> Result<Self> {
        Self::listen_on(today(), root, secret)
    }

    /// [`Self::listen`] on `day` (days since 1970, UTC).
    pub fn listen_on(day: u32, root: &RootSecret, secret: &[u8]) -> Result<Self> {
        let days = (day.saturating_sub(1)..=day.saturating_add(1))
            .map(|day| new_handshake(&root.sync_psk(day), secret, false))
            .collect::<Result<_>>()?;
        Ok(Self::new(State::Listening(days)))
    }

    fn new(state: State) -> Self {
        Self {
            state,
            arrived: Vec::new(),
            frame: Vec::new(),
            peer_key: None,
        }
    }

    /// The sync key the other side proved it holds, once the channel is open.
    pub fn peer_key(&self) -> Option<[u8; KEY_LENGTH]> {
        match self.state {
            State::Open(_) => self.peer_key,
            _ => None,
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open(_))
    }

    /// Encrypts one frame. Returns the bytes to send.
    pub fn send(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() > MAX_FRAME {
            return Err(CryptoError::Malformed("a sync frame that large is not sent".into()));
        }
        let State::Open(transport) = &mut self.state else {
            return Err(CryptoError::Verification("the sync channel is not open".into()));
        };
        let plaintext = Zeroizing::new([&(frame.len() as u32).to_be_bytes(), frame].concat());
        let mut out = Vec::with_capacity(plaintext.len() + (plaintext.len() / MAX_MESSAGE + 1) * (OVERHEAD + 2));
        let mut message = vec![0u8; MAX_MESSAGE];
        for part in plaintext.chunks(MAX_MESSAGE - OVERHEAD) {
            match transport.write_message(part, &mut message) {
                Ok(length) => write_message(&mut out, &message[..length]),
                Err(e) => {
                    self.state = State::Finished;
                    return Err(noise(e));
                }
            }
        }
        Ok(out)
    }

    /// Takes bytes as they arrived, in whatever pieces.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Received> {
        let received = self.take(bytes);
        if received.is_err() {
            self.state = State::Finished;
            self.arrived = Vec::new();
            self.frame = Vec::new();
        }
        received
    }

    fn take(&mut self, bytes: &[u8]) -> Result<Received> {
        if matches!(self.state, State::Finished) {
            return Err(CryptoError::Verification("the sync channel is finished".into()));
        }
        self.arrived.extend_from_slice(bytes);
        let mut received = Received::default();
        let mut start = 0;
        while let Some(prefix) = self.arrived.get(start..start + 2) {
            let length = u16::from_be_bytes([prefix[0], prefix[1]]) as usize;
            if !self.is_open() && length > MAX_HANDSHAKE_MESSAGE {
                return Err(refused());
            }
            let Some(message) = self.arrived.get(start + 2..start + 2 + length) else {
                break;
            };
            let message = message.to_vec();
            start += 2 + length;
            if self.is_open() {
                self.read_message(&message, &mut received.frames)?;
            } else {
                received.reply.extend(self.read_handshake(&message)?);
            }
        }
        self.arrived.drain(..start);
        Ok(received)
    }

    fn write_handshake(&mut self) -> Result<Vec<u8>> {
        let State::Handshake(handshake) = &mut self.state else {
            return Err(refused());
        };
        let mut message = [0u8; MAX_HANDSHAKE_MESSAGE];
        let length = handshake.write_message(&[], &mut message).map_err(noise)?;
        let mut out = Vec::new();
        write_message(&mut out, &message[..length]);
        Ok(out)
    }

    fn read_handshake(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        if let State::Listening(days) = &mut self.state {
            let fitting = read_first(std::mem::take(days), message)?;
            self.state = State::Handshake(Box::new(fitting));
            return self.write_handshake();
        }
        let State::Handshake(handshake) = &mut self.state else {
            return Err(refused());
        };
        read_empty(handshake, message)?;
        let reply = if handshake.is_handshake_finished() {
            Vec::new()
        } else {
            self.write_handshake()?
        };
        self.open_if_finished()?;
        Ok(reply)
    }

    fn open_if_finished(&mut self) -> Result<()> {
        match std::mem::replace(&mut self.state, State::Finished) {
            State::Handshake(handshake) if handshake.is_handshake_finished() => {
                let key = handshake
                    .get_remote_static()
                    .and_then(|key| key.try_into().ok())
                    .ok_or_else(refused)?;
                self.peer_key = Some(key);
                self.state = State::Open(Box::new(handshake.into_transport_mode().map_err(noise)?));
            }
            other => self.state = other,
        }
        Ok(())
    }

    fn read_message(&mut self, message: &[u8], frames: &mut Vec<Vec<u8>>) -> Result<()> {
        let State::Open(transport) = &mut self.state else {
            return Err(refused());
        };
        let mut plaintext = Zeroizing::new(vec![0u8; message.len()]);
        let length = transport.read_message(message, &mut plaintext).map_err(noise)?;
        self.frame.extend_from_slice(&plaintext[..length]);

        while let Some(prefix) = self.frame.first_chunk::<4>() {
            let length = u32::from_be_bytes(*prefix) as usize;
            if length > MAX_FRAME {
                return Err(refused());
            }
            if self.frame.len() < 4 + length {
                break;
            }
            frames.push(self.frame[4..4 + length].to_vec());
            self.frame.drain(..4 + length);
        }
        Ok(())
    }
}

/// The day it is (days since 1970, UTC), as the discovery tag counts them.
fn today() -> u32 {
    u32::try_from(now_unix_ms() / DAY_MS).unwrap_or(u32::MAX)
}

fn new_handshake(psk: &[u8; 32], secret: &[u8], dialing: bool) -> Result<HandshakeState> {
    // Checks the length, which snow only asserts.
    public_key(secret)?;
    let builder = snow::Builder::new(PATTERN.parse().map_err(noise)?)
        .prologue(PROLOGUE)
        .and_then(|b| b.local_private_key(secret))
        .and_then(|b| b.psk(0, psk))
        .map_err(noise)?;
    let state = if dialing {
        builder.build_initiator()
    } else {
        builder.build_responder()
    };
    state.map_err(noise)
}

/// Finds the day the first message was made on: the state whose key it fits goes on, and the others end here.
/// Every key is tried, whichever fits, and the error does not say how near the message came.
fn read_first(days: Vec<HandshakeState>, message: &[u8]) -> Result<HandshakeState> {
    let mut fitting = None;
    for mut handshake in days {
        if read_empty(&mut handshake, message).is_ok() {
            fitting = Some(handshake);
        } else {
            // snow does not wipe what it drops; the key is the part of it that can be overwritten.
            handshake.set_psk(0, &[0; 32]).map_err(noise)?;
            std::hint::black_box(&mut handshake);
        }
    }
    fitting.ok_or_else(refused)
}

/// Reads a handshake message. It carries nothing of its own; something in it is another version's.
fn read_empty(handshake: &mut HandshakeState, message: &[u8]) -> Result<()> {
    let mut payload = [0u8; MAX_HANDSHAKE_MESSAGE];
    match handshake.read_message(message, &mut payload).map_err(noise)? {
        0 => Ok(()),
        _ => Err(refused()),
    }
}

fn write_message(out: &mut Vec<u8>, message: &[u8]) {
    let length = u16::try_from(message.len()).expect("a Noise message fits its length");
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(message);
}

fn refused() -> CryptoError {
    CryptoError::Verification("the other device's side of the sync channel does not check out".into())
}

fn noise(e: snow::Error) -> CryptoError {
    CryptoError::Verification(format!("sync channel: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pair {
        dialer: Channel,
        listener: Channel,
    }

    const DAY: u32 = 20_000;

    /// Runs the handshake; whichever side fails first is the error.
    fn connect(root: &RootSecret, keys: [&[u8]; 2], days: [u32; 2]) -> Result<Pair> {
        let (mut dialer, first) = Channel::dial_on(days[0], root, keys[0])?;
        let mut listener = Channel::listen_on(days[1], root, keys[1])?;
        let second = listener.receive(&first)?.reply;
        assert!(!listener.is_open());
        let third = dialer.receive(&second)?.reply;
        listener.receive(&third)?;
        assert!(dialer.is_open() && listener.is_open());
        Ok(Pair { dialer, listener })
    }

    fn pair() -> Pair {
        let root = RootSecret::generate();
        connect(&root, [new_key().as_slice(), new_key().as_slice()], [DAY, DAY]).unwrap()
    }

    #[test]
    fn devices_with_one_root_talk_and_know_each_other() {
        let root = RootSecret::generate();
        let (phone, laptop) = (new_key(), new_key());
        // The listener's clock a day behind, the same and a day ahead.
        for day in [DAY - 1, DAY, DAY + 1] {
            let Pair {
                mut dialer,
                mut listener,
            } = connect(&root, [phone.as_slice(), laptop.as_slice()], [DAY, day]).unwrap();
            assert_eq!(dialer.peer_key(), Some(public_key(laptop.as_slice()).unwrap()));
            assert_eq!(listener.peer_key(), Some(public_key(phone.as_slice()).unwrap()));

            let sent = dialer.send(b"hello").unwrap();
            assert!(!sent.windows(5).any(|w| w == b"hello"));
            assert_eq!(listener.receive(&sent).unwrap().frames, vec![b"hello".to_vec()]);
            let back = [listener.send(b"").unwrap(), listener.send(b"hi").unwrap()].concat();
            assert_eq!(dialer.receive(&back).unwrap().frames, vec![Vec::new(), b"hi".to_vec()]);
        }
    }

    #[test]
    fn a_recorded_first_message_gets_no_answer_two_days_off() {
        let (root, laptop) = (RootSecret::generate(), new_key());
        let (_, recorded) = Channel::dial_on(DAY, &root, new_key().as_slice()).unwrap();
        for day in [0, DAY - 2, DAY + 2, DAY + 365, u32::MAX] {
            let mut listener = Channel::listen_on(day, &root, laptop.as_slice()).unwrap();
            let error = listener.receive(&recorded).unwrap_err().to_string();
            // Finished, also for a message of the listener's own day.
            let (_, first) = Channel::dial_on(day, &root, new_key().as_slice()).unwrap();
            assert!(listener.receive(&first).is_err());

            // The same as for somebody else's.
            let (_, first) = Channel::dial_on(day, &RootSecret::generate(), new_key().as_slice()).unwrap();
            let mut listener = Channel::listen_on(day, &root, laptop.as_slice()).unwrap();
            assert_eq!(listener.receive(&first).unwrap_err().to_string(), error);
        }
    }

    #[test]
    fn the_day_is_the_clocks_unless_given() {
        let (root, key) = (RootSecret::generate(), new_key());
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() / (24 * 60 * 60);
        // Three days off and not two, in case midnight passes meanwhile.
        for (day, taken) in [(now, true), (now - 3, false), (now + 3, false)] {
            let day = u32::try_from(day).unwrap();
            let (_, first) = Channel::dial(&root, key.as_slice()).unwrap();
            let mut listener = Channel::listen_on(day, &root, key.as_slice()).unwrap();
            assert_eq!(listener.receive(&first).is_ok(), taken);

            let (_, first) = Channel::dial_on(day, &root, key.as_slice()).unwrap();
            let mut listener = Channel::listen(&root, key.as_slice()).unwrap();
            assert_eq!(listener.receive(&first).is_ok(), taken);
        }
    }

    #[test]
    fn large_frames_arrive_whole_however_the_bytes_are_cut() {
        let Pair {
            mut dialer,
            mut listener,
        } = pair();
        let large: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        let sent = [dialer.send(&large).unwrap(), dialer.send(b"after").unwrap()].concat();
        let mut frames = Vec::new();
        for piece in sent.chunks(7919) {
            let received = listener.receive(piece).unwrap();
            assert!(received.reply.is_empty());
            frames.extend(received.frames);
        }
        assert_eq!(frames, vec![large, b"after".to_vec()]);
        assert!(dialer.send(&vec![0; MAX_FRAME + 1]).is_err());
        assert!(dialer.is_open(), "nothing was sent, so nothing is lost");
    }

    #[test]
    fn a_stranger_gets_no_answer() {
        let (ours, theirs) = (RootSecret::generate(), RootSecret::generate());
        let mut listener = Channel::listen_on(DAY, &ours, new_key().as_slice()).unwrap();
        let (_, first) = Channel::dial_on(DAY, &theirs, new_key().as_slice()).unwrap();
        assert!(matches!(listener.receive(&first), Err(CryptoError::Verification(_))));
        // Finished, also for somebody who does hold the root.
        let (_, first) = Channel::dial_on(DAY, &ours, new_key().as_slice()).unwrap();
        assert!(listener.receive(&first).is_err());
        assert_eq!(listener.peer_key(), None);
    }

    #[test]
    fn bytes_that_are_no_handshake_are_refused_early() {
        let root = RootSecret::generate();
        let mut listener = Channel::listen(&root, new_key().as_slice()).unwrap();
        // "GE" of an HTTP request reads as a length of 18245.
        assert!(listener.receive(b"GET / HTTP/1.1\r\n").is_err());
        let mut listener = Channel::listen(&root, new_key().as_slice()).unwrap();
        assert!(listener.receive(&[0, 0]).is_err(), "an empty message");
    }

    #[test]
    fn altered_repeated_and_reordered_messages_end_the_channel() {
        let tampered: [fn(Vec<u8>, Vec<u8>) -> Vec<u8>; 4] = [
            |mut a, _| {
                *a.last_mut().unwrap() ^= 1;
                a
            },
            |a, _| [a.clone(), a].concat(),
            |a, b| [b, a].concat(),
            |a, _| vec![&a[..2], &vec![0; a.len() - 2]].concat(),
        ];
        for tamper in tampered {
            let Pair {
                mut dialer,
                mut listener,
            } = pair();
            let (a, b) = (dialer.send(b"a").unwrap(), dialer.send(b"b").unwrap());
            assert!(listener.receive(&tamper(a, b)).is_err());
            assert!(!listener.is_open());
            assert!(listener.send(b"x").is_err());
        }
    }

    #[test]
    fn nothing_is_sent_before_the_handshake_is_done() {
        let root = RootSecret::generate();
        let (mut dialer, _) = Channel::dial(&root, new_key().as_slice()).unwrap();
        assert!(dialer.send(b"early").is_err());
        let mut listener = Channel::listen(&root, new_key().as_slice()).unwrap();
        assert!(listener.send(b"early").is_err());
        assert!(Channel::dial(&root, &[1; 16]).is_err());
        assert!(Channel::listen(&root, &[1; 16]).is_err());
    }

    #[test]
    fn the_key_and_the_tag_change_every_day_and_differ_between_people() {
        let root = RootSecret::generate();
        let copy = RootSecret::from_bytes(root.as_bytes()).unwrap();
        let other = RootSecret::generate();
        assert_eq!(root.sync_tag(DAY), copy.sync_tag(DAY));
        assert_ne!(root.sync_tag(DAY), root.sync_tag(DAY + 1));
        assert_ne!(root.sync_tag(DAY), other.sync_tag(DAY));
        assert_eq!(*root.sync_psk(DAY), *copy.sync_psk(DAY));
        assert_ne!(*root.sync_psk(DAY), *root.sync_psk(DAY + 1));
        assert_ne!(*root.sync_psk(DAY), *other.sync_psk(DAY));
        // The tag is announced to everybody, so it must say nothing of the key.
        assert_ne!(root.sync_psk(DAY)[..8], root.sync_tag(DAY));
    }

    /// Two versions of the app meet under these, so they are fixed: HKDF-SHA256 without a salt, worked out with
    /// Python's `hmac` and `hashlib`.
    #[test]
    fn the_key_and_the_tag_stay_what_they_are() {
        let root = RootSecret::from_bytes(&[7; 32]).unwrap();
        assert_eq!(
            root::hex(&*root.sync_psk(DAY)),
            "d96df22f1a70eac59fd48d672b0df57b05df7401759c120d9c5ca4349cdc8198"
        );
        assert_eq!(root::hex(&root.sync_tag(DAY)), "a383aac9bfe33e81");
    }
}
