//! The **recovery key**: 256 random bits a person writes down as 24 words, and the one thing that
//! brings their root secret back when every device is gone (see [`crate::root::RecoverySeed`]).

use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::random;

/// 256 random bits, written out as 24 BIP-39 words for the user to keep somewhere safe.
pub struct RecoveryKey(Zeroizing<[u8; 32]>);

impl RecoveryKey {
    pub fn generate() -> Self {
        Self(random::bytes::<32>())
    }

    pub(crate) fn secret(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_words(&self) -> String {
        bip39::Mnemonic::from_entropy(self.0.as_slice())
            .expect("32 bytes is a valid BIP-39 entropy length")
            .to_string()
    }

    /// Parses the words back. Case and extra whitespace are forgiven; a typo is caught by the
    /// BIP-39 checksum rather than producing a wrong key.
    pub fn from_words(words: &str) -> Result<Self> {
        let normalized = words.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
        let mnemonic = bip39::Mnemonic::parse_normalized(&normalized)
            .map_err(|e| CryptoError::Malformed(format!("recovery key: {e}")))?;
        let entropy = Zeroizing::new(mnemonic.to_entropy());
        let bytes: [u8; 32] = entropy
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Malformed("a recovery key is 24 words".into()))?;
        Ok(Self(Zeroizing::new(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_come_back_as_the_same_key() {
        let key = RecoveryKey::generate();
        let words = key.to_words();
        assert_eq!(words.split(' ').count(), 24);

        let restored = RecoveryKey::from_words(&format!("  {}  ", words.to_uppercase())).unwrap();
        assert_eq!(restored.secret(), key.secret());
    }

    #[test]
    fn words_that_are_not_a_recovery_key_are_refused() {
        assert!(matches!(RecoveryKey::from_words(""), Err(CryptoError::Malformed(_))));
        assert!(matches!(
            RecoveryKey::from_words(&["abandon"; 24].join(" ")),
            Err(CryptoError::Malformed(_)),
        ));
        // A valid mnemonic, but of 12 words.
        let short = format!("{} about", ["abandon"; 11].join(" "));
        assert!(matches!(RecoveryKey::from_words(&short), Err(CryptoError::Malformed(_))));
    }
}
