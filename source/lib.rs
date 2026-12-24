//! # keycrypt
//!
//! **`keycrypt`** is a small, production-oriented helper crate for **symmetric encryption**
//! using **AES-256-GCM**, with the encryption key stored in the **OS keychain/credential store**
//! via the [`keyring`](https://crates.io/crates/keyring) crate.
//!
//! It is designed for applications that need to encrypt secrets locally without requiring
//! `.env` files, manual key management, or storing raw keys on disk.
//!
//! ---
//!
//! ## Design goals
//!
//! - **Secure by default**
//!   - Uses **AES-256-GCM** (confidentiality + integrity).
//!   - Uses a **fresh random nonce** for every encryption.
//!   - Uses a fixed **AAD** (Associated Authenticated Data) for domain separation.
//!
//! - **Key management handled by the OS**
//!   - A **32-byte master key** is stored in the OS credential store.
//!   - `encrypt()` auto-initializes the key on first use.
//!   - `decrypt()` never auto-initializes (it fails if the key is missing).
//!
//! - **Simple API**
//!   - Encrypt/decrypt strings.
//!   - Encrypt/decrypt raw bytes.
//!   - Output is a portable Base64 string format.
//!
//! - **No logging of sensitive material**
//!   - This crate intentionally does not log plaintext, ciphertext, or key material.
//!
//! ---
//!
//! ## Main API
//!
//! Most users only need:
//!
//! - [`encrypt`] / [`decrypt`] for UTF-8 strings (`decrypt` returns `Zeroizing<String>`)
//! - [`encrypt_bytes`] / [`decrypt_bytes`] for raw bytes (`decrypt_bytes` returns `Zeroizing<Vec<u8>>`)
//!
//! Optional helpers:
//!
//! - [`init_keychain_key`] to pre-create the key (useful for first-run setup)
//! - [`has_keychain_key`] to check whether the key exists
//!
//! ---
//!
//! ## Quick example (strings)
//!
//! ```no_run
//! use keycrypt::{encrypt, decrypt};
//!
//! # fn main() -> Result<(), keycrypt::CryptoError> {
//! let secret = "hello world";
//!
//! let encrypted = encrypt(secret)?;
//! let decrypted = decrypt(&encrypted)?;
//!
//! assert_eq!(decrypted.as_str(), secret);
//! # Ok(())
//! # }
//! ```
//!
//! ---
//!
//! ## Example (bytes)
//!
//! ```no_run
//! use keycrypt::{encrypt_bytes, decrypt_bytes};
//!
//! # fn main() -> Result<(), keycrypt::CryptoError> {
//! let raw = b"\x00\x01\x02\xff";
//!
//! let encrypted = encrypt_bytes(raw)?;
//! let decrypted = decrypt_bytes(&encrypted)?;
//!
//! assert_eq!(decrypted.as_slice(), raw);
//! # Ok(())
//! # }
//! ```
//!
//! ---
//!
//! ## Keychain behavior
//!
//! The master key is stored using the OS credential store backend selected by `keyring`.
//!
//! - On first call to [`encrypt`] / [`encrypt_bytes`], the key is created if missing.
//! - [`decrypt`] / [`decrypt_bytes`] **will not create a key**.
//!   - If no key exists, decryption returns [`CryptoError::KeyNotSet`].
//!
//! This prevents accidental “decrypting with a new key”, which would silently break data recovery.
//!
//! ---
//!
//! ## Ciphertext format
//!
//! The encrypted output is an ASCII string with Base64 URL-safe encoding (no padding).
//!
//! Current format:
//!
//! ```text
//! v1:nonce_b64:ciphertext_b64
//! ```
//!
//! Legacy format (still accepted):
//!
//! ```text
//! nonce_b64:ciphertext_b64
//! ```
//!
//! Where:
//!
//! - `nonce_b64` is a **12-byte nonce** (AES-GCM standard)
//! - `ciphertext_b64` is the encrypted payload **including the GCM authentication tag**
//!
//! ---
//!
//! ## AAD (Associated Authenticated Data)
//!
//! All encryption/decryption uses a fixed AAD value:
//!
//! ```text
//! keycrypt:crypto:v1
//! ```
//!
//! This provides **domain separation / protocol binding**.
//! If the AAD changes, old ciphertext will no longer decrypt successfully.
//!
//! ---
//!
//! ## Error handling
//!
//! This crate returns [`CryptoError`] for all failures, including:
//!
//! - [`CryptoError::KeyNotSet`] if the key is missing during decryption
//! - [`CryptoError::InvalidFormat`] if the ciphertext string format is invalid
//! - [`CryptoError::InvalidNonce`] if the nonce length is wrong
//! - [`CryptoError::DecryptionFailed`] if authentication fails (wrong key or tampered data)
//!
//! Decryption errors are intentionally generic to avoid leaking details.
//!
//! ---
//!
//! ## Security notes
//!
//! - AES-GCM provides confidentiality + integrity, but it does **not** hide metadata such as
//!   ciphertext length.
//! - The key is stored in the OS keychain, but OS security policies vary.
//! - Keys and decrypted plaintext are held in memory using [`zeroize::Zeroizing`] to reduce linger time.
//!
//! If you need key rotation, multi-key decrypt fallback, or remote KMS support,
//! build that logic above this crate.
use std::error::Error;
use std::fmt;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use zeroize::{Zeroize, Zeroizing};

/// Defaults for keychain identifiers.
///
/// # Warning
/// Changing these will “orphan” previously stored keys:
/// ciphertext encrypted with the old key will no longer decrypt unless the old key
/// remains accessible under the old identifiers.
const KEYCHAIN_SERVICE: &str = "keycrypt";
const KEYCHAIN_ACCOUNT: &str = "crypto_key_v1";

/// 32 bytes for AES-256.
const KEY_LEN: usize = 32;
/// 12 bytes nonce for AES-GCM.
const NONCE_LEN: usize = 12;

/// Associated authenticated data (AAD) used for domain separation / protocol binding.
///
/// # Warning
/// If you change this value, old ciphertexts will fail to decrypt.
const AAD: &[u8] = b"keycrypt:crypto:v1";

/// Ciphertext format version prefix.
///
/// New format: `v1:nonce_b64:ciphertext_b64`
///
/// Legacy format (still accepted): `nonce_b64:ciphertext_b64`
const FORMAT_VERSION: &str = "v1";
const SEP: char = ':';

/// Errors returned when decoding URL-safe unpadded Base64 input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base64Error {
    /// Input length had `len % 4 == 1`, which cannot represent valid Base64.
    InvalidLength,
    /// Input contained a byte outside the RFC 4648 URL-safe alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`).
    InvalidByte {
        /// Zero-based byte offset of the invalid character.
        offset: usize,
        /// Invalid byte value encountered.
        byte: u8,
    },
    /// Non-zero unused trailing bits were set in the final 2- or 3-character quantum.
    NonCanonicalTrailingBits,
}

impl fmt::Display for Base64Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid base64 length"),
            Self::InvalidByte { offset, byte } => {
                write!(f, "invalid base64 byte {byte:#04x} at offset {offset}")
            }
            Self::NonCanonicalTrailingBits => {
                f.write_str("non-canonical trailing bits in base64 input")
            }
        }
    }
}

impl Error for Base64Error {}

/// Errors returned by this crate.
///
/// Notes:
/// - Decryption failures are intentionally generic (see [`CryptoError::DecryptionFailed`]) to avoid
///   leaking details useful for oracle-style attacks.
/// - Some errors are “format” errors (bad input string), others are environment errors (keychain),
///   and others are cryptographic failures (auth/tag mismatch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// The key does not exist in the OS keychain.
    ///
    /// This is expected if you call [`decrypt`] / [`decrypt_bytes`] before any successful
    /// call to [`encrypt`] / [`encrypt_bytes`] (or before [`init_keychain_key`]).
    KeyNotSet,

    /// A keychain operation failed (read/write/permission/backing service failure).
    Keychain(String),

    /// The operating system random number generator failed.
    Randomness(String),

    /// The encrypted payload string was not in a recognized format.
    ///
    /// Expected:
    /// - `v1:nonce:ciphertext` (current)
    /// - `nonce:ciphertext` (legacy)
    InvalidFormat,

    /// The decoded nonce length was not `12` bytes (AES-GCM standard).
    InvalidNonce,

    /// Base64 decoding failed.
    Base64(Base64Error),

    /// The stored key existed but was not the correct size (must be 32 bytes after decoding).
    ///
    /// This can happen if the keychain entry is corrupted or replaced.
    InvalidStoredKey,

    /// Encryption failed.
    ///
    /// In practice this is rare and usually indicates an internal library failure.
    EncryptionFailed,

    /// Decryption failed.
    ///
    /// This occurs when:
    /// - the wrong key is used,
    /// - the ciphertext is corrupted,
    /// - the authentication tag does not verify,
    /// - the AAD does not match.
    DecryptionFailed,

    /// Decrypted bytes were not valid UTF-8 when calling [`decrypt`].
    InvalidUtf8,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyNotSet => f.write_str(
                "key not set in system keychain (call init_keychain_key() first, or encrypt() once)",
            ),
            Self::Keychain(msg) => write!(f, "keychain error: {msg}"),
            Self::Randomness(msg) => write!(f, "random number generator error: {msg}"),
            Self::InvalidFormat => f.write_str(
                "invalid encrypted payload format (expected 'v1:nonce:ciphertext' or legacy 'nonce:ciphertext')",
            ),
            Self::InvalidNonce => f.write_str("invalid nonce"),
            Self::Base64(err) => write!(f, "base64 decode error: {err}"),
            Self::InvalidStoredKey => f.write_str("stored key is invalid"),
            Self::EncryptionFailed => f.write_str("encryption failed"),
            Self::DecryptionFailed => {
                f.write_str("decryption failed (wrong key, corrupted data, or tampering)")
            }
            Self::InvalidUtf8 => f.write_str("decrypted plaintext was not valid UTF-8"),
        }
    }
}

impl Error for CryptoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Base64(err) => Some(err),
            _ => None,
        }
    }
}

impl From<Base64Error> for CryptoError {
    fn from(err: Base64Error) -> Self {
        Self::Base64(err)
    }
}

const B64_URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(input: &[u8]) -> String {
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();

    for chunk in chunks {
        let b0 = usize::from(chunk[0]);
        let b1 = usize::from(chunk[1]);
        let b2 = usize::from(chunk[2]);
        out.push(B64_URL_ALPHABET[b0 >> 2]);
        out.push(B64_URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
        out.push(B64_URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)]);
        out.push(B64_URL_ALPHABET[b2 & 0x3f]);
    }

    match remainder {
        [] => {}
        [r0] => {
            let b0 = usize::from(*r0);
            out.push(B64_URL_ALPHABET[b0 >> 2]);
            out.push(B64_URL_ALPHABET[(b0 & 0x03) << 4]);
        }
        [r0, r1] => {
            let b0 = usize::from(*r0);
            let b1 = usize::from(*r1);
            out.push(B64_URL_ALPHABET[b0 >> 2]);
            out.push(B64_URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
            out.push(B64_URL_ALPHABET[(b1 & 0x0f) << 2]);
        }
        _ => unreachable!(),
    }

    // SAFETY: Every byte pushed comes from `B64_URL_ALPHABET`, which is pure ASCII.
    String::from_utf8(out).expect("base64 alphabet is valid UTF-8")
}

#[inline]
fn decode_b64url_char(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn b64url_decode(input: &[u8]) -> Result<Vec<u8>, Base64Error> {
    let rem = input.len() % 4;
    if rem == 1 {
        return Err(Base64Error::InvalidLength);
    }

    let mut out = Vec::with_capacity((input.len() / 4) * 3 + rem.saturating_sub(1));
    let (chunks, tail) = input.as_chunks::<4>();
    let full_len = chunks.len() * 4;

    for (idx, chunk) in chunks.iter().enumerate() {
        let base = idx * 4;
        let v0 = decode_b64url_char(chunk[0]).ok_or(Base64Error::InvalidByte {
            offset: base,
            byte: chunk[0],
        })?;
        let v1 = decode_b64url_char(chunk[1]).ok_or(Base64Error::InvalidByte {
            offset: base + 1,
            byte: chunk[1],
        })?;
        let v2 = decode_b64url_char(chunk[2]).ok_or(Base64Error::InvalidByte {
            offset: base + 2,
            byte: chunk[2],
        })?;
        let v3 = decode_b64url_char(chunk[3]).ok_or(Base64Error::InvalidByte {
            offset: base + 3,
            byte: chunk[3],
        })?;

        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }

    match tail {
        [] => {}
        [c0, c1] => {
            let v0 = decode_b64url_char(*c0).ok_or(Base64Error::InvalidByte {
                offset: full_len,
                byte: *c0,
            })?;
            let v1 = decode_b64url_char(*c1).ok_or(Base64Error::InvalidByte {
                offset: full_len + 1,
                byte: *c1,
            })?;
            if (v1 & 0x0f) != 0 {
                return Err(Base64Error::NonCanonicalTrailingBits);
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        [c0, c1, c2] => {
            let v0 = decode_b64url_char(*c0).ok_or(Base64Error::InvalidByte {
                offset: full_len,
                byte: *c0,
            })?;
            let v1 = decode_b64url_char(*c1).ok_or(Base64Error::InvalidByte {
                offset: full_len + 1,
                byte: *c1,
            })?;
            let v2 = decode_b64url_char(*c2).ok_or(Base64Error::InvalidByte {
                offset: full_len + 2,
                byte: *c2,
            })?;
            if (v2 & 0x03) != 0 {
                return Err(Base64Error::NonCanonicalTrailingBits);
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => unreachable!(),
    }

    Ok(out)
}

fn keyring_entry() -> Result<keyring::Entry, CryptoError> {
    keyring::Entry::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
        .map_err(|e| CryptoError::Keychain(e.to_string()))
}

fn load_key_from_keychain() -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, CryptoError> {
    let entry = keyring_entry()?;

    match entry.get_password() {
        Ok(s) => {
            let s = Zeroizing::new(s);
            let bytes = Zeroizing::new(b64url_decode(s.as_bytes())?);
            if bytes.len() != KEY_LEN {
                return Err(CryptoError::InvalidStoredKey);
            }
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            key.as_mut().copy_from_slice(&bytes);
            Ok(Some(key))
        }
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(CryptoError::Keychain(e.to_string())),
    }
}

fn store_key_to_keychain(key: &[u8; KEY_LEN]) -> Result<(), CryptoError> {
    let entry = keyring_entry()?;
    let encoded = Zeroizing::new(b64url_encode(key));
    entry
        .set_password(&encoded)
        .map_err(|e| CryptoError::Keychain(e.to_string()))
}

/// Ensure a master key exists in the OS keychain.
///
/// If a key already exists, this is a no-op.
///
/// # When to use
/// - Call this during app setup so the first encryption doesn’t trigger key creation logic.
/// - Useful if you want to fail early when keychain access is unavailable.
///
/// # Errors
/// - Returns [`CryptoError::Keychain`] on keychain backend failures.
/// - Returns [`CryptoError::InvalidStoredKey`] if an existing key is present but invalid.
/// - Returns [`CryptoError::Randomness`] if the operating system RNG fails.
///
/// # Security notes
/// The key is random 32 bytes generated by the OS RNG and stored as URL-safe base64.
/// No plaintext key is written to disk by this crate.
pub fn init_keychain_key() -> Result<(), CryptoError> {
    if load_key_from_keychain()?.is_some() {
        return Ok(());
    }

    let key = Zeroizing::new(
        <[u8; KEY_LEN] as Generate>::try_generate()
            .map_err(|e| CryptoError::Randomness(e.to_string()))?,
    );

    store_key_to_keychain(&key)?;

    if load_key_from_keychain()?.is_none() {
        return Err(CryptoError::Keychain(
            "keychain write reported success but key not readable afterwards".into(),
        ));
    }

    Ok(())
}

/// Check whether the master key exists in the OS keychain.
///
/// # Returns
/// - `Ok(true)` if the key exists and is readable.
/// - `Ok(false)` if the key does not exist.
/// - `Err(...)` if the keychain backend fails.
///
/// This is useful to detect “first run” state or to decide whether to show a setup flow.
pub fn has_keychain_key() -> Result<bool, CryptoError> {
    Ok(load_key_from_keychain()?.is_some())
}

fn get_or_init_key_for_encrypt() -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if let Some(k) = load_key_from_keychain()? {
        return Ok(k);
    }
    init_keychain_key()?;
    load_key_from_keychain()?.ok_or(CryptoError::KeyNotSet)
}

fn get_key_for_decrypt() -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    load_key_from_keychain()?.ok_or(CryptoError::KeyNotSet)
}

/// Encrypt raw bytes and return a versioned ASCII ciphertext string.
///
/// Output format:
/// - `v1:nonce_b64:ciphertext_b64`
///
/// Where:
/// - `nonce_b64` is 12 random bytes (URL-safe base64, no padding)
/// - `ciphertext_b64` includes the GCM authentication tag
///
/// # Key behavior
/// This function **auto-initializes** the master key if missing (first run).
///
/// # Example
/// ```no_run
/// use keycrypt::{encrypt_bytes, decrypt_bytes};
///
/// # fn main() -> Result<(), keycrypt::CryptoError> {
/// let enc = encrypt_bytes(b"hello")?;
/// let dec = decrypt_bytes(&enc)?;
/// assert_eq!(dec.as_slice(), b"hello");
/// # Ok(())
/// # }
/// ```
///
/// # Errors
/// - [`CryptoError::Keychain`] if the OS keychain is unavailable.
/// - [`CryptoError::Randomness`] if the operating system RNG fails.
/// - [`CryptoError::EncryptionFailed`] on cryptographic failure (rare).
pub fn encrypt_bytes(plaintext: &[u8]) -> Result<String, CryptoError> {
    let key = get_or_init_key_for_encrypt()?;
    encrypt_bytes_with_key(&key, plaintext)
}

fn encrypt_bytes_with_key(key: &[u8; KEY_LEN], plaintext: &[u8]) -> Result<String, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::EncryptionFailed)?;

    let nonce_bytes = Zeroizing::new(
        <[u8; NONCE_LEN] as Generate>::try_generate()
            .map_err(|e| CryptoError::Randomness(e.to_string()))?,
    );

    let ciphertext = cipher
        .encrypt(
            &Nonce::from(*nonce_bytes),
            Payload {
                msg: plaintext,
                aad: AAD,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let nonce_b64 = b64url_encode(&*nonce_bytes);
    let ct_b64 = b64url_encode(&ciphertext);

    Ok(format!("{FORMAT_VERSION}{SEP}{nonce_b64}{SEP}{ct_b64}"))
}

/// Encrypt a UTF-8 string and return a versioned ASCII ciphertext string.
///
/// This is a convenience wrapper around [`encrypt_bytes`].
///
/// # Key behavior
/// Auto-initializes the key if missing.
///
/// # Example
/// ```no_run
/// use keycrypt::{encrypt, decrypt};
///
/// # fn main() -> Result<(), keycrypt::CryptoError> {
/// let enc = encrypt("secret")?;
/// let dec = decrypt(enc)?;
/// assert_eq!(dec.as_str(), "secret");
/// # Ok(())
/// # }
/// ```
pub fn encrypt<S: AsRef<str>>(plaintext: S) -> Result<String, CryptoError> {
    encrypt_bytes(plaintext.as_ref().as_bytes())
}

/// Decrypt an encoded ciphertext string into raw bytes.
///
/// Accepts either:
/// - `v1:nonce_b64:ciphertext_b64` (current)
/// - `nonce_b64:ciphertext_b64` (legacy)
///
/// # Key behavior
/// This function **does not** auto-initialize the key.
/// If the key is missing, it returns [`CryptoError::KeyNotSet`].
///
/// # Example
/// ```no_run
/// use keycrypt::{encrypt_bytes, decrypt_bytes};
///
/// # fn main() -> Result<(), keycrypt::CryptoError> {
/// let enc = encrypt_bytes(b"hello")?;
/// let dec = decrypt_bytes(&enc)?;
/// assert_eq!(dec.as_slice(), b"hello");
/// # Ok(())
/// # }
/// ```
///
/// # Errors
/// - [`CryptoError::InvalidFormat`] if the input format is wrong.
/// - [`CryptoError::InvalidNonce`] if nonce length is not 12 bytes.
/// - [`CryptoError::KeyNotSet`] if the key does not exist.
/// - [`CryptoError::DecryptionFailed`] if authentication fails (wrong key/tampering/AAD mismatch).
pub fn decrypt_bytes<S: AsRef<str>>(encoded: S) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key = get_key_for_decrypt()?;
    decrypt_bytes_with_key(&key, encoded.as_ref())
}

fn parse_encoded_payload(encoded: &str) -> Result<(&str, &str), CryptoError> {
    let mut parts = encoded.split(SEP);
    let first = parts.next().ok_or(CryptoError::InvalidFormat)?;
    let second = parts.next().ok_or(CryptoError::InvalidFormat)?;

    match (parts.next(), parts.next()) {
        (Some(ct), None) if first == FORMAT_VERSION && !second.is_empty() && !ct.is_empty() => {
            Ok((second, ct))
        }
        (None, None) if !first.is_empty() && !second.is_empty() => Ok((first, second)),
        _ => Err(CryptoError::InvalidFormat),
    }
}

fn decrypt_bytes_with_key(
    key: &[u8; KEY_LEN],
    encoded: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (nonce_b64, ct_b64) = parse_encoded_payload(encoded)?;

    let nonce_raw = Zeroizing::new(b64url_decode(nonce_b64.as_bytes())?);
    if nonce_raw.len() != NONCE_LEN {
        return Err(CryptoError::InvalidNonce);
    }
    let mut nonce_bytes = Zeroizing::new([0u8; NONCE_LEN]);
    nonce_bytes.copy_from_slice(&nonce_raw);

    let ciphertext = Zeroizing::new(b64url_decode(ct_b64.as_bytes())?);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = Nonce::from(*nonce_bytes);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext.as_ref(),
                aad: AAD,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

/// Decrypt an encoded ciphertext string into a UTF-8 `String`.
///
/// This is a convenience wrapper around [`decrypt_bytes`].
///
/// # Errors
/// - Returns [`CryptoError::InvalidUtf8`] if the decrypted bytes are not valid UTF-8.
/// - See [`decrypt_bytes`] for format/key/authentication error cases.
pub fn decrypt<S: AsRef<str>>(encoded: S) -> Result<Zeroizing<String>, CryptoError> {
    let mut bytes = decrypt_bytes(encoded)?;
    let vec = std::mem::take(&mut *bytes);
    match String::from_utf8(vec) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            let mut b = e.into_bytes();
            b.zeroize();
            Err(CryptoError::InvalidUtf8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_types_implement_standard_traits() {
        fn assert_error<T: Error + Send + Sync + Clone + PartialEq + Eq + 'static>() {}
        assert_error::<Base64Error>();
        assert_error::<CryptoError>();

        let b64_err = CryptoError::from(Base64Error::InvalidLength);
        assert!(b64_err.source().is_some());
        assert!(b64_err.to_string().contains("base64 decode error"));

        assert!(CryptoError::KeyNotSet.source().is_none());
    }

    #[test]
    fn base64_url_safe_no_pad_rfc4648_vectors() {
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (raw, expected) in vectors {
            assert_eq!(b64url_encode(raw), *expected);
            assert_eq!(b64url_decode(expected.as_bytes()).unwrap(), *raw);
        }

        let url_chars = [0xfb_u8, 0xff, 0xbf];
        let enc = b64url_encode(&url_chars);
        assert_eq!(enc, "-_-_");
        assert_eq!(b64url_decode(enc.as_bytes()).unwrap(), url_chars);
    }

    #[test]
    fn base64_rejects_invalid_inputs() {
        assert_eq!(b64url_decode(b"a"), Err(Base64Error::InvalidLength));
        assert_eq!(
            b64url_decode(b"ab=c"),
            Err(Base64Error::InvalidByte {
                offset: 2,
                byte: b'='
            })
        );
        assert_eq!(
            b64url_decode(b"ab+c"),
            Err(Base64Error::InvalidByte {
                offset: 2,
                byte: b'+'
            })
        );
        assert_eq!(
            b64url_decode(b"AB"),
            Err(Base64Error::NonCanonicalTrailingBits)
        );
        assert_eq!(
            b64url_decode(b"AAB"),
            Err(Base64Error::NonCanonicalTrailingBits)
        );
    }

    #[test]
    fn encrypt_and_decrypt_round_trip_and_nonce_uniqueness() {
        let key = [0x42_u8; KEY_LEN];

        let enc1 = encrypt_bytes_with_key(&key, b"hello world").unwrap();
        let enc2 = encrypt_bytes_with_key(&key, b"hello world").unwrap();
        assert!(enc1.starts_with("v1:"));
        assert_ne!(enc1, enc2);

        assert_eq!(
            decrypt_bytes_with_key(&key, &enc1).unwrap().as_slice(),
            b"hello world"
        );
        assert_eq!(
            decrypt_bytes_with_key(&key, &enc2).unwrap().as_slice(),
            b"hello world"
        );

        let empty_enc = encrypt_bytes_with_key(&key, b"").unwrap();
        assert_eq!(
            decrypt_bytes_with_key(&key, &empty_enc).unwrap().as_slice(),
            b""
        );
    }

    #[test]
    fn decrypt_accepts_legacy_format() {
        let key = [0x11_u8; KEY_LEN];
        let v1 = encrypt_bytes_with_key(&key, b"legacy payload").unwrap();
        let legacy = v1.strip_prefix("v1:").unwrap();
        assert_eq!(
            decrypt_bytes_with_key(&key, legacy).unwrap().as_slice(),
            b"legacy payload"
        );
    }

    #[test]
    fn decrypt_rejects_bad_formats_wrong_key_and_tampering() {
        let key = [0x55_u8; KEY_LEN];
        let wrong_key = [0x66_u8; KEY_LEN];

        assert_eq!(
            decrypt_bytes_with_key(&key, "v2:a:b").unwrap_err(),
            CryptoError::InvalidFormat
        );
        assert_eq!(
            decrypt_bytes_with_key(&key, "v1:a:b:c").unwrap_err(),
            CryptoError::InvalidFormat
        );
        assert_eq!(
            decrypt_bytes_with_key(&key, "no_colon").unwrap_err(),
            CryptoError::InvalidFormat
        );
        assert_eq!(
            decrypt_bytes_with_key(&key, "v1::abc").unwrap_err(),
            CryptoError::InvalidFormat
        );

        // Short nonce (1 byte instead of 12).
        assert_eq!(
            decrypt_bytes_with_key(&key, "v1:AA:AAAA").unwrap_err(),
            CryptoError::InvalidNonce
        );

        let enc = encrypt_bytes_with_key(&key, b"secret").unwrap();
        assert_eq!(
            decrypt_bytes_with_key(&wrong_key, &enc).unwrap_err(),
            CryptoError::DecryptionFailed
        );

        // Flip a character in the ciphertext portion.
        let mut tampered = enc.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert_eq!(
            decrypt_bytes_with_key(&key, &tampered).unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }
}
