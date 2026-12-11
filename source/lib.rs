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
//! - [`encrypt`] / [`decrypt`] for UTF-8 strings (decrypt returns Zeroizing<String>)
//! - [`encrypt_bytes`] / [`decrypt_bytes`] for raw bytes (decrypt_bytes returns Zeroizing<Vec<u8>>)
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
//! ```rust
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
//! ```rust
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
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use thiserror::Error;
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

/// Errors returned by this crate.
///
/// Notes:
/// - Decryption failures are intentionally generic (see [`CryptoError::DecryptionFailed`]) to avoid
///   leaking details useful for oracle-style attacks.
/// - Some errors are “format” errors (bad input string), others are environment errors (keychain),
///   and others are cryptographic failures (auth/tag mismatch).
#[derive(Debug, Error)]
pub enum CryptoError {
    /// The key does not exist in the OS keychain.
    ///
    /// This is expected if you call [`decrypt`] / [`decrypt_bytes`] before any successful
    /// call to [`encrypt`] / [`encrypt_bytes`] (or before [`init_keychain_key`]).
    #[error("key not set in system keychain (call init_keychain_key() first, or encrypt() once)")]
    KeyNotSet,

    /// A keychain operation failed (read/write/permission/backing service failure).
    #[error("keychain error: {0}")]
    Keychain(String),

    /// The operating system random number generator failed.
    #[error("random number generator error: {0}")]
    Randomness(String),

    /// The encrypted payload string was not in a recognized format.
    ///
    /// Expected:
    /// - `v1:nonce:ciphertext` (current)
    /// - `nonce:ciphertext` (legacy)
    #[error(
        "invalid encrypted payload format (expected 'v1:nonce:ciphertext' or legacy 'nonce:ciphertext')"
    )]
    InvalidFormat,

    /// The decoded nonce length was not `12` bytes (AES-GCM standard).
    #[error("invalid nonce")]
    InvalidNonce,

    /// Base64 decoding failed.
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    /// The stored key existed but was not the correct size (must be 32 bytes after decoding).
    ///
    /// This can happen if the keychain entry is corrupted or replaced.
    #[error("stored key is invalid")]
    InvalidStoredKey,

    /// Encryption failed.
    ///
    /// In practice this is rare and usually indicates an internal library failure.
    #[error("encryption failed")]
    EncryptionFailed,

    /// Decryption failed.
    ///
    /// This occurs when:
    /// - the wrong key is used,
    /// - the ciphertext is corrupted,
    /// - the authentication tag does not verify,
    /// - the AAD does not match.
    #[error("decryption failed (wrong key, corrupted data, or tampering)")]
    DecryptionFailed,

    /// Decrypted bytes were not valid UTF-8 when calling [`decrypt`].
    #[error("decrypted plaintext was not valid UTF-8")]
    InvalidUtf8,
}

fn keyring_entry() -> Result<keyring::Entry, CryptoError> {
    keyring::Entry::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
        .map_err(|e| CryptoError::Keychain(e.to_string()))
}

fn load_key_from_keychain() -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, CryptoError> {
    let entry = keyring_entry()?;

    match entry.get_password() {
        Ok(s) => {
            let mut bytes = URL_SAFE_NO_PAD.decode(s.as_bytes())?;
            if bytes.len() != KEY_LEN {
                bytes.zeroize();
                return Err(CryptoError::InvalidStoredKey);
            }
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            key.as_mut().copy_from_slice(&bytes);
            bytes.zeroize();
            Ok(Some(key))
        }
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(CryptoError::Keychain(e.to_string())),
    }
}

fn store_key_to_keychain(key: &[u8; KEY_LEN]) -> Result<(), CryptoError> {
    let entry = keyring_entry()?;
    let encoded = URL_SAFE_NO_PAD.encode(key);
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

    let key = <[u8; KEY_LEN] as Generate>::try_generate()
        .map_err(|e| CryptoError::Randomness(e.to_string()))?;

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
/// ```rust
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
    let cipher =
        Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::EncryptionFailed)?;

    let nonce_bytes = <[u8; NONCE_LEN] as Generate>::try_generate()
        .map_err(|e| CryptoError::Randomness(e.to_string()))?;

    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad: AAD,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce_bytes);
    let ct_b64 = URL_SAFE_NO_PAD.encode(ciphertext);

    // NEW: versioned format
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
/// ```rust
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
/// ```rust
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
    let s = encoded.as_ref();

    // Accept either:
    // - "v1:nonce:ct" (new)
    // - "nonce:ct"    (legacy)
    let prefix = "v1:";
    let (nonce_b64, ct_b64) = if let Some(rest) = s.strip_prefix(prefix) {
        let mut it = rest.splitn(2, SEP);
        let n = it.next().ok_or(CryptoError::InvalidFormat)?;
        let c = it.next().ok_or(CryptoError::InvalidFormat)?;
        (n, c)
    } else {
        let (n, c) = s.split_once(SEP).ok_or(CryptoError::InvalidFormat)?;
        (n, c)
    };

    let mut nonce_raw = URL_SAFE_NO_PAD.decode(nonce_b64.as_bytes())?;
    if nonce_raw.len() != NONCE_LEN {
        return Err(CryptoError::InvalidNonce);
    }
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&nonce_raw);
    nonce_raw.zeroize();

    let mut ciphertext = URL_SAFE_NO_PAD.decode(ct_b64.as_bytes())?;
    let key = get_key_for_decrypt()?;
    let cipher =
        Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = Nonce::from(nonce_bytes);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext.as_ref(),
                aad: AAD,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    ciphertext.zeroize();
    nonce_bytes.zeroize();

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
