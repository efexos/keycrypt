# keycrypt

[![Crates.io](https://img.shields.io/crates/v/keycrypt.svg)](https://crates.io/crates/keycrypt)
[![Docs.rs](https://docs.rs/keycrypt/badge.svg)](https://docs.rs/keycrypt)
[![License](https://img.shields.io/crates/l/keycrypt.svg)](#license)

AES-256-GCM authenticated encryption helpers backed by the OS keychain.

`keycrypt` generates and stores a 32-byte master key in the system keychain via
[`keyring`](https://crates.io/crates/keyring) and uses it to encrypt and decrypt
strings or raw bytes with `AES-256-GCM`. Encryption auto-initializes the master
key on first use, while decryption never auto-initializes and returns
`CryptoError::KeyNotSet` if the key is missing.

## Features

- **Minimal audited dependencies**: Uses `aes-gcm`, `zeroize`, and `keyring` with built-in RFC 4648 URL-safe Base64 and standard error implementations (no `thiserror` or `base64` crate dependencies)
- **AES-256-GCM** authenticated encryption (confidentiality and integrity)
- **Fresh 12-byte random nonce** generated via the OS RNG for every encryption
- **Fixed domain-separation AAD** (`keycrypt:crypto:v1`)
- **OS keychain key storage** (no `.env` keys or plaintext key files on disk)
- **Auto-init on encrypt, strict on decrypt** (`decrypt` / `decrypt_bytes` never create a new key)
- **Zeroized sensitive memory** using `zeroize::Zeroizing` for loaded keys and decrypted outputs
- **Versioned portable ASCII format**:
  - Current: `v1:nonce_b64:ciphertext_b64`
  - Legacy accepted: `nonce_b64:ciphertext_b64`

## Installation

Add `keycrypt` to your `Cargo.toml`:

```toml
[dependencies]
keycrypt = "0.3.0"
```

Or run:

```sh
cargo add keycrypt
```

> **Note:** This crate uses Rust edition `2024`.

## Quick Start

### Encrypt and decrypt UTF-8 strings

```rust
use keycrypt::{decrypt, encrypt};

fn main() -> Result<(), keycrypt::CryptoError> {
    let enc = encrypt("hello")?;
    let dec = decrypt(&enc)?;
    assert_eq!(dec.as_str(), "hello");
    Ok(())
}
```

### Encrypt and decrypt raw bytes

```rust
use keycrypt::{decrypt_bytes, encrypt_bytes};

fn main() -> Result<(), keycrypt::CryptoError> {
    let raw = b"\x00\x01\x02\xff";
    let enc = encrypt_bytes(raw)?;
    let dec = decrypt_bytes(&enc)?;
    assert_eq!(dec.as_slice(), raw);
    Ok(())
}
```

### Pre-initializing or checking the keychain key

```rust
use keycrypt::{has_keychain_key, init_keychain_key};

fn main() -> Result<(), keycrypt::CryptoError> {
    if !has_keychain_key()? {
        init_keychain_key()?;
    }
    Ok(())
}
```

## Keychain Behavior

The 32-byte master key is encoded as URL-safe Base64 (no padding) and stored
using `keyring` (v4 `v1` API) under:

- **Service:** `keycrypt`
- **Account:** `crypto_key_v1`

| OS | Keychain Backend |
| :--- | :--- |
| **macOS** | Apple Keychain |
| **Windows** | Windows Credential Manager |
| **Linux** | Secret Service |

## Ciphertext Format & AAD

Encrypted payloads are ASCII strings using URL-safe Base64 without padding:

- **Current format:** `v1:nonce_b64:ciphertext_b64`
- **Legacy format (still accepted on decrypt):** `nonce_b64:ciphertext_b64`

All operations bind to the fixed Associated Authenticated Data (AAD):

```text
keycrypt:crypto:v1
```

## Error Handling

All functions return `Result<_, CryptoError>`:

| Variant | Meaning |
| :--- | :--- |
| `KeyNotSet` | No key exists in the OS keychain during decryption |
| `Keychain(String)` | Keychain read/write or backend failure |
| `Randomness(String)` | OS random number generator failure |
| `InvalidFormat` | Input string is not `v1:nonce:ciphertext` or `nonce:ciphertext` |
| `InvalidNonce` | Decoded nonce is not 12 bytes |
| `Base64(Base64Error)` | Built-in URL-safe Base64 decoding failed |
| `InvalidStoredKey` | Existing keychain entry is not 32 bytes after decoding |
| `EncryptionFailed` | AES-GCM encryption failure |
| `DecryptionFailed` | Authentication failed (wrong key, corrupted data, or AAD mismatch) |
| `InvalidUtf8` | Decrypted bytes are not valid UTF-8 (when calling `decrypt`) |

## Security Notes

- Decryption failures return a generic `CryptoError::DecryptionFailed` error to avoid leaking verification details.
- Keys and decrypted plaintexts are wrapped in `Zeroizing` to reduce in-memory linger time on a best-effort basis.
- See [SECURITY.md](SECURITY.md) for the full threat model, rotation guidance, and vulnerability reporting instructions.

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
