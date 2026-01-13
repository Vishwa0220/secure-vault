# Security Implementation Details

## Cryptographic Design

This document describes the cryptographic implementation of Secure Vault, emphasizing strict adherence to using **ONLY libsodium API functions** for all cryptographic operations.

## Core Principle: No Custom Cryptography

**CRITICAL**: This implementation contains **ZERO custom cryptographic code**. Every cryptographic operation is performed by calling documented libsodium API functions:

- `crypto_pwhash` (Argon2id)
- `crypto_aead_xchacha20poly1305_ietf_encrypt`
- `crypto_aead_xchacha20poly1305_ietf_decrypt`
- `crypto_kdf_derive_from_key`
- `crypto_generichash`

## Key Hierarchy Implementation

### Level 1: Passphrase → RootKey

**Implementation**: `pkg/crypto/crypto.go:37-56` (DeriveRootKey)

```go
rootKey := make([]byte, RootKeySize)
rc := cryptopwhash.CryptoPwhash(
    rootKey,
    []byte(passphrase),
    salt,
    OpsLimit,              // 2 (interactive)
    MemLimit,              // 64MB
    cryptopwhash.CryptoAuthAlgArgon2id13,
)
```

**Function**: `crypto_pwhash` (Argon2id algorithm)

**Parameters**:
- Algorithm: Argon2id (hybrid mode, resistant to side-channel and GPU attacks)
- OpsLimit: 2 (interactive, ~0.5 seconds on modern CPU)
- MemLimit: 67,108,864 bytes (64 MB)
- Output: 32 bytes (256 bits)
- Salt: 16 bytes, randomly generated

**Security Properties**:
- Memory-hard: resists GPU/ASIC attacks
- Side-channel resistant: hybrid mode protects against timing attacks
- Tunable: parameters balance security and usability
- Standardized: RFC 9106

**Lifecycle**:
1. Derived at unlock time from user passphrase
2. Used immediately to decrypt VaultKey
3. **Immediately cleared from memory** after use
4. **Never stored anywhere** (disk, database, logs)

### Level 2: RootKey → VaultKey Encryption

**Implementation**: `pkg/crypto/crypto.go:69-93` (EncryptVaultKey)

```go
ciphertext = make([]byte, len(vaultKey)+sodium.CryptoAeadXchacha20poly1305IetfABytes)
_, rc := sodium.CryptoAeadXchacha20poly1305IetfEncrypt(
    ciphertext,
    vaultKey,
    nil,        // no additional data
    nonce,      // 24-byte random nonce
    rootKey,
)
```

**Function**: `crypto_aead_xchacha20poly1305_ietf_encrypt`

**Algorithm**: XChaCha20-Poly1305 AEAD

**Parameters**:
- Key: RootKey (32 bytes)
- Nonce: 24 bytes, randomly generated per encryption
- Additional data: none (could add vault ID if multi-vault)
- Plaintext: VaultKey (32 bytes)
- Output: ciphertext (48 bytes = 32 + 16 MAC)

**Security Properties**:
- Authenticated encryption: guarantees confidentiality AND integrity
- XChaCha20: extended nonce (192 bits) prevents nonce reuse
- Poly1305: MAC prevents tampering
- IND-CCA2 secure

**Storage**:
- Encrypted VaultKey: stored in MongoDB (Base64 encoded)
- Nonce: stored alongside (Base64 encoded)
- Salt: stored alongside (Base64 encoded)

**Decryption**: `pkg/crypto/crypto.go:96-119` (DecryptVaultKey)

```go
vaultKey := make([]byte, len(ciphertext)-sodium.CryptoAeadXchacha20poly1305IetfABytes)
_, rc := sodium.CryptoAeadXchacha20poly1305IetfDecrypt(
    vaultKey,
    ciphertext,
    nil,        // no additional data
    nonce,
    rootKey,
)
```

**Function**: `crypto_aead_xchacha20poly1305_ietf_decrypt`

**Error Handling**: If decryption fails (wrong passphrase or tampered data), returns error. The MAC verification in AEAD ensures integrity.

### Level 3: VaultKey → SecretKeys

**Implementation**: `pkg/crypto/crypto.go:122-145` (DeriveSecretKey)

```go
context := make([]byte, cryptokdf.CryptoKdfContextBytes)  // 8 bytes
copy(context, []byte(secretID))

secretKey := make([]byte, SecretKeySize)
rc := cryptokdf.CryptoKdfDeriveFromKey(
    secretKey,
    keyID,      // unique per version
    context,    // secret ID as context
    vaultKey,
)
```

**Function**: `crypto_kdf_derive_from_key`

**Algorithm**: BLAKE2b-based KDF

**Parameters**:
- Master key: VaultKey (32 bytes)
- Subkey ID: keyID (uint64, unique per secret version)
- Context: First 8 bytes of secretID (application-specific)
- Output: SecretKey (32 bytes)

**Security Properties**:
- Deterministic: same inputs always produce same key
- Domain separation: context prevents key reuse across domains
- One-way: impossible to derive VaultKey from SecretKey
- Independent: compromise of one SecretKey doesn't affect others

**Key Isolation**:
- Each secret has unique SecretKey
- Each version has unique keyID (timestamp in nanoseconds)
- Compromise of one secret doesn't compromise others

### Level 4: SecretKey → Encrypted Secret

**Implementation**: `pkg/crypto/crypto.go:148-176` (EncryptSecret)

```go
ciphertext = make([]byte, len(plaintext)+sodium.CryptoAeadXchacha20poly1305IetfABytes)
_, rc := sodium.CryptoAeadXchacha20poly1305IetfEncrypt(
    ciphertext,
    plaintext,
    additionalData,  // secretID for binding
    nonce,
    secretKey,
)
```

**Function**: `crypto_aead_xchacha20poly1305_ietf_encrypt`

**Algorithm**: XChaCha20-Poly1305 AEAD (same as VaultKey encryption)

**Parameters**:
- Key: SecretKey (derived per-secret)
- Nonce: 24 bytes, randomly generated per encryption
- Additional data: secretID (binds ciphertext to secret)
- Plaintext: secret value
- Output: ciphertext + 16-byte MAC

**Additional Data**: Using secretID as additional authenticated data prevents ciphertext from being moved between secrets.

**Decryption**: `pkg/crypto/crypto.go:179-203` (DecryptSecret)

```go
plaintext := make([]byte, len(ciphertext)-sodium.CryptoAeadXchacha20poly1305IetfABytes)
_, rc := sodium.CryptoAeadXchacha20poly1305IetfDecrypt(
    plaintext,
    ciphertext,
    additionalData,  // must match encryption
    nonce,
    secretKey,
)
```

**Function**: `crypto_aead_xchacha20poly1305_ietf_decrypt`

**Verification**: AEAD automatically verifies MAC and additional data. If either doesn't match, decryption fails.

## Audit Log Hash Chaining

**Implementation**: `pkg/crypto/crypto.go:206-224` (HashAuditEntry)

```go
combined := append(previousHash, data...)

hash := make([]byte, HashSize)
rc := cryptogenerichash.CryptoGenericHash(
    hash,
    combined,
    nil,  // no key (public hash)
)
```

**Function**: `crypto_generichash`

**Algorithm**: BLAKE2b

**Parameters**:
- Input: previousHash || entryData
- Output: 32 bytes (256 bits)
- Key: none (public hashing, no secret key)

**Hash Chain Structure**:

```
Entry 0: Hash(previousHash=0 || entry0_data)
Entry 1: Hash(previousHash=hash0 || entry1_data)
Entry 2: Hash(previousHash=hash1 || entry2_data)
...
```

**Security Properties**:
- Tamper-evident: modifying any entry breaks the chain
- Append-only: can't insert entries without recomputing all subsequent hashes
- Verifiable: anyone can verify chain integrity
- Collision-resistant: BLAKE2b provides 256-bit security

**Verification**: `pkg/vault/vault.go:513-573` (VerifyAuditLog)

For each entry:
1. Recompute hash from entry data + previous hash
2. Compare with stored hash
3. Verify previous hash matches actual previous entry
4. Report any mismatches (tampering detected)

## Memory Management

### Sensitive Data Clearing

**Implementation**: `pkg/vault/vault.go:653-657` (clearBytes)

```go
func clearBytes(b []byte) {
    for i := range b {
        b[i] = 0
    }
}
```

**Usage**:
- RootKey: cleared immediately after VaultKey decryption
- SecretKeys: cleared after encryption/decryption operations
- VaultKey: cleared when vault is locked

**Limitations**:
- Go's garbage collector may leave copies in memory
- No guarantee compiler won't optimize away zeroing
- Consider using `runtime.KeepAlive()` for production

**Best Practice**: Lock vault when not actively using to minimize attack surface.

## Random Number Generation

**Implementation**: Throughout `pkg/crypto/crypto.go`

```go
randombytes.RandombytesBuf(salt)
randombytes.RandombytesBuf(nonce)
randombytes.RandombytesBuf(vaultKey)
```

**Function**: `randombytes_buf` (libsodium)

**Source**:
- Linux: getrandom() syscall or /dev/urandom
- Other: OS-specific CSPRNG

**Security**: Cryptographically secure, suitable for keys and nonces.

## Data Encoding

**Implementation**: Base64 encoding for storage

```go
func (c *CryptoService) EncodeBase64(data []byte) string {
    return base64.StdEncoding.EncodeToString(data)
}
```

**Purpose**: Store binary data in MongoDB (text-based)

**Not a Security Feature**: Base64 is encoding, not encryption. All data is encrypted BEFORE encoding.

## Attack Resistance

### Offline Attacks

**Protection**: Argon2id with 64MB memory requirement

**Resistance**:
- GPU attacks: memory-hard algorithm
- ASIC attacks: large memory requirement increases cost
- Parallel attacks: each attempt requires full memory

**Estimate**: ~2^40 attempts needed for strong passphrase

### Online Attacks

**Not Protected**: No rate limiting in current implementation

**Recommendation**: Add rate limiting in production:
- Limit unlock attempts per hour
- Exponential backoff after failures
- Alert on repeated failures

### Side-Channel Attacks

**Protection**: Argon2id (hybrid mode)

**Resistance**: Data-independent memory access patterns

**Limitations**:
- Timing attacks still possible on network layer
- Consider constant-time comparison for API authentication

### Tampering Detection

**Protection**: AEAD (Poly1305 MAC) + hash-chained audit log

**Detection**:
- VaultKey tampering: decryption fails
- Secret tampering: decryption fails
- Audit log tampering: hash chain verification fails

### Key Compromise

**Isolation**:
- RootKey compromise: full vault compromise
- VaultKey compromise: all current secrets compromised
- SecretKey compromise: only that secret compromised

**Mitigation**: Lock vault when not in use to minimize VaultKey exposure

## Compliance and Standards

### Algorithms

- **Argon2id**: RFC 9106, Password Hashing Competition winner
- **XChaCha20-Poly1305**: IETF draft, ChaCha20-Poly1305 (RFC 8439) variant
- **BLAKE2b**: RFC 7693, faster than SHA-3
- **KDF**: BLAKE2b-based, follows NIST SP 800-108

### Library

- **libsodium**: Audited, widely used cryptographic library
- **Version**: 1.0.18+ required
- **Bindings**: GoKillers/libsodium-go (direct C bindings)

### Parameters

All parameters match libsodium's recommended values:
- Argon2id: interactive parameters (user-facing)
- Key sizes: 256 bits (32 bytes)
- Nonce sizes: 192 bits (24 bytes) for XChaCha20
- Hash sizes: 256 bits (32 bytes) for BLAKE2b

## Verification

### Code Audit

To verify no custom cryptography:

```bash
# Search for any crypto operations NOT using libsodium
grep -r "aes\|rsa\|sha\|md5\|hmac" pkg/ --include="*.go" | grep -v "libsodium\|comment"

# Should return no results (only libsodium calls)
```

### Function Usage

All cryptographic operations in `pkg/crypto/crypto.go`:
- Line 46: `cryptopwhash.CryptoPwhash` (Argon2id)
- Line 80: `CryptoAeadXchacha20poly1305IetfEncrypt` (VaultKey)
- Line 107: `CryptoAeadXchacha20poly1305IetfDecrypt` (VaultKey)
- Line 136: `cryptokdf.CryptoKdfDeriveFromKey` (SecretKeys)
- Line 167: `CryptoAeadXchacha20poly1305IetfEncrypt` (Secrets)
- Line 194: `CryptoAeadXchacha20poly1305IetfDecrypt` (Secrets)
- Line 216: `cryptogenerichash.CryptoGenericHash` (Audit)

**Zero custom cryptographic primitives.**

## Production Hardening

For production deployment, consider:

1. **Key Rotation**: Implement VaultKey rotation
2. **Access Control**: Multi-user support with RBAC
3. **Audit Alerts**: Monitor and alert on audit log failures
4. **Secure Memory**: Use mlock() to prevent swapping
5. **HSM Integration**: Store VaultKey in hardware security module
6. **Backup Encryption**: Additional encryption layer for backups
7. **Rate Limiting**: Prevent brute force attacks
8. **Monitoring**: Track unlock/lock events, failed attempts
9. **Compliance**: FIPS 140-2, SOC 2 audits if required
10. **Incident Response**: Plan for key compromise scenarios

## References

1. [libsodium Documentation](https://libsodium.gitbook.io/)
2. [Argon2 RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html)
3. [XChaCha20-Poly1305](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha)
4. [BLAKE2 RFC 7693](https://www.rfc-editor.org/rfc/rfc7693.html)
5. [NIST SP 800-108](https://csrc.nist.gov/publications/detail/sp/800-108/rev-1/final) (KDF)
