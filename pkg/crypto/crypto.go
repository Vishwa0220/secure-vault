package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// Key sizes
	RootKeySize   = 32 // 256 bits
	VaultKeySize  = 32 // 256 bits
	SecretKeySize = 32 // 256 bits
	SaltSize      = 16 // Salt size for Argon2id
	NonceSize     = 24 // XChaCha20-Poly1305 nonce size

	// Hash size for audit log
	HashSize = 32 // BLAKE2b-256

	// Argon2id parameters (interactive)
	Argon2Time    = 2       // 2 iterations
	Argon2Memory  = 64 * 1024 // 64 MB
	Argon2Threads = 4       // 4 threads
)

// CryptoService provides cryptographic operations using ONLY standard crypto libraries
// Uses Argon2id, XChaCha20-Poly1305, and BLAKE2b
type CryptoService struct{}

// NewCryptoService creates a new crypto service
func NewCryptoService() *CryptoService {
	return &CryptoService{}
}

// DeriveRootKey derives a RootKey from passphrase using Argon2id
// This is called ONLY at unlock time, RootKey is never stored
func (c *CryptoService) DeriveRootKey(passphrase string, salt []byte) ([]byte, error) {
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("salt must be %d bytes", SaltSize)
	}

	// Use Argon2id
	rootKey := argon2.IDKey([]byte(passphrase), salt, Argon2Time, Argon2Memory, Argon2Threads, RootKeySize)
	return rootKey, nil
}

// GenerateSalt generates a random salt for password hashing
func (c *CryptoService) GenerateSalt() ([]byte, error) {
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

// GenerateVaultKey generates a random VaultKey
func (c *CryptoService) GenerateVaultKey() ([]byte, error) {
	vaultKey := make([]byte, VaultKeySize)
	if _, err := rand.Read(vaultKey); err != nil {
		return nil, err
	}
	return vaultKey, nil
}

// EncryptVaultKey encrypts the VaultKey with RootKey using XChaCha20-Poly1305
func (c *CryptoService) EncryptVaultKey(vaultKey, rootKey []byte) (ciphertext []byte, nonce []byte, err error) {
	if len(rootKey) != RootKeySize {
		return nil, nil, fmt.Errorf("rootKey must be %d bytes", RootKeySize)
	}

	// Create XChaCha20-Poly1305 AEAD
	aead, err := chacha20poly1305.NewX(rootKey)
	if err != nil {
		return nil, nil, err
	}

	// Generate random nonce
	nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}

	// Encrypt
	ciphertext = aead.Seal(nil, nonce, vaultKey, nil)

	return ciphertext, nonce, nil
}

// DecryptVaultKey decrypts the VaultKey using RootKey and XChaCha20-Poly1305
func (c *CryptoService) DecryptVaultKey(ciphertext, nonce, rootKey []byte) ([]byte, error) {
	if len(rootKey) != RootKeySize {
		return nil, fmt.Errorf("rootKey must be %d bytes", RootKeySize)
	}

	// Create XChaCha20-Poly1305 AEAD
	aead, err := chacha20poly1305.NewX(rootKey)
	if err != nil {
		return nil, err
	}

	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("nonce must be %d bytes", aead.NonceSize())
	}

	// Decrypt
	vaultKey, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("decryption failed: invalid passphrase or corrupted data")
	}

	return vaultKey, nil
}

// DeriveSecretKey derives a per-secret key using BLAKE2b as KDF
func (c *CryptoService) DeriveSecretKey(vaultKey []byte, secretID string, keyID uint64) ([]byte, error) {
	if len(vaultKey) != VaultKeySize {
		return nil, fmt.Errorf("vaultKey must be %d bytes", VaultKeySize)
	}

	// Use BLAKE2b as KDF with vault key as key and secretID+keyID as input
	h, err := blake2b.New256(vaultKey)
	if err != nil {
		return nil, err
	}

	// Write secret ID
	h.Write([]byte(secretID))

	// Write key ID (8 bytes)
	keyIDBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(keyIDBytes, keyID)
	h.Write(keyIDBytes)

	return h.Sum(nil), nil
}

// EncryptSecret encrypts a secret using XChaCha20-Poly1305
func (c *CryptoService) EncryptSecret(plaintext, secretKey []byte, additionalData []byte) (ciphertext []byte, nonce []byte, err error) {
	if len(secretKey) != SecretKeySize {
		return nil, nil, fmt.Errorf("secretKey must be %d bytes", SecretKeySize)
	}

	// Create XChaCha20-Poly1305 AEAD
	aead, err := chacha20poly1305.NewX(secretKey)
	if err != nil {
		return nil, nil, err
	}

	// Generate random nonce
	nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}

	// Encrypt with additional data
	ciphertext = aead.Seal(nil, nonce, plaintext, additionalData)

	return ciphertext, nonce, nil
}

// DecryptSecret decrypts a secret using XChaCha20-Poly1305
func (c *CryptoService) DecryptSecret(ciphertext, nonce, secretKey []byte, additionalData []byte) ([]byte, error) {
	if len(secretKey) != SecretKeySize {
		return nil, fmt.Errorf("secretKey must be %d bytes", SecretKeySize)
	}

	// Create XChaCha20-Poly1305 AEAD
	aead, err := chacha20poly1305.NewX(secretKey)
	if err != nil {
		return nil, err
	}

	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("nonce must be %d bytes", aead.NonceSize())
	}

	// Decrypt with additional data
	plaintext, err := aead.Open(nil, nonce, ciphertext, additionalData)
	if err != nil {
		return nil, errors.New("decryption failed")
	}

	return plaintext, nil
}

// HashAuditEntry creates a hash for audit log chaining using BLAKE2b
func (c *CryptoService) HashAuditEntry(data []byte, previousHash []byte) ([]byte, error) {
	// Combine previous hash with current data for chaining
	combined := append(previousHash, data...)

	// Use BLAKE2b-256
	hash := blake2b.Sum256(combined)

	return hash[:], nil
}

// EncodeBase64 encodes bytes to base64 for storage
func (c *CryptoService) EncodeBase64(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// DecodeBase64 decodes base64 string to bytes
func (c *CryptoService) DecodeBase64(encoded string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(encoded)
}
