package keystore

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// ExportData contains encrypted master key for backup/restore
type ExportData struct {
	Version          string    `json:"version"`
	EncryptedKey     string    `json:"encrypted_key"`
	Nonce            string    `json:"nonce"`
	Salt             string    `json:"salt"`
	ExportTimestamp  time.Time `json:"export_timestamp"`
	KeyIteration     uint64    `json:"key_iteration,omitempty"`
	RotationInterval string    `json:"rotation_interval,omitempty"`
}

const (
	ExportVersion      = "1.0"
	ArgonTime          = 4        // Higher security for export
	ArgonMemory        = 256 * 1024 // 256 MB
	ArgonThreads       = 4
	SaltSize           = 32
)

// ExportWithPassphrase exports the master key encrypted with a passphrase
// This allows backup/restore and emergency access
func (d *DistributedKeyStore) ExportWithPassphrase(passphrase string, keyIteration uint64, rotationInterval time.Duration) (*ExportData, error) {
	if !d.isUnlocked {
		return nil, ErrKeystoreLocked
	}

	// Generate random salt
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	// Derive encryption key from passphrase using Argon2id
	encryptionKey := argon2.IDKey(
		[]byte(passphrase),
		salt,
		ArgonTime,
		ArgonMemory,
		ArgonThreads,
		32,
	)
	defer clearBytes(encryptionKey)

	// Encrypt master key
	aead, err := chacha20poly1305.NewX(encryptionKey)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	ciphertext := aead.Seal(nil, nonce, d.masterKey, nil)

	export := &ExportData{
		Version:          ExportVersion,
		EncryptedKey:     base64.StdEncoding.EncodeToString(ciphertext),
		Nonce:            base64.StdEncoding.EncodeToString(nonce),
		Salt:             base64.StdEncoding.EncodeToString(salt),
		ExportTimestamp:  time.Now(),
		KeyIteration:     keyIteration,
		RotationInterval: rotationInterval.String(),
	}

	return export, nil
}

// ImportFromPassphrase imports master key from passphrase-protected export
// This allows restoring vault on new environment
func (d *DistributedKeyStore) ImportFromPassphrase(export *ExportData, passphrase string) error {
	// Decode data
	salt, err := base64.StdEncoding.DecodeString(export.Salt)
	if err != nil {
		return errors.New("invalid salt")
	}

	nonce, err := base64.StdEncoding.DecodeString(export.Nonce)
	if err != nil {
		return errors.New("invalid nonce")
	}

	ciphertext, err := base64.StdEncoding.DecodeString(export.EncryptedKey)
	if err != nil {
		return errors.New("invalid encrypted key")
	}

	// Derive decryption key from passphrase
	decryptionKey := argon2.IDKey(
		[]byte(passphrase),
		salt,
		ArgonTime,
		ArgonMemory,
		ArgonThreads,
		32,
	)
	defer clearBytes(decryptionKey)

	// Decrypt master key
	aead, err := chacha20poly1305.NewX(decryptionKey)
	if err != nil {
		return err
	}

	masterKey, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return errors.New("decryption failed: invalid passphrase")
	}

	if len(masterKey) != 32 {
		clearBytes(masterKey)
		return errors.New("invalid master key length")
	}

	// XOR-split and redistribute master key
	fragments := d.xorSplit(masterKey, len(d.fragments))

	// Encrypt and store each fragment
	for i, fragment := range fragments {
		encrypted, err := d.encryptFragment(fragment)
		if err != nil {
			clearBytes(masterKey)
			return fmt.Errorf("failed to encrypt fragment %d: %w", i+1, err)
		}

		if err := d.storeFragment(d.fragments[i], encrypted); err != nil {
			clearBytes(masterKey)
			return fmt.Errorf("failed to store fragment %d: %w", i+1, err)
		}

		// Clear fragment
		clearBytes(fragment)
	}

	// Store master key in memory
	d.masterKey = masterKey
	d.isUnlocked = true

	return nil
}

// ExportToJSON exports data as JSON string
func (e *ExportData) ExportToJSON() (string, error) {
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ImportFromJSON imports data from JSON string
func ImportFromJSON(jsonData string) (*ExportData, error) {
	var export ExportData
	if err := json.Unmarshal([]byte(jsonData), &export); err != nil {
		return nil, err
	}

	if export.Version != ExportVersion {
		return nil, errors.New("unsupported export version")
	}

	return &export, nil
}

// clearBytes securely clears sensitive data from memory
func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
