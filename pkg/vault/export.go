package vault

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// clearBytes securely clears sensitive data from memory
func clearBytesLocal(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// SecretExport contains all exported secrets encrypted with passphrase
type SecretExport struct {
	Version          string            `json:"version"`
	ExportTimestamp  time.Time         `json:"export_timestamp"`
	SecretCount      int               `json:"secret_count"`
	Secrets          []DecryptedSecret `json:"secrets,omitempty"`          // Only before encryption
	EncryptedSecrets string            `json:"encrypted_secrets,omitempty"` // After encryption
	Nonce            string            `json:"nonce,omitempty"`
	Salt             string            `json:"salt,omitempty"`
}

// DecryptedSecret represents a decrypted secret for export
type DecryptedSecret struct {
	SecretID  string            `json:"secret_id"`
	Value     string            `json:"value"`
	Version   int               `json:"version"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

const (
	ExportArgonTime    = 4
	ExportArgonMemory  = 256 * 1024 // 256 MB
	ExportArgonThreads = 4
	ExportSaltSize     = 32
)

// EncryptWithPassphrase encrypts the secrets with a passphrase
func (e *SecretExport) EncryptWithPassphrase(passphrase string) error {
	// Serialize secrets to JSON
	secretsJSON, err := json.Marshal(e.Secrets)
	if err != nil {
		return err
	}

	// Generate random salt
	salt := make([]byte, ExportSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}

	// Derive encryption key from passphrase
	encryptionKey := argon2.IDKey(
		[]byte(passphrase),
		salt,
		ExportArgonTime,
		ExportArgonMemory,
		ExportArgonThreads,
		32,
	)
	defer clearBytesLocal(encryptionKey)

	// Encrypt secrets
	aead, err := chacha20poly1305.NewX(encryptionKey)
	if err != nil {
		return err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}

	ciphertext := aead.Seal(nil, nonce, secretsJSON, nil)

	// Store encrypted data
	e.EncryptedSecrets = base64.StdEncoding.EncodeToString(ciphertext)
	e.Nonce = base64.StdEncoding.EncodeToString(nonce)
	e.Salt = base64.StdEncoding.EncodeToString(salt)

	// Clear plaintext secrets
	e.Secrets = nil

	return nil
}

// DecryptWithPassphrase decrypts the secrets with a passphrase
func (e *SecretExport) DecryptWithPassphrase(passphrase string) error {
	// Decode data
	salt, err := base64.StdEncoding.DecodeString(e.Salt)
	if err != nil {
		return errors.New("invalid salt")
	}

	nonce, err := base64.StdEncoding.DecodeString(e.Nonce)
	if err != nil {
		return errors.New("invalid nonce")
	}

	ciphertext, err := base64.StdEncoding.DecodeString(e.EncryptedSecrets)
	if err != nil {
		return errors.New("invalid encrypted data")
	}

	// Derive decryption key from passphrase
	decryptionKey := argon2.IDKey(
		[]byte(passphrase),
		salt,
		ExportArgonTime,
		ExportArgonMemory,
		ExportArgonThreads,
		32,
	)
	defer clearBytesLocal(decryptionKey)

	// Decrypt secrets
	aead, err := chacha20poly1305.NewX(decryptionKey)
	if err != nil {
		return err
	}

	secretsJSON, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return errors.New("decryption failed: invalid passphrase")
	}

	// Deserialize secrets
	var secrets []DecryptedSecret
	if err := json.Unmarshal(secretsJSON, &secrets); err != nil {
		return errors.New("invalid secrets data")
	}

	e.Secrets = secrets
	e.SecretCount = len(secrets)

	return nil
}

// ToJSON exports to JSON string
func (e *SecretExport) ToJSON() (string, error) {
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// FromJSON imports from JSON string
func SecretExportFromJSON(jsonData string) (*SecretExport, error) {
	var export SecretExport
	if err := json.Unmarshal([]byte(jsonData), &export); err != nil {
		return nil, err
	}
	return &export, nil
}
