package models

import (
	"time"
)

// VaultMetadata stores the encrypted vault key and salt
// The VaultKey is NEVER stored in plaintext
type VaultMetadata struct {
	ID                string    `bson:"_id" json:"id"`
	EncryptedVaultKey string    `bson:"encrypted_vault_key" json:"encrypted_vault_key"` // Base64 encoded
	VaultKeyNonce     string    `bson:"vault_key_nonce" json:"vault_key_nonce"`         // Base64 encoded
	Salt              string    `bson:"salt" json:"salt"`                               // Base64 encoded, for Argon2id
	Initialized       bool      `bson:"initialized" json:"initialized"`
	EnterpriseMode    bool      `bson:"enterprise_mode" json:"enterprise_mode"`             // Uses Shamir shares instead of passphrase
	ShareCount        int       `bson:"share_count,omitempty" json:"share_count,omitempty"` // Total number of Shamir shares (N)
	Threshold         int       `bson:"threshold,omitempty" json:"threshold,omitempty"`     // Required shares to unlock (M)
	CreatedAt         time.Time `bson:"created_at" json:"created_at"`
	LastUnlockedAt    time.Time `bson:"last_unlocked_at" json:"last_unlocked_at"`
}

// SecretVersion represents a single version of a secret
type SecretVersion struct {
	Version        int       `bson:"version" json:"version"`
	EncryptedData  string    `bson:"encrypted_data" json:"encrypted_data"` // Base64 encoded ciphertext
	Nonce          string    `bson:"nonce" json:"nonce"`                   // Base64 encoded nonce
	KeyID          uint64    `bson:"key_id" json:"key_id"`                 // Used for KDF derivation
	CreatedAt      time.Time `bson:"created_at" json:"created_at"`
	RotatedAt      time.Time `bson:"rotated_at,omitempty" json:"rotated_at,omitempty"`
	Active         bool      `bson:"active" json:"active"`                                         // Is this version active?
	GracePeriodEnd time.Time `bson:"grace_period_end,omitempty" json:"grace_period_end,omitempty"` // When grace period ends
}

// Secret represents a secret with versioning and rotation support
// All versions are stored encrypted, no plaintext ever touches disk
type Secret struct {
	ID                 string            `bson:"_id" json:"id"`            // Secret name/ID
	Versions           []SecretVersion   `bson:"versions" json:"versions"` // All versions (encrypted)
	CurrentVersion     int               `bson:"current_version" json:"current_version"`
	RotationInProgress bool              `bson:"rotation_in_progress" json:"rotation_in_progress"`
	CreatedAt          time.Time         `bson:"created_at" json:"created_at"`
	UpdatedAt          time.Time         `bson:"updated_at" json:"updated_at"`
	Metadata           map[string]string `bson:"metadata,omitempty" json:"metadata,omitempty"` // Optional metadata
}

// AuditLogEntry represents a single audit log entry with hash chaining
// Uses crypto_generichash for integrity verification
type AuditLogEntry struct {
	ID           string                 `bson:"_id" json:"id"` // Unique entry ID
	Timestamp    time.Time              `bson:"timestamp" json:"timestamp"`
	Action       string                 `bson:"action" json:"action"`                           // init, unlock, put, get, rotate, backup, verify-audit
	SecretID     string                 `bson:"secret_id,omitempty" json:"secret_id,omitempty"` // Which secret (if applicable)
	Version      int                    `bson:"version,omitempty" json:"version,omitempty"`     // Secret version (if applicable)
	Success      bool                   `bson:"success" json:"success"`
	ErrorMessage string                 `bson:"error_message,omitempty" json:"error_message,omitempty"`
	Details      map[string]interface{} `bson:"details,omitempty" json:"details,omitempty"`
	PreviousHash string                 `bson:"previous_hash" json:"previous_hash"` // Hash of previous entry (Base64)
	CurrentHash  string                 `bson:"current_hash" json:"current_hash"`   // Hash of this entry (Base64)
}

// BackupData represents the structure of a backup file
// Contains ONLY encrypted data, useless without passphrase
type BackupData struct {
	Version         string          `json:"version"`
	VaultMetadata   VaultMetadata   `json:"vault_metadata"`
	Secrets         []Secret        `json:"secrets"`
	AuditLog        []AuditLogEntry `json:"audit_log"`
	BackupTimestamp time.Time       `json:"backup_timestamp"`
}
