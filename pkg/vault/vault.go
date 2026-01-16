package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"secure-vault/pkg/crypto"
	"secure-vault/pkg/models"
	"secure-vault/pkg/shamir"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const (
	VaultMetadataID         = "vault_metadata"
	DefaultGracePeriodHours = 24
	DefaultShareCount       = 9
	DefaultThreshold        = 5
)

var (
	ErrVaultNotInitialized = errors.New("vault not initialized")
	ErrVaultNotUnlocked    = errors.New("vault not unlocked")
	ErrVaultAlreadyInit    = errors.New("vault already initialized")
	ErrSecretNotFound      = errors.New("secret not found")
	ErrInvalidPassphrase   = errors.New("invalid passphrase")
	ErrInvalidShares       = errors.New("invalid or insufficient shares")
)

// VaultService manages the secret vault with strict key hierarchy
// RootKey → VaultKey → SecretKeys
// RootKey: derived at unlock, never stored
// VaultKey: stored encrypted, decrypted at unlock, kept in memory
// SecretKeys: derived per-secret using crypto_kdf_derive_from_key
type VaultService struct {
	crypto     *crypto.CryptoService
	shamir     *shamir.ShamirService
	db         *mongo.Database
	vaultKey   []byte // In-memory only, cleared on lock
	isUnlocked bool
}

// NewVaultService creates a new vault service
func NewVaultService(mongoURI, dbName string) (*VaultService, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := mongo.Connect(ctx, options.Client().ApplyURI(mongoURI))
	if err != nil {
		return nil, fmt.Errorf("failed to connect to MongoDB: %w", err)
	}

	// Ping to verify connection
	if err := client.Ping(ctx, nil); err != nil {
		return nil, fmt.Errorf("failed to ping MongoDB: %w", err)
	}

	return &VaultService{
		crypto:     crypto.NewCryptoService(),
		shamir:     shamir.NewShamirService(),
		db:         client.Database(dbName),
		vaultKey:   nil,
		isUnlocked: false,
	}, nil
}

// Initialize creates a new vault with a passphrase
func (v *VaultService) Initialize(ctx context.Context, passphrase string) error {
	// Check if already initialized
	metadata, err := v.getVaultMetadata(ctx)
	if err == nil && metadata.Initialized {
		return ErrVaultAlreadyInit
	}

	// Generate salt for Argon2id
	salt, err := v.crypto.GenerateSalt()
	if err != nil {
		return fmt.Errorf("failed to generate salt: %w", err)
	}

	// Derive RootKey from passphrase using crypto_pwhash (Argon2id)
	rootKey, err := v.crypto.DeriveRootKey(passphrase, salt)
	if err != nil {
		v.logAudit(ctx, "init", "", 0, false, err.Error(), nil)
		return fmt.Errorf("failed to derive root key: %w", err)
	}
	defer clearBytes(rootKey) // Clear RootKey from memory after use

	// Generate random VaultKey
	vaultKey, err := v.crypto.GenerateVaultKey()
	if err != nil {
		v.logAudit(ctx, "init", "", 0, false, err.Error(), nil)
		return fmt.Errorf("failed to generate vault key: %w", err)
	}

	// Encrypt VaultKey with RootKey using crypto_aead_xchacha20poly1305_ietf_encrypt
	encryptedVaultKey, nonce, err := v.crypto.EncryptVaultKey(vaultKey, rootKey)
	if err != nil {
		clearBytes(vaultKey)
		v.logAudit(ctx, "init", "", 0, false, err.Error(), nil)
		return fmt.Errorf("failed to encrypt vault key: %w", err)
	}

	// Store encrypted vault key and salt in MongoDB
	metadata = &models.VaultMetadata{
		ID:                VaultMetadataID,
		EncryptedVaultKey: v.crypto.EncodeBase64(encryptedVaultKey),
		VaultKeyNonce:     v.crypto.EncodeBase64(nonce),
		Salt:              v.crypto.EncodeBase64(salt),
		Initialized:       true,
		CreatedAt:         time.Now(),
	}

	collection := v.db.Collection("vault_metadata")
	_, err = collection.InsertOne(ctx, metadata)
	if err != nil {
		clearBytes(vaultKey)
		v.logAudit(ctx, "init", "", 0, false, err.Error(), nil)
		return fmt.Errorf("failed to store vault metadata: %w", err)
	}

	// Store decrypted VaultKey in memory and mark as unlocked
	v.vaultKey = vaultKey
	v.isUnlocked = true

	v.logAudit(ctx, "init", "", 0, true, "", nil)
	return nil
}

// InitializeEnterprise creates a new vault with Shamir secret sharing
// Returns the Shamir shares that must be distributed to key holders
// Uses 5-of-9 threshold by default (configurable)
func (v *VaultService) InitializeEnterprise(ctx context.Context, shares, threshold int) ([]shamir.Share, error) {
	// Check if already initialized
	metadata, err := v.getVaultMetadata(ctx)
	if err == nil && metadata.Initialized {
		return nil, ErrVaultAlreadyInit
	}

	// Use defaults if not specified
	if shares <= 0 {
		shares = DefaultShareCount
	}
	if threshold <= 0 {
		threshold = DefaultThreshold
	}

	// Generate a cryptographically secure master key
	masterKey, err := v.shamir.GenerateMasterKey()
	if err != nil {
		v.logAudit(ctx, "init_enterprise", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to generate master key: %w", err)
	}

	// Split master key into Shamir shares
	shamirShares, err := v.shamir.SplitKey(masterKey, shares, threshold)
	if err != nil {
		clearBytes(masterKey)
		v.logAudit(ctx, "init_enterprise", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to split master key: %w", err)
	}

	// Generate salt for key derivation
	salt, err := v.crypto.GenerateSalt()
	if err != nil {
		clearBytes(masterKey)
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}

	// Generate random VaultKey
	vaultKey, err := v.crypto.GenerateVaultKey()
	if err != nil {
		clearBytes(masterKey)
		v.logAudit(ctx, "init_enterprise", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to generate vault key: %w", err)
	}

	// Encrypt VaultKey with MasterKey (the shared secret)
	encryptedVaultKey, nonce, err := v.crypto.EncryptVaultKey(vaultKey, masterKey)
	if err != nil {
		clearBytes(masterKey)
		clearBytes(vaultKey)
		v.logAudit(ctx, "init_enterprise", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to encrypt vault key: %w", err)
	}

	// Clear master key - it's now split into shares
	clearBytes(masterKey)

	// Store encrypted vault key and metadata in MongoDB
	metadata = &models.VaultMetadata{
		ID:                VaultMetadataID,
		EncryptedVaultKey: v.crypto.EncodeBase64(encryptedVaultKey),
		VaultKeyNonce:     v.crypto.EncodeBase64(nonce),
		Salt:              v.crypto.EncodeBase64(salt),
		Initialized:       true,
		EnterpriseMode:    true,
		ShareCount:        shares,
		Threshold:         threshold,
		CreatedAt:         time.Now(),
	}

	collection := v.db.Collection("vault_metadata")
	_, err = collection.InsertOne(ctx, metadata)
	if err != nil {
		clearBytes(vaultKey)
		v.logAudit(ctx, "init_enterprise", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to store vault metadata: %w", err)
	}

	// Store decrypted VaultKey in memory and mark as unlocked
	v.vaultKey = vaultKey
	v.isUnlocked = true

	v.logAudit(ctx, "init_enterprise", "", 0, true, fmt.Sprintf("shares=%d,threshold=%d", shares, threshold), nil)
	return shamirShares, nil
}

// UnlockWithShares reconstructs the master key from Shamir shares and unlocks the vault
func (v *VaultService) UnlockWithShares(ctx context.Context, shares []shamir.Share) error {
	// Get vault metadata
	metadata, err := v.getVaultMetadata(ctx)
	if err != nil {
		return ErrVaultNotInitialized
	}

	if !metadata.Initialized {
		return ErrVaultNotInitialized
	}

	// Log received shares for debugging
	fmt.Printf("UnlockWithShares: received %d shares\n", len(shares))
	for i, s := range shares {
		fmt.Printf("  Share %d: index=%d, value_len=%d\n", i, s.Index, len(s.Value))
	}

	// Reconstruct master key from shares
	masterKey, err := v.shamir.CombineShares(shares)
	if err != nil {
		fmt.Printf("UnlockWithShares: failed to combine shares: %v\n", err)
		v.logAudit(ctx, "unlock_enterprise", "", 0, false, "failed to combine shares: "+err.Error(), nil)
		return ErrInvalidShares
	}
	defer clearBytes(masterKey)

	fmt.Printf("UnlockWithShares: successfully combined shares, master key length: %d\n", len(masterKey))

	// Decode stored encrypted vault key
	encryptedVaultKey, err := v.crypto.DecodeBase64(metadata.EncryptedVaultKey)
	if err != nil {
		return fmt.Errorf("failed to decode encrypted vault key: %w", err)
	}

	nonce, err := v.crypto.DecodeBase64(metadata.VaultKeyNonce)
	if err != nil {
		return fmt.Errorf("failed to decode nonce: %w", err)
	}

	// Decrypt VaultKey using reconstructed master key
	vaultKey, err := v.crypto.DecryptVaultKey(encryptedVaultKey, nonce, masterKey)
	if err != nil {
		v.logAudit(ctx, "unlock_enterprise", "", 0, false, "invalid shares", nil)
		return ErrInvalidShares
	}

	// Store VaultKey in memory
	v.vaultKey = vaultKey
	v.isUnlocked = true

	// Update last unlocked timestamp
	collection := v.db.Collection("vault_metadata")
	_, err = collection.UpdateOne(
		ctx,
		bson.M{"_id": VaultMetadataID},
		bson.M{"$set": bson.M{"last_unlocked_at": time.Now()}},
	)

	v.logAudit(ctx, "unlock_enterprise", "", 0, true, "", nil)
	return nil
}

// Unlock decrypts the VaultKey and loads it into memory
func (v *VaultService) Unlock(ctx context.Context, passphrase string) error {
	// Get vault metadata
	metadata, err := v.getVaultMetadata(ctx)
	if err != nil {
		return ErrVaultNotInitialized
	}

	if !metadata.Initialized {
		return ErrVaultNotInitialized
	}

	// Decode stored data
	salt, err := v.crypto.DecodeBase64(metadata.Salt)
	if err != nil {
		return fmt.Errorf("failed to decode salt: %w", err)
	}

	encryptedVaultKey, err := v.crypto.DecodeBase64(metadata.EncryptedVaultKey)
	if err != nil {
		return fmt.Errorf("failed to decode encrypted vault key: %w", err)
	}

	nonce, err := v.crypto.DecodeBase64(metadata.VaultKeyNonce)
	if err != nil {
		return fmt.Errorf("failed to decode nonce: %w", err)
	}

	// Derive RootKey from passphrase using crypto_pwhash (Argon2id)
	rootKey, err := v.crypto.DeriveRootKey(passphrase, salt)
	if err != nil {
		v.logAudit(ctx, "unlock", "", 0, false, err.Error(), nil)
		return fmt.Errorf("failed to derive root key: %w", err)
	}
	defer clearBytes(rootKey) // Clear RootKey immediately after use

	// Decrypt VaultKey using crypto_aead_xchacha20poly1305_ietf_decrypt
	vaultKey, err := v.crypto.DecryptVaultKey(encryptedVaultKey, nonce, rootKey)
	if err != nil {
		v.logAudit(ctx, "unlock", "", 0, false, "invalid passphrase", nil)
		return ErrInvalidPassphrase
	}

	// Store VaultKey in memory
	v.vaultKey = vaultKey
	v.isUnlocked = true

	// Update last unlocked timestamp
	collection := v.db.Collection("vault_metadata")
	_, err = collection.UpdateOne(
		ctx,
		bson.M{"_id": VaultMetadataID},
		bson.M{"$set": bson.M{"last_unlocked_at": time.Now()}},
	)

	v.logAudit(ctx, "unlock", "", 0, true, "", nil)
	return nil
}

// Lock clears the VaultKey from memory
func (v *VaultService) Lock() {
	if v.vaultKey != nil {
		clearBytes(v.vaultKey)
		v.vaultKey = nil
	}
	v.isUnlocked = false
}

// PutSecret stores a secret (creates new version)
func (v *VaultService) PutSecret(ctx context.Context, secretID string, plaintext []byte, metadata map[string]string) error {
	if !v.isUnlocked {
		return ErrVaultNotUnlocked
	}

	// Derive per-secret key using crypto_kdf_derive_from_key
	keyID := uint64(time.Now().UnixNano())
	secretKey, err := v.crypto.DeriveSecretKey(v.vaultKey, secretID, keyID)
	if err != nil {
		v.logAudit(ctx, "put", secretID, 0, false, err.Error(), nil)
		return fmt.Errorf("failed to derive secret key: %w", err)
	}
	defer clearBytes(secretKey)

	// Encrypt secret using crypto_aead_xchacha20poly1305_ietf_encrypt
	additionalData := []byte(secretID)
	ciphertext, nonce, err := v.crypto.EncryptSecret(plaintext, secretKey, additionalData)
	if err != nil {
		v.logAudit(ctx, "put", secretID, 0, false, err.Error(), nil)
		return fmt.Errorf("failed to encrypt secret: %w", err)
	}

	// Get existing secret or create new one
	collection := v.db.Collection("secrets")
	var existingSecret models.Secret
	err = collection.FindOne(ctx, bson.M{"_id": secretID}).Decode(&existingSecret)

	now := time.Now()
	version := 1

	if err == nil {
		// Secret exists, add new version
		version = existingSecret.CurrentVersion + 1
	} else if err == mongo.ErrNoDocuments {
		// New secret
		existingSecret = models.Secret{
			ID:        secretID,
			Versions:  []models.SecretVersion{},
			CreatedAt: now,
		}
	} else {
		v.logAudit(ctx, "put", secretID, 0, false, err.Error(), nil)
		return fmt.Errorf("failed to query secret: %w", err)
	}

	// Create new version
	newVersion := models.SecretVersion{
		Version:       version,
		EncryptedData: v.crypto.EncodeBase64(ciphertext),
		Nonce:         v.crypto.EncodeBase64(nonce),
		KeyID:         keyID,
		CreatedAt:     now,
		Active:        true,
	}

	existingSecret.Versions = append(existingSecret.Versions, newVersion)
	existingSecret.CurrentVersion = version
	existingSecret.UpdatedAt = now
	existingSecret.Metadata = metadata

	// Upsert secret
	_, err = collection.ReplaceOne(
		ctx,
		bson.M{"_id": secretID},
		existingSecret,
		options.Replace().SetUpsert(true),
	)

	if err != nil {
		v.logAudit(ctx, "put", secretID, version, false, err.Error(), nil)
		return fmt.Errorf("failed to store secret: %w", err)
	}

	v.logAudit(ctx, "put", secretID, version, true, "", map[string]interface{}{
		"version": version,
	})
	return nil
}

// GetSecret retrieves and decrypts a secret (current or specific version)
func (v *VaultService) GetSecret(ctx context.Context, secretID string, version int) ([]byte, int, error) {
	if !v.isUnlocked {
		return nil, 0, ErrVaultNotUnlocked
	}

	// Retrieve secret from MongoDB
	collection := v.db.Collection("secrets")
	var secret models.Secret
	err := collection.FindOne(ctx, bson.M{"_id": secretID}).Decode(&secret)
	if err == mongo.ErrNoDocuments {
		v.logAudit(ctx, "get", secretID, version, false, "secret not found", nil)
		return nil, 0, ErrSecretNotFound
	} else if err != nil {
		v.logAudit(ctx, "get", secretID, version, false, err.Error(), nil)
		return nil, 0, fmt.Errorf("failed to retrieve secret: %w", err)
	}

	// Find the requested version (0 = current, during grace period check both current and previous)
	var targetVersion *models.SecretVersion
	if version == 0 {
		// Get current version or any active version during grace period
		for i := range secret.Versions {
			v := &secret.Versions[i]
			if v.Version == secret.CurrentVersion {
				targetVersion = v
				break
			}
		}

		// Also check if there's an active previous version in grace period
		if targetVersion == nil {
			for i := range secret.Versions {
				v := &secret.Versions[i]
				if v.Active && time.Now().Before(v.GracePeriodEnd) {
					targetVersion = v
					break
				}
			}
		}
	} else {
		// Get specific version
		for i := range secret.Versions {
			v := &secret.Versions[i]
			if v.Version == version {
				targetVersion = v
				break
			}
		}
	}

	if targetVersion == nil {
		v.logAudit(ctx, "get", secretID, version, false, "version not found", nil)
		return nil, 0, fmt.Errorf("version %d not found", version)
	}

	// Derive the same per-secret key using crypto_kdf_derive_from_key
	secretKey, err := v.crypto.DeriveSecretKey(v.vaultKey, secretID, targetVersion.KeyID)
	if err != nil {
		v.logAudit(ctx, "get", secretID, targetVersion.Version, false, err.Error(), nil)
		return nil, 0, fmt.Errorf("failed to derive secret key: %w", err)
	}
	defer clearBytes(secretKey)

	// Decode stored data
	ciphertext, err := v.crypto.DecodeBase64(targetVersion.EncryptedData)
	if err != nil {
		v.logAudit(ctx, "get", secretID, targetVersion.Version, false, err.Error(), nil)
		return nil, 0, fmt.Errorf("failed to decode ciphertext: %w", err)
	}

	nonce, err := v.crypto.DecodeBase64(targetVersion.Nonce)
	if err != nil {
		v.logAudit(ctx, "get", secretID, targetVersion.Version, false, err.Error(), nil)
		return nil, 0, fmt.Errorf("failed to decode nonce: %w", err)
	}

	// Decrypt using crypto_aead_xchacha20poly1305_ietf_decrypt
	additionalData := []byte(secretID)
	plaintext, err := v.crypto.DecryptSecret(ciphertext, nonce, secretKey, additionalData)
	if err != nil {
		v.logAudit(ctx, "get", secretID, targetVersion.Version, false, err.Error(), nil)
		return nil, 0, fmt.Errorf("failed to decrypt secret: %w", err)
	}

	v.logAudit(ctx, "get", secretID, targetVersion.Version, true, "", map[string]interface{}{
		"version": targetVersion.Version,
	})

	return plaintext, targetVersion.Version, nil
}

// RotateSecret creates a new version and starts grace period
func (v *VaultService) RotateSecret(ctx context.Context, secretID string, newPlaintext []byte, gracePeriodHours int) error {
	if !v.isUnlocked {
		return ErrVaultNotUnlocked
	}

	if gracePeriodHours == 0 {
		gracePeriodHours = DefaultGracePeriodHours
	}

	// Get existing secret
	collection := v.db.Collection("secrets")
	var secret models.Secret
	err := collection.FindOne(ctx, bson.M{"_id": secretID}).Decode(&secret)
	if err == mongo.ErrNoDocuments {
		v.logAudit(ctx, "rotate", secretID, 0, false, "secret not found", nil)
		return ErrSecretNotFound
	} else if err != nil {
		v.logAudit(ctx, "rotate", secretID, 0, false, err.Error(), nil)
		return fmt.Errorf("failed to retrieve secret: %w", err)
	}

	// Derive new per-secret key
	keyID := uint64(time.Now().UnixNano())
	secretKey, err := v.crypto.DeriveSecretKey(v.vaultKey, secretID, keyID)
	if err != nil {
		v.logAudit(ctx, "rotate", secretID, 0, false, err.Error(), nil)
		return fmt.Errorf("failed to derive secret key: %w", err)
	}
	defer clearBytes(secretKey)

	// Encrypt new version
	additionalData := []byte(secretID)
	ciphertext, nonce, err := v.crypto.EncryptSecret(newPlaintext, secretKey, additionalData)
	if err != nil {
		v.logAudit(ctx, "rotate", secretID, 0, false, err.Error(), nil)
		return fmt.Errorf("failed to encrypt secret: %w", err)
	}

	now := time.Now()
	newVersion := secret.CurrentVersion + 1
	gracePeriodEnd := now.Add(time.Duration(gracePeriodHours) * time.Hour)

	// Mark old version with grace period
	for i := range secret.Versions {
		if secret.Versions[i].Version == secret.CurrentVersion {
			secret.Versions[i].RotatedAt = now
			secret.Versions[i].GracePeriodEnd = gracePeriodEnd
			// Keep it active during grace period
			break
		}
	}

	// Add new version
	newVersionData := models.SecretVersion{
		Version:       newVersion,
		EncryptedData: v.crypto.EncodeBase64(ciphertext),
		Nonce:         v.crypto.EncodeBase64(nonce),
		KeyID:         keyID,
		CreatedAt:     now,
		Active:        true,
	}

	secret.Versions = append(secret.Versions, newVersionData)
	secret.CurrentVersion = newVersion
	secret.UpdatedAt = now
	secret.RotationInProgress = true

	// Update secret
	_, err = collection.ReplaceOne(ctx, bson.M{"_id": secretID}, secret)
	if err != nil {
		v.logAudit(ctx, "rotate", secretID, newVersion, false, err.Error(), nil)
		return fmt.Errorf("failed to update secret: %w", err)
	}

	v.logAudit(ctx, "rotate", secretID, newVersion, true, "", map[string]interface{}{
		"new_version":        newVersion,
		"grace_period_hours": gracePeriodHours,
		"grace_period_end":   gracePeriodEnd,
	})

	return nil
}

// Backup exports all vault data (encrypted only)
func (v *VaultService) Backup(ctx context.Context) (*models.BackupData, error) {
	if !v.isUnlocked {
		return nil, ErrVaultNotUnlocked
	}

	// Get vault metadata
	metadata, err := v.getVaultMetadata(ctx)
	if err != nil {
		v.logAudit(ctx, "backup", "", 0, false, err.Error(), nil)
		return nil, err
	}

	// Get all secrets
	secretsCollection := v.db.Collection("secrets")
	cursor, err := secretsCollection.Find(ctx, bson.M{})
	if err != nil {
		v.logAudit(ctx, "backup", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to retrieve secrets: %w", err)
	}
	defer cursor.Close(ctx)

	var secrets []models.Secret
	if err := cursor.All(ctx, &secrets); err != nil {
		v.logAudit(ctx, "backup", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to decode secrets: %w", err)
	}

	// Get all audit logs
	auditCollection := v.db.Collection("audit_log")
	auditCursor, err := auditCollection.Find(ctx, bson.M{})
	if err != nil {
		v.logAudit(ctx, "backup", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to retrieve audit log: %w", err)
	}
	defer auditCursor.Close(ctx)

	var auditLog []models.AuditLogEntry
	if err := auditCursor.All(ctx, &auditLog); err != nil {
		v.logAudit(ctx, "backup", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to decode audit log: %w", err)
	}

	backup := &models.BackupData{
		Version:         "1.0",
		VaultMetadata:   *metadata,
		Secrets:         secrets,
		AuditLog:        auditLog,
		BackupTimestamp: time.Now(),
	}

	v.logAudit(ctx, "backup", "", 0, true, "", map[string]interface{}{
		"secret_count": len(secrets),
		"audit_count":  len(auditLog),
	})

	return backup, nil
}

// VerifyAuditLog verifies the integrity of the audit log hash chain
func (v *VaultService) VerifyAuditLog(ctx context.Context) (bool, []string, error) {
	collection := v.db.Collection("audit_log")
	cursor, err := collection.Find(ctx, bson.M{}, options.Find().SetSort(bson.M{"timestamp": 1}))
	if err != nil {
		return false, nil, fmt.Errorf("failed to retrieve audit log: %w", err)
	}
	defer cursor.Close(ctx)

	var entries []models.AuditLogEntry
	if err := cursor.All(ctx, &entries); err != nil {
		return false, nil, fmt.Errorf("failed to decode audit log: %w", err)
	}

	if len(entries) == 0 {
		return true, nil, nil
	}

	var errors []string
	previousHash := []byte{}

	for i, entry := range entries {
		// Compute expected hash - use the exact timestamp as stored
		entryData, err := json.Marshal(map[string]interface{}{
			"timestamp": entry.Timestamp,
			"action":    entry.Action,
			"secret_id": entry.SecretID,
			"version":   entry.Version,
			"success":   entry.Success,
			"error":     entry.ErrorMessage,
			"details":   entry.Details,
		})
		if err != nil {
			errors = append(errors, fmt.Sprintf("Entry %d: failed to marshal data", i))
			continue
		}

		expectedHash, err := v.crypto.HashAuditEntry(entryData, previousHash)
		if err != nil {
			errors = append(errors, fmt.Sprintf("Entry %d: failed to compute hash", i))
			continue
		}

		// Decode stored hash
		storedHash, err := v.crypto.DecodeBase64(entry.CurrentHash)
		if err != nil {
			errors = append(errors, fmt.Sprintf("Entry %d: failed to decode hash", i))
			continue
		}

		// Verify hash matches
		if !bytesEqual(expectedHash, storedHash) {
			errors = append(errors, fmt.Sprintf("Entry %d (%s): hash mismatch (tampering detected)", i, entry.Action))
		}

		// Verify previous hash chain
		if i > 0 {
			storedPrevHash, err := v.crypto.DecodeBase64(entry.PreviousHash)
			if err != nil {
				errors = append(errors, fmt.Sprintf("Entry %d: failed to decode previous hash", i))
			} else if !bytesEqual(previousHash, storedPrevHash) {
				errors = append(errors, fmt.Sprintf("Entry %d: previous hash mismatch (chain broken)", i))
			}
		}

		// Use stored hash for chain (not recomputed) to continue verification even if single entry fails
		previousHash = storedHash
	}

	v.logAudit(ctx, "verify-audit", "", 0, len(errors) == 0, "", map[string]interface{}{
		"total_entries": len(entries),
		"errors":        len(errors),
	})

	return len(errors) == 0, errors, nil
}

// Helper methods

func (v *VaultService) getVaultMetadata(ctx context.Context) (*models.VaultMetadata, error) {
	collection := v.db.Collection("vault_metadata")
	var metadata models.VaultMetadata
	err := collection.FindOne(ctx, bson.M{"_id": VaultMetadataID}).Decode(&metadata)
	if err != nil {
		return nil, err
	}
	return &metadata, nil
}

// GetVaultMetadata exposes metadata for API (public method)
func (v *VaultService) GetVaultMetadata(ctx context.Context) (*models.VaultMetadata, error) {
	return v.getVaultMetadata(ctx)
}

// IsUnlocked returns whether the vault is currently unlocked
func (v *VaultService) IsUnlocked() bool {
	return v.isUnlocked
}

func (v *VaultService) logAudit(ctx context.Context, action, secretID string, version int, success bool, errorMsg string, details map[string]interface{}) {
	// Get previous hash
	collection := v.db.Collection("audit_log")
	var lastEntry models.AuditLogEntry
	err := collection.FindOne(
		ctx,
		bson.M{},
		options.FindOne().SetSort(bson.M{"timestamp": -1}),
	).Decode(&lastEntry)

	previousHash := []byte{}
	if err == nil {
		previousHash, _ = v.crypto.DecodeBase64(lastEntry.CurrentHash)
	}

	// Create new entry - truncate timestamp to milliseconds for MongoDB compatibility
	now := time.Now().Truncate(time.Millisecond)
	entry := models.AuditLogEntry{
		ID:           fmt.Sprintf("%d", now.UnixNano()),
		Timestamp:    now,
		Action:       action,
		SecretID:     secretID,
		Version:      version,
		Success:      success,
		ErrorMessage: errorMsg,
		Details:      details,
		PreviousHash: v.crypto.EncodeBase64(previousHash),
	}

	// Compute hash using crypto_generichash
	entryData, _ := json.Marshal(map[string]interface{}{
		"timestamp": entry.Timestamp,
		"action":    entry.Action,
		"secret_id": entry.SecretID,
		"version":   entry.Version,
		"success":   entry.Success,
		"error":     entry.ErrorMessage,
		"details":   entry.Details,
	})

	currentHash, err := v.crypto.HashAuditEntry(entryData, previousHash)
	if err == nil {
		entry.CurrentHash = v.crypto.EncodeBase64(currentHash)
	}

	// Insert (ignore errors in audit logging to not break operations)
	collection.InsertOne(ctx, entry)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
