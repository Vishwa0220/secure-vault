package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"secure-vault/pkg/crypto"
	"secure-vault/pkg/keystore"
	"secure-vault/pkg/models"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// VaultServiceV2 manages the secret vault with distributed keystore and auto-rotation
// Architecture:
// - Distributed MasterKey (5 fragments across filesystem + MongoDB)
// - Auto-rotating VaultKey (rotates every N hours)
// - Per-secret keys (derived from VaultKey)
type VaultServiceV2 struct {
	crypto       *crypto.CryptoService
	db           *mongo.Database
	keystore     *keystore.DistributedKeyStore
	rotatingKey  *keystore.RotatingVaultKey
	isUnlocked   bool
	rotationInterval time.Duration
	autoRotateCtx    context.Context
	autoRotateCancel context.CancelFunc
}

// NewVaultServiceV2 creates a new vault service with distributed keystore
func NewVaultServiceV2(mongoURI, dbName string, rotationInterval time.Duration) (*VaultServiceV2, error) {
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

	db := client.Database(dbName)

	// Initialize distributed keystore
	keystore, err := keystore.NewDistributedKeyStore(db)
	if err != nil {
		return nil, fmt.Errorf("failed to create keystore: %w", err)
	}

	return &VaultServiceV2{
		crypto:           crypto.NewCryptoService(),
		db:               db,
		keystore:         keystore,
		isUnlocked:       false,
		rotationInterval: rotationInterval,
	}, nil
}

// Initialize creates a new vault with distributed keystore (NO passphrase needed)
func (v *VaultServiceV2) Initialize(ctx context.Context) error {
	// Initialize distributed keystore (generates MasterKey fragments)
	if err := v.keystore.Initialize(); err != nil {
		v.logAudit(ctx, "init", "", 0, false, err.Error(), nil)
		return fmt.Errorf("failed to initialize keystore: %w", err)
	}

	// Get MasterKey
	masterKey, err := v.keystore.GetMasterKey()
	if err != nil {
		v.logAudit(ctx, "init", "", 0, false, err.Error(), nil)
		return err
	}
	defer clearBytes(masterKey)

	// Initialize rotating VaultKey
	v.rotatingKey = keystore.NewRotatingVaultKey(masterKey, v.rotationInterval)
	if err := v.rotatingKey.Initialize(); err != nil {
		v.logAudit(ctx, "init", "", 0, false, err.Error(), nil)
		return err
	}

	v.isUnlocked = true

	// Start auto-rotation in background
	v.autoRotateCtx, v.autoRotateCancel = context.WithCancel(context.Background())
	go v.autoRotate(v.autoRotateCtx)

	v.logAudit(ctx, "init", "", 0, true, "", map[string]interface{}{
		"keystore_type":     "distributed",
		"fragments":         5,
		"rotation_interval": v.rotationInterval.String(),
	})

	return nil
}

// Unlock loads distributed key fragments and reconstructs MasterKey (NO passphrase needed)
func (v *VaultServiceV2) Unlock(ctx context.Context) error {
	// Unlock keystore (loads and combines fragments)
	if err := v.keystore.Unlock(); err != nil {
		v.logAudit(ctx, "unlock", "", 0, false, err.Error(), nil)
		return fmt.Errorf("failed to unlock keystore: %w", err)
	}

	// Get MasterKey
	masterKey, err := v.keystore.GetMasterKey()
	if err != nil {
		v.logAudit(ctx, "unlock", "", 0, false, err.Error(), nil)
		return err
	}
	defer clearBytes(masterKey)

	// Initialize rotating VaultKey
	v.rotatingKey = keystore.NewRotatingVaultKey(masterKey, v.rotationInterval)
	if err := v.rotatingKey.Initialize(); err != nil {
		v.logAudit(ctx, "unlock", "", 0, false, err.Error(), nil)
		return err
	}

	v.isUnlocked = true

	// Start auto-rotation in background
	v.autoRotateCtx, v.autoRotateCancel = context.WithCancel(context.Background())
	go v.autoRotate(v.autoRotateCtx)

	v.logAudit(ctx, "unlock", "", 0, true, "", nil)
	return nil
}

// Lock clears all keys from memory and stops auto-rotation
func (v *VaultServiceV2) Lock() {
	if v.autoRotateCancel != nil {
		v.autoRotateCancel()
	}
	v.keystore.Lock()
	if v.rotatingKey != nil {
		v.rotatingKey.Lock()
	}
	v.isUnlocked = false
}

// PutSecret stores a secret (creates new version)
func (v *VaultServiceV2) PutSecret(ctx context.Context, secretID string, plaintext []byte, metadata map[string]string) error {
	if !v.isUnlocked {
		return ErrVaultNotUnlocked
	}

	// Get current VaultKey (auto-rotates if needed)
	vaultKey, iteration, err := v.rotatingKey.GetCurrentVaultKey()
	if err != nil {
		v.logAudit(ctx, "put", secretID, 0, false, err.Error(), nil)
		return err
	}
	defer clearBytes(vaultKey)

	// Derive per-secret key
	secretKey, err := v.crypto.DeriveSecretKey(vaultKey, secretID, iteration)
	if err != nil {
		v.logAudit(ctx, "put", secretID, 0, false, err.Error(), nil)
		return fmt.Errorf("failed to derive secret key: %w", err)
	}
	defer clearBytes(secretKey)

	// Encrypt secret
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

	// Create new version with iteration number
	newVersion := models.SecretVersion{
		Version:       version,
		EncryptedData: v.crypto.EncodeBase64(ciphertext),
		Nonce:         v.crypto.EncodeBase64(nonce),
		KeyID:         iteration,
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
		"version":   version,
		"iteration": iteration,
	})
	return nil
}

// GetSecret retrieves and decrypts a secret
func (v *VaultServiceV2) GetSecret(ctx context.Context, secretID string, version int) ([]byte, int, error) {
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

	// Find the requested version
	var targetVersion *models.SecretVersion
	if version == 0 {
		// Get current version
		for i := range secret.Versions {
			v := &secret.Versions[i]
			if v.Version == secret.CurrentVersion {
				targetVersion = v
				break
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

	// Get VaultKey for the iteration this secret was encrypted with
	vaultKey, err := v.rotatingKey.GetVaultKeyByIteration(targetVersion.KeyID)
	if err != nil {
		v.logAudit(ctx, "get", secretID, targetVersion.Version, false, err.Error(), nil)
		return nil, 0, fmt.Errorf("failed to get vault key: %w", err)
	}
	defer clearBytes(vaultKey)

	// Derive the same per-secret key
	secretKey, err := v.crypto.DeriveSecretKey(vaultKey, secretID, targetVersion.KeyID)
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

	// Decrypt
	additionalData := []byte(secretID)
	plaintext, err := v.crypto.DecryptSecret(ciphertext, nonce, secretKey, additionalData)
	if err != nil {
		v.logAudit(ctx, "get", secretID, targetVersion.Version, false, err.Error(), nil)
		return nil, 0, fmt.Errorf("failed to decrypt secret: %w", err)
	}

	v.logAudit(ctx, "get", secretID, targetVersion.Version, true, "", map[string]interface{}{
		"version":   targetVersion.Version,
		"iteration": targetVersion.KeyID,
	})

	return plaintext, targetVersion.Version, nil
}

// ExportWithPassphrase exports the master key encrypted with a passphrase
// This allows backup/restore and emergency access
func (v *VaultServiceV2) ExportWithPassphrase(ctx context.Context, passphrase string) (*keystore.ExportData, error) {
	if !v.isUnlocked {
		return nil, ErrVaultNotUnlocked
	}

	rotationInfo := v.rotatingKey.GetRotationInfo()
	export, err := v.keystore.ExportWithPassphrase(passphrase, rotationInfo.CurrentIteration, v.rotationInterval)
	if err != nil {
		v.logAudit(ctx, "export", "", 0, false, err.Error(), nil)
		return nil, err
	}

	v.logAudit(ctx, "export", "", 0, true, "", map[string]interface{}{
		"timestamp": export.ExportTimestamp,
	})

	return export, nil
}

// ImportFromPassphrase imports master key from passphrase-protected export
func (v *VaultServiceV2) ImportFromPassphrase(ctx context.Context, export *keystore.ExportData, passphrase string) error {
	if err := v.keystore.ImportFromPassphrase(export, passphrase); err != nil {
		v.logAudit(ctx, "import", "", 0, false, err.Error(), nil)
		return err
	}

	// Get MasterKey
	masterKey, err := v.keystore.GetMasterKey()
	if err != nil {
		return err
	}
	defer clearBytes(masterKey)

	// Parse rotation interval
	rotationInterval, err := time.ParseDuration(export.RotationInterval)
	if err != nil {
		rotationInterval = v.rotationInterval
	}

	// Initialize rotating VaultKey
	v.rotatingKey = keystore.NewRotatingVaultKey(masterKey, rotationInterval)
	if err := v.rotatingKey.Initialize(); err != nil {
		return err
	}

	v.isUnlocked = true

	v.logAudit(ctx, "import", "", 0, true, "", map[string]interface{}{
		"source_timestamp": export.ExportTimestamp,
	})

	return nil
}

// ExportAllSecrets exports all secrets decrypted (requires passphrase for protection)
func (v *VaultServiceV2) ExportAllSecrets(ctx context.Context, passphrase string) (*SecretExport, error) {
	if !v.isUnlocked {
		return nil, ErrVaultNotUnlocked
	}

	// Get all secrets
	collection := v.db.Collection("secrets")
	cursor, err := collection.Find(ctx, bson.M{})
	if err != nil {
		v.logAudit(ctx, "export-all", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to retrieve secrets: %w", err)
	}
	defer cursor.Close(ctx)

	var secrets []models.Secret
	if err := cursor.All(ctx, &secrets); err != nil {
		v.logAudit(ctx, "export-all", "", 0, false, err.Error(), nil)
		return nil, fmt.Errorf("failed to decode secrets: %w", err)
	}

	// Decrypt all secrets
	var decryptedSecrets []DecryptedSecret
	for _, secret := range secrets {
		// Get current version
		for _, ver := range secret.Versions {
			if ver.Version == secret.CurrentVersion {
				// Decrypt
				plaintext, _, err := v.GetSecret(ctx, secret.ID, ver.Version)
				if err != nil {
					continue // Skip errors
				}

				decryptedSecrets = append(decryptedSecrets, DecryptedSecret{
					SecretID:  secret.ID,
					Value:     string(plaintext),
					Version:   ver.Version,
					Metadata:  secret.Metadata,
					CreatedAt: ver.CreatedAt,
				})
				break
			}
		}
	}

	// Create export package encrypted with passphrase
	export := &SecretExport{
		Version:         "1.0",
		ExportTimestamp: time.Now(),
		SecretCount:     len(decryptedSecrets),
		Secrets:         decryptedSecrets,
	}

	// Encrypt export with passphrase
	if err := export.EncryptWithPassphrase(passphrase); err != nil {
		return nil, err
	}

	v.logAudit(ctx, "export-all", "", 0, true, "", map[string]interface{}{
		"secret_count": len(decryptedSecrets),
	})

	return export, nil
}

// autoRotate runs automatic rotation in background
func (v *VaultServiceV2) autoRotate(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour) // Check every hour
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			rotationInfo := v.rotatingKey.GetRotationInfo()
			if time.Now().After(rotationInfo.NextRotation) {
				if err := v.performRotation(ctx); err != nil {
					v.logAudit(ctx, "auto-rotation-failed", "", 0, false, err.Error(), nil)
				}
			}
		case <-ctx.Done():
			return
		}
	}
}

// performRotation performs VaultKey rotation and re-encrypts secrets
func (v *VaultServiceV2) performRotation(ctx context.Context) error {
	// Force rotation
	if err := v.rotatingKey.ForceRotate(); err != nil {
		return err
	}

	rotationInfo := v.rotatingKey.GetRotationInfo()

	v.logAudit(ctx, "vault-key-rotation", "", 0, true, "", map[string]interface{}{
		"iteration":     rotationInfo.CurrentIteration,
		"next_rotation": rotationInfo.NextRotation,
	})

	return nil
}

// IsUnlocked returns whether the vault is currently unlocked
func (v *VaultServiceV2) IsUnlocked() bool {
	return v.isUnlocked
}

// GetRotationInfo returns current rotation status
func (v *VaultServiceV2) GetRotationInfo() keystore.RotationInfo {
	if v.rotatingKey == nil {
		return keystore.RotationInfo{}
	}
	return v.rotatingKey.GetRotationInfo()
}

// Helper methods (same as vault.go)

func (v *VaultServiceV2) logAudit(ctx context.Context, action, secretID string, version int, success bool, errorMsg string, details map[string]interface{}) {
	// Same implementation as original logAudit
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

	collection.InsertOne(ctx, entry)
}
