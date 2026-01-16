package keystore

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/ioutil"
	"os"
	"path/filepath"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"golang.org/x/crypto/chacha20poly1305"
)

var (
	ErrKeystoreLocked = errors.New("keystore is locked")
	ErrInvalidKey     = errors.New("invalid key length")
)

// DistributedKeyStore splits master key across multiple locations
// NO single location contains the complete key
type DistributedKeyStore struct {
	fragments      []KeyFragment
	environmentKey []byte
	masterKey      []byte // Only in memory when unlocked
	db             *mongo.Database
	isUnlocked     bool
}

type KeyFragment struct {
	ID          int
	FilePath    string // Where to store this fragment
	StorageType string // "file" or "mongodb"
}

// NewDistributedKeyStore creates a distributed keystore
func NewDistributedKeyStore(db *mongo.Database) (*DistributedKeyStore, error) {
	// Get environment fingerprint
	fp, err := NewEnvironmentFingerprint()
	if err != nil {
		return nil, err
	}

	environmentKey, err := fp.DeriveKey()
	if err != nil {
		return nil, err
	}

	store := &DistributedKeyStore{
		environmentKey: environmentKey,
		db:             db,
		isUnlocked:     false,
		fragments: []KeyFragment{
			{ID: 1, FilePath: "/var/lib/secure-vault/fragment1.enc", StorageType: "file"},
			{ID: 2, FilePath: "/opt/secure-vault/fragment2.enc", StorageType: "file"},
			{ID: 3, FilePath: "/etc/secure-vault/.fragment3.enc", StorageType: "file"},
			{ID: 4, FilePath: "/usr/local/share/vault/fragment4.enc", StorageType: "file"},
			{ID: 5, FilePath: "mongodb://localhost", StorageType: "mongodb"}, // Stored in DB
		},
	}

	return store, nil
}

// Initialize generates and distributes a new master key
func (d *DistributedKeyStore) Initialize() error {
	// Generate random master key
	masterKey := make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		return err
	}

	// XOR-split master key into N fragments
	// This ensures ALL fragments are required to reconstruct
	fragments := d.xorSplit(masterKey, len(d.fragments))

	// Encrypt and store each fragment
	for i, fragment := range fragments {
		encrypted, err := d.encryptFragment(fragment)
		if err != nil {
			return fmt.Errorf("failed to encrypt fragment %d: %w", i+1, err)
		}

		if err := d.storeFragment(d.fragments[i], encrypted); err != nil {
			return fmt.Errorf("failed to store fragment %d: %w", i+1, err)
		}
	}

	// Store master key in memory
	d.masterKey = masterKey
	d.isUnlocked = true

	return nil
}

// Unlock loads and reconstructs master key from fragments
func (d *DistributedKeyStore) Unlock() error {
	// Load all fragments
	var encryptedFragments [][]byte

	for _, fragmentInfo := range d.fragments {
		encrypted, err := d.loadFragment(fragmentInfo)
		if err != nil {
			return fmt.Errorf("failed to load fragment %d: %w", fragmentInfo.ID, err)
		}
		encryptedFragments = append(encryptedFragments, encrypted)
	}

	// Decrypt all fragments
	var fragments [][]byte
	for i, encrypted := range encryptedFragments {
		fragment, err := d.decryptFragment(encrypted)
		if err != nil {
			return fmt.Errorf("failed to decrypt fragment %d (wrong environment?): %w", i+1, err)
		}
		fragments = append(fragments, fragment)
	}

	// XOR-combine fragments to reconstruct master key
	masterKey := d.xorCombine(fragments)

	// Verify key is valid (32 bytes)
	if len(masterKey) != 32 {
		return errors.New("reconstructed master key has invalid length")
	}

	d.masterKey = masterKey
	d.isUnlocked = true

	return nil
}

// Lock clears master key from memory
func (d *DistributedKeyStore) Lock() {
	if d.masterKey != nil {
		for i := range d.masterKey {
			d.masterKey[i] = 0
		}
		d.masterKey = nil
	}
	d.isUnlocked = false
}

// GetMasterKey returns the master key (only when unlocked)
func (d *DistributedKeyStore) GetMasterKey() ([]byte, error) {
	if !d.isUnlocked || d.masterKey == nil {
		return nil, ErrKeystoreLocked
	}

	// Return a copy
	key := make([]byte, 32)
	copy(key, d.masterKey)
	return key, nil
}

// IsUnlocked returns whether the keystore is unlocked
func (d *DistributedKeyStore) IsUnlocked() bool {
	return d.isUnlocked
}

// xorSplit splits data into N fragments using XOR
// Requires ALL fragments to reconstruct
func (d *DistributedKeyStore) xorSplit(data []byte, n int) [][]byte {
	fragments := make([][]byte, n)

	// Generate N-1 random fragments
	for i := 0; i < n-1; i++ {
		fragments[i] = make([]byte, len(data))
		rand.Read(fragments[i])
	}

	// Last fragment = data XOR (fragment1 XOR fragment2 XOR ...)
	fragments[n-1] = make([]byte, len(data))
	copy(fragments[n-1], data)

	for i := 0; i < n-1; i++ {
		for j := 0; j < len(data); j++ {
			fragments[n-1][j] ^= fragments[i][j]
		}
	}

	return fragments
}

// xorCombine reconstructs data from XOR fragments
func (d *DistributedKeyStore) xorCombine(fragments [][]byte) []byte {
	if len(fragments) == 0 {
		return nil
	}

	result := make([]byte, len(fragments[0]))
	copy(result, fragments[0])

	for i := 1; i < len(fragments); i++ {
		for j := 0; j < len(result); j++ {
			result[j] ^= fragments[i][j]
		}
	}

	return result
}

// encryptFragment encrypts a fragment with environment key
func (d *DistributedKeyStore) encryptFragment(fragment []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(d.environmentKey)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)

	ciphertext := aead.Seal(nil, nonce, fragment, nil)

	// Prepend nonce to ciphertext
	return append(nonce, ciphertext...), nil
}

// decryptFragment decrypts a fragment with environment key
func (d *DistributedKeyStore) decryptFragment(encrypted []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(d.environmentKey)
	if err != nil {
		return nil, err
	}

	nonceSize := aead.NonceSize()
	if len(encrypted) < nonceSize {
		return nil, errors.New("encrypted fragment too short")
	}

	nonce := encrypted[:nonceSize]
	ciphertext := encrypted[nonceSize:]

	fragment, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("decryption failed (wrong environment?)")
	}

	return fragment, nil
}

// storeFragment stores encrypted fragment to location
func (d *DistributedKeyStore) storeFragment(info KeyFragment, encrypted []byte) error {
	if info.StorageType == "file" {
		// Create directory if doesn't exist
		dir := filepath.Dir(info.FilePath)
		os.MkdirAll(dir, 0700)

		// Write with strict permissions
		return ioutil.WriteFile(info.FilePath, encrypted, 0600)
	}

	if info.StorageType == "mongodb" {
		// Store in MongoDB
		return d.storeFragmentInMongoDB(info.ID, encrypted)
	}

	return fmt.Errorf("unknown storage type: %s", info.StorageType)
}

// loadFragment loads encrypted fragment from location
func (d *DistributedKeyStore) loadFragment(info KeyFragment) ([]byte, error) {
	if info.StorageType == "file" {
		return ioutil.ReadFile(info.FilePath)
	}

	if info.StorageType == "mongodb" {
		return d.loadFragmentFromMongoDB(info.ID)
	}

	return nil, fmt.Errorf("unknown storage type: %s", info.StorageType)
}

// storeFragmentInMongoDB stores fragment in MongoDB
func (d *DistributedKeyStore) storeFragmentInMongoDB(id int, encrypted []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	collection := d.db.Collection("key_fragments")

	doc := bson.M{
		"_id":       fmt.Sprintf("fragment_%d", id),
		"data":      base64.StdEncoding.EncodeToString(encrypted),
		"timestamp": time.Now(),
	}

	_, err := collection.InsertOne(ctx, doc)
	if err != nil {
		// Try update if already exists
		_, err = collection.ReplaceOne(ctx, bson.M{"_id": fmt.Sprintf("fragment_%d", id)}, doc)
	}
	return err
}

// loadFragmentFromMongoDB loads fragment from MongoDB
func (d *DistributedKeyStore) loadFragmentFromMongoDB(id int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	collection := d.db.Collection("key_fragments")

	var result struct {
		Data string `bson:"data"`
	}

	err := collection.FindOne(ctx, bson.M{"_id": fmt.Sprintf("fragment_%d", id)}).Decode(&result)
	if err != nil {
		return nil, err
	}

	return base64.StdEncoding.DecodeString(result.Data)
}
