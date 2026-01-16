package keystore

import (
	"encoding/binary"
	"errors"
	"time"

	"golang.org/x/crypto/blake2b"
)

// RotatingVaultKey manages automatic VaultKey rotation
type RotatingVaultKey struct {
	masterKey        []byte
	currentVaultKey  []byte
	currentIteration uint64
	rotationInterval time.Duration
	nextRotation     time.Time
	lastRotation     time.Time
}

// NewRotatingVaultKey creates a rotating vault key manager
func NewRotatingVaultKey(masterKey []byte, rotationInterval time.Duration) *RotatingVaultKey {
	return &RotatingVaultKey{
		masterKey:        masterKey,
		rotationInterval: rotationInterval,
		currentIteration: 0,
	}
}

// GetCurrentVaultKey returns the current VaultKey
// Automatically rotates if needed
func (r *RotatingVaultKey) GetCurrentVaultKey() ([]byte, uint64, error) {
	// Check if rotation is due
	if time.Now().After(r.nextRotation) && r.nextRotation.Unix() > 0 {
		if err := r.rotate(); err != nil {
			return nil, 0, err
		}
	}

	// Return current key
	if r.currentVaultKey == nil {
		return nil, 0, errors.New("vault key not initialized")
	}

	key := make([]byte, 32)
	copy(key, r.currentVaultKey)
	return key, r.currentIteration, nil
}

// GetVaultKeyByIteration returns a specific iteration of VaultKey
// Used for decrypting old secrets during grace period
func (r *RotatingVaultKey) GetVaultKeyByIteration(iteration uint64) ([]byte, error) {
	return r.deriveVaultKey(iteration)
}

// Initialize generates the first VaultKey
func (r *RotatingVaultKey) Initialize() error {
	r.currentIteration = 0
	r.nextRotation = time.Now().Add(r.rotationInterval)
	r.lastRotation = time.Now()

	vaultKey, err := r.deriveVaultKey(r.currentIteration)
	if err != nil {
		return err
	}

	r.currentVaultKey = vaultKey
	return nil
}

// rotate generates a new VaultKey
func (r *RotatingVaultKey) rotate() error {
	r.currentIteration++

	vaultKey, err := r.deriveVaultKey(r.currentIteration)
	if err != nil {
		return err
	}

	// Clear old key
	if r.currentVaultKey != nil {
		for i := range r.currentVaultKey {
			r.currentVaultKey[i] = 0
		}
	}

	r.currentVaultKey = vaultKey
	r.lastRotation = time.Now()
	r.nextRotation = time.Now().Add(r.rotationInterval)

	return nil
}

// ForceRotate manually triggers rotation
func (r *RotatingVaultKey) ForceRotate() error {
	return r.rotate()
}

// deriveVaultKey derives VaultKey from MasterKey + iteration
// Deterministic: same iteration always produces same key
func (r *RotatingVaultKey) deriveVaultKey(iteration uint64) ([]byte, error) {
	// Combine master key with iteration number
	h, err := blake2b.New256(r.masterKey)
	if err != nil {
		return nil, err
	}

	// Write iteration as context
	iterBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(iterBytes, iteration)
	h.Write([]byte("vault-key-rotation-v1"))
	h.Write(iterBytes)

	return h.Sum(nil), nil
}

// Lock clears all keys from memory
func (r *RotatingVaultKey) Lock() {
	if r.currentVaultKey != nil {
		for i := range r.currentVaultKey {
			r.currentVaultKey[i] = 0
		}
		r.currentVaultKey = nil
	}
	if r.masterKey != nil {
		for i := range r.masterKey {
			r.masterKey[i] = 0
		}
		r.masterKey = nil
	}
}

// GetRotationInfo returns rotation status
func (r *RotatingVaultKey) GetRotationInfo() RotationInfo {
	return RotationInfo{
		CurrentIteration: r.currentIteration,
		LastRotation:     r.lastRotation,
		NextRotation:     r.nextRotation,
		RotationInterval: r.rotationInterval,
	}
}

// RotationInfo contains rotation status
type RotationInfo struct {
	CurrentIteration uint64
	LastRotation     time.Time
	NextRotation     time.Time
	RotationInterval time.Duration
}
