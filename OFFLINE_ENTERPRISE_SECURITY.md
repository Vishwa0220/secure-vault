# Offline Enterprise Security Architecture

## Executive Summary

This document describes an **offline, compliance-ready security architecture** that eliminates user-controlled passphrases and implements hardware-backed key management with automatic rotation.

## Problem Statement

**Current Architecture Issues:**
- **Single Point of Failure:** User passphrase compromise = full vault breach
- **No Auto-Rotation:** Manual key management increases risk
- **Compliance Gaps:** SOC 2, PCI-DSS, HIPAA require hardware backing
- **Human Factor:** Weak passphrases, phishing, social engineering

## Solution: Multi-Layer Hardware-Backed Security

### Architecture Overview

```
┌─────────────────────────────────────────────────────────────┐
│                    OFFLINE ENTERPRISE VAULT                  │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌────────────────────────────────────────────────────┐    │
│  │  Layer 1: Hardware Root of Trust                   │    │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐         │    │
│  │  │   TPM    │  │   HSM    │  │  Tokens  │         │    │
│  │  │ (Primary)│  │(Optional)│  │(Quorum)  │         │    │
│  │  └────┬─────┘  └────┬─────┘  └────┬─────┘         │    │
│  │       └─────────────┼─────────────┘               │    │
│  │                     ▼                              │    │
│  │            Hardware-Sealed MasterKey               │    │
│  └────────────────────┬───────────────────────────────┘    │
│                       ▼                                     │
│  ┌────────────────────────────────────────────────────┐    │
│  │  Layer 2: Shamir's Secret Sharing (M-of-N)         │    │
│  │  ┌────────┐  ┌────────┐  ┌────────┐  ┌────────┐  │    │
│  │  │Share 1 │  │Share 2 │  │Share 3 │  │Share N │  │    │
│  │  │Security│  │ Ops    │  │ DevOps │  │  DR    │  │    │
│  │  └────┬───┘  └───┬────┘  └───┬────┘  └───┬────┘  │    │
│  │       └──────────┼───────────┼───────────┘        │    │
│  │                  ▼ (Require M shares)              │    │
│  │          Reconstructed VaultMasterKey              │    │
│  └────────────────────┬───────────────────────────────┘    │
│                       ▼                                     │
│  ┌────────────────────────────────────────────────────┐    │
│  │  Layer 3: Auto-Rotating VaultKey (hourly)          │    │
│  │  ┌─────────────┐  ┌─────────────┐  ┌──────────┐  │    │
│  │  │ VaultKey_t0 │→ │ VaultKey_t1 │→ │VaultKey_tn│ │    │
│  │  │  (expired)  │  │  (current)  │  │  (next)   │  │    │
│  │  └─────────────┘  └─────────────┘  └──────────┘  │    │
│  └────────────────────┬───────────────────────────────┘    │
│                       ▼                                     │
│  ┌────────────────────────────────────────────────────┐    │
│  │  Layer 4: Per-Secret Keys (existing)                │    │
│  │  SecretKey = KDF(VaultKey_current, SecretID, KeyID)│    │
│  └────────────────────────────────────────────────────┘    │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

## Implementation Components

### 1. Hardware Root of Trust (Primary Option: TPM)

**Trusted Platform Module (TPM 2.0)**

✅ **Advantages:**
- Available on most modern servers/laptops
- Tamper-resistant chip on motherboard
- Cryptographically binds keys to hardware
- No additional hardware cost
- Offline by design

**Implementation:**
```go
// Use TPM to seal/unseal the MasterKey
// Key is bound to PCR (Platform Configuration Registers)
// Can only be unsealed on same hardware with same configuration

package tpm

import (
    "github.com/google/go-tpm/tpm2"
    "github.com/google/go-tpm/tpmutil"
)

type TPMKeyStore struct {
    device io.ReadWriteCloser
    handle tpmutil.Handle
}

// SealMasterKey encrypts the master key using TPM
// Key can only be unsealed on this specific hardware
func (t *TPMKeyStore) SealMasterKey(masterKey []byte, pcrs []int) error {
    // Seal to PCR values (boot state, OS state, etc.)
    // TPM will only unseal if PCRs match (same hardware, same boot)
}

// UnsealMasterKey retrieves the master key from TPM
func (t *TPMKeyStore) UnsealMasterKey() ([]byte, error) {
    // TPM verifies PCR values automatically
    // Returns error if hardware/boot state changed
}
```

**Security Properties:**
- Keys never leave TPM in plaintext
- Bound to specific hardware (no extraction)
- Resistant to physical attacks
- Attestation support (prove key is in TPM)

### 2. Shamir's Secret Sharing (Backup & Recovery)

**Problem:** TPM failure = data loss

**Solution:** Split master key into N shares, require M to reconstruct

**Configuration:**
- **5-of-9 scheme:** Need any 5 of 9 shares to recover
- **Share distribution:**
  - Share 1-3: Security team (3 people)
  - Share 4-6: Operations team (3 people)
  - Share 7-8: Executive team (2 people)
  - Share 9: Offline DR vault (cold storage)

**Implementation:**
```go
package shamir

import (
    "github.com/hashicorp/vault/shamir"
)

// SplitMasterKey divides master key into N shares (M required)
func SplitMasterKey(masterKey []byte, shares, threshold int) ([][]byte, error) {
    // Uses Lagrange interpolation over GF(256)
    return shamir.Split(masterKey, shares, threshold)
}

// RecombineMasterKey reconstructs master key from M shares
func RecombineMasterKey(shares [][]byte) ([]byte, error) {
    return shamir.Combine(shares)
}

// Example: Initialize vault
// 1. Generate random MasterKey (32 bytes)
// 2. Split into 9 shares (5 required)
// 3. Distribute to stakeholders
// 4. Seal reconstructed key in TPM
// 5. Destroy plaintext MasterKey from memory
```

**Recovery Procedure:**
1. TPM hardware failure detected
2. Incident response team assembles
3. Collect 5+ shares from stakeholders (separation of duties)
4. Reconstruct MasterKey
5. Seal into new TPM hardware
6. Destroy shares from memory
7. Audit log records entire process

### 3. Automatic VaultKey Rotation

**Current Issue:** VaultKey is static (compromise = full breach)

**Solution:** Rotate VaultKey every N hours, re-encrypt secrets seamlessly

**Rotation Flow:**
```
Time T0:
- VaultKey_v1 (active) encrypts all secrets
- VaultKey_v1 sealed by MasterKey in TPM

Time T1 (rotation):
1. Generate new VaultKey_v2
2. Decrypt all secrets with VaultKey_v1
3. Re-encrypt all secrets with VaultKey_v2
4. Mark VaultKey_v1 as "grace period" (24h for rollback)
5. After grace period, destroy VaultKey_v1

Time T2:
- VaultKey_v2 (active)
- VaultKey_v1 (destroyed)
```

**Implementation:**
```go
package vault

type VaultKeyRotation struct {
    CurrentKeyVersion int
    CurrentKey        []byte  // VaultKey_vN
    PreviousKey       []byte  // VaultKey_vN-1 (grace period)
    NextRotation      time.Time
    GracePeriodEnd    time.Time
}

// AutoRotate runs as background goroutine
func (v *VaultService) AutoRotate(ctx context.Context, interval time.Duration) {
    ticker := time.NewTicker(interval) // e.g., 24 hours
    defer ticker.Stop()

    for {
        select {
        case <-ticker.C:
            if err := v.RotateVaultKey(ctx); err != nil {
                // Log error, alert ops team
                v.logAudit(ctx, "vault-key-rotation", "", 0, false, err.Error(), nil)
            }
        case <-ctx.Done():
            return
        }
    }
}

// RotateVaultKey performs the rotation
func (v *VaultService) RotateVaultKey(ctx context.Context) error {
    // 1. Generate new VaultKey
    newVaultKey, err := v.crypto.GenerateVaultKey()
    if err != nil {
        return err
    }

    // 2. Get all secrets
    secrets, err := v.getAllSecrets(ctx)
    if err != nil {
        clearBytes(newVaultKey)
        return err
    }

    // 3. Re-encrypt all secrets with new VaultKey
    for _, secret := range secrets {
        // Decrypt with old VaultKey
        for i := range secret.Versions {
            if secret.Versions[i].Active {
                oldSecretKey, _ := v.crypto.DeriveSecretKey(v.vaultKey, secret.ID, secret.Versions[i].KeyID)
                plaintext, _ := v.crypto.DecryptSecret(/* ... use oldSecretKey ... */)
                clearBytes(oldSecretKey)

                // Encrypt with new VaultKey
                newKeyID := uint64(time.Now().UnixNano())
                newSecretKey, _ := v.crypto.DeriveSecretKey(newVaultKey, secret.ID, newKeyID)
                ciphertext, nonce, _ := v.crypto.EncryptSecret(plaintext, newSecretKey, []byte(secret.ID))
                clearBytes(newSecretKey)
                clearBytes(plaintext)

                // Update version
                secret.Versions[i].EncryptedData = v.crypto.EncodeBase64(ciphertext)
                secret.Versions[i].Nonce = v.crypto.EncodeBase64(nonce)
                secret.Versions[i].KeyID = newKeyID
                secret.Versions[i].RotatedAt = time.Now()
            }
        }

        // Save updated secret
        v.updateSecret(ctx, secret)
    }

    // 4. Update VaultKey
    v.previousVaultKey = v.vaultKey // Keep for grace period
    v.vaultKey = newVaultKey
    v.vaultKeyVersion++
    v.gracePeriodEnd = time.Now().Add(24 * time.Hour)

    // 5. Seal new VaultKey in TPM
    v.tpm.SealVaultKey(newVaultKey, v.vaultKeyVersion)

    // 6. Audit log
    v.logAudit(ctx, "vault-key-rotation", "", 0, true, "", map[string]interface{}{
        "new_version":      v.vaultKeyVersion,
        "secrets_rotated":  len(secrets),
        "next_rotation":    time.Now().Add(24 * time.Hour),
    })

    return nil
}

// CleanupGracePeriod removes old keys after grace period
func (v *VaultService) CleanupGracePeriod(ctx context.Context) {
    if time.Now().After(v.gracePeriodEnd) && v.previousVaultKey != nil {
        clearBytes(v.previousVaultKey)
        v.previousVaultKey = nil
        v.logAudit(ctx, "vault-key-cleanup", "", 0, true, "previous key destroyed", nil)
    }
}
```

**Rotation Schedule:**
- **Development:** Every 1 hour (testing)
- **Staging:** Every 24 hours
- **Production:** Every 7 days (configurable)

### 4. Hardware Token Quorum (Optional Enhancement)

**Use Case:** Multi-party authorization for critical operations

**Implementation:**
```
- YubiKey 1 (Security Officer)
- YubiKey 2 (Operations Lead)
- YubiKey 3 (CTO)

Operations requiring 2-of-3:
- Initialize vault
- Emergency unlock
- Restore from backup
- Change rotation policy
```

**Implementation:**
```go
package yubikey

import (
    "github.com/go-piv/piv-go/piv"
)

type YubiKeyQuorum struct {
    RequiredTokens int
    Tokens         []*piv.YubiKey
}

// AuthorizeOperation requires M-of-N tokens
func (q *YubiKeyQuorum) AuthorizeOperation(operation string) error {
    authenticated := 0

    for _, token := range q.Tokens {
        // Challenge-response authentication
        if q.authenticateToken(token) {
            authenticated++
        }

        if authenticated >= q.RequiredTokens {
            return nil // Quorum reached
        }
    }

    return errors.New("insufficient authorization")
}
```

## Compliance Mapping

### SOC 2 Type II

| Control | Implementation |
|---------|---------------|
| **CC6.1** - Logical access controls | TPM hardware binding + Shamir sharing |
| **CC6.6** - Encryption at rest | XChaCha20-Poly1305 with auto-rotation |
| **CC6.7** - Key management | TPM sealed keys + automatic rotation |
| **CC7.2** - Monitoring | Audit log with hash chaining |

### PCI-DSS v4.0

| Requirement | Implementation |
|-------------|---------------|
| **3.5.1** - Cryptographic keys stored securely | TPM sealed, never in plaintext |
| **3.6.1** - Key rotation procedures | Automatic rotation every 7 days |
| **3.6.4** - Key custodian separation | Shamir 5-of-9 shares across teams |
| **10.2** - Audit logging | Immutable hash-chained audit log |

### HIPAA

| Control | Implementation |
|---------|---------------|
| **§164.312(a)(2)(iv)** - Encryption | Hardware-backed AEAD encryption |
| **§164.312(e)(2)(ii)** - Key management | TPM + auto-rotation |
| **§164.308(a)(1)(ii)(D)** - Access controls | Quorum-based authorization |

### NIST SP 800-57

| Guideline | Implementation |
|-----------|---------------|
| **Key Generation** | CSPRNG (TPM RNG) |
| **Key Storage** | TPM sealed storage |
| **Key Rotation** | Automated, every 7 days |
| **Key Destruction** | Secure memory clearing |

## Operational Procedures

### Initial Setup (One-Time)

```bash
# 1. Generate MasterKey on airgapped machine
./secure-vault init-master --shamir-shares=9 --shamir-threshold=5

# Output:
# MasterKey generated (32 bytes)
# Split into 9 shares (5 required to recover)
#
# Share 1: [base64-encoded] → Security Officer 1
# Share 2: [base64-encoded] → Security Officer 2
# Share 3: [base64-encoded] → Security Officer 3
# Share 4: [base64-encoded] → Ops Lead 1
# Share 5: [base64-encoded] → Ops Lead 2
# Share 6: [base64-encoded] → Ops Lead 3
# Share 7: [base64-encoded] → CTO
# Share 8: [base64-encoded] → CEO
# Share 9: [base64-encoded] → DR Vault (offline)

# 2. Seal MasterKey in TPM
./secure-vault seal-to-tpm --master-key-file=master.key

# Output:
# MasterKey sealed to TPM
# Bound to PCRs: [0, 7, 14] (UEFI, SecureBoot, MOK)
# Handle: 0x81000001

# 3. Destroy plaintext MasterKey
shred -vfz -n 10 master.key

# 4. Start vault with auto-rotation
./secure-vault server --rotation-interval=168h --enable-tpm
```

### Normal Operations

```bash
# Vault unlocks automatically using TPM (no passphrase!)
./secure-vault server

# Auto-rotation happens in background
# No manual intervention required
```

### Disaster Recovery

```bash
# Scenario: TPM hardware failure

# 1. Assemble quorum (5 share holders)
# 2. Each provides their share
./secure-vault recover-master \
    --share1=<base64> \
    --share2=<base64> \
    --share3=<base64> \
    --share4=<base64> \
    --share5=<base64>

# Output:
# MasterKey reconstructed successfully
# Ready to seal to new TPM

# 3. Seal to new TPM hardware
./secure-vault seal-to-tpm --master-key-reconstructed

# 4. Verify vault access
./secure-vault verify-unlock

# 5. Destroy reconstructed key from memory
# (automatic after sealing)
```

## Security Analysis

### Threat Model

| Attack Vector | Current Risk | Mitigated By |
|---------------|-------------|--------------|
| **Phishing user passphrase** | ❌ High | ✅ No passphrase, TPM only |
| **Brute force passphrase** | ❌ High | ✅ No passphrase to brute force |
| **Compromise single admin** | ❌ High | ✅ Requires 5-of-9 shares |
| **Memory dump attack** | ⚠️ Medium | ✅ Auto-rotation limits window |
| **VaultKey compromise** | ⚠️ Medium | ✅ Rotated every 7 days |
| **Physical server theft** | ⚠️ Medium | ✅ TPM binding prevents extraction |
| **Insider threat** | ⚠️ Medium | ✅ Separation of duties, audit log |
| **TPM hardware failure** | ⚠️ Low | ✅ Shamir recovery |

### Defense in Depth

```
Layer 1 (Physical):  TPM tamper-resistant chip
Layer 2 (Crypto):    Argon2id → XChaCha20 → BLAKE2b
Layer 3 (Backup):    Shamir 5-of-9 secret sharing
Layer 4 (Rotation):  Automatic key rotation (7 days)
Layer 5 (Audit):     Immutable hash-chained audit log
Layer 6 (Access):    Quorum-based authorization
```

## Performance Impact

### Rotation Performance

**Baseline:** 10,000 secrets

| Operation | Time | Impact |
|-----------|------|--------|
| Generate new VaultKey | <1ms | Negligible |
| Re-encrypt 10,000 secrets | ~2-5s | Offline process |
| Update database | ~1-2s | Batch operation |
| **Total rotation time** | **~5-10s** | Transparent to users |

**Optimization:**
- Run rotation during maintenance window (2-5 AM)
- Incremental rotation (batch secrets)
- No downtime (grace period allows dual-key)

### TPM Performance

| Operation | TPM | Software | Overhead |
|-----------|-----|----------|----------|
| Seal/Unseal | 50ms | 1ms | +49ms |
| Unlock vault | 1x (startup) | - | One-time |

**Conclusion:** TPM overhead is one-time at startup, negligible impact.

## Implementation Roadmap

### Phase 1: TPM Integration (Week 1-2)
- [ ] Add TPM library (go-tpm/tpm2)
- [ ] Implement SealMasterKey/UnsealMasterKey
- [ ] Test on hardware with TPM 2.0
- [ ] Migrate from passphrase to TPM

### Phase 2: Shamir Secret Sharing (Week 3)
- [ ] Add Shamir library (hashicorp/vault/shamir)
- [ ] Implement key splitting/recombination
- [ ] Create share distribution tooling
- [ ] Document recovery procedures

### Phase 3: Auto-Rotation (Week 4-5)
- [ ] Implement VaultKey rotation logic
- [ ] Add background rotation goroutine
- [ ] Implement grace period mechanism
- [ ] Add rollback capability

### Phase 4: Compliance & Audit (Week 6)
- [ ] Generate compliance reports
- [ ] Third-party security audit
- [ ] Penetration testing
- [ ] Documentation for auditors

## Cost Analysis

### Hardware Costs

| Component | Cost | Quantity | Total |
|-----------|------|----------|-------|
| Server with TPM 2.0 | $0 | 1 | $0 (most servers have TPM) |
| YubiKey 5 (optional) | $50 | 3 | $150 |
| **Total** | | | **$0-150** |

**vs. Cloud KMS:**
- AWS KMS: $1/key/month + $0.03/10k requests = $500-2000/month
- **Savings:** $6,000-24,000/year

### Operational Costs

| Task | Frequency | Time | Annual Cost |
|------|-----------|------|-------------|
| Rotation (auto) | Weekly | 0 min | $0 |
| Monitoring | Daily | 5 min | ~$1,000 |
| DR testing | Quarterly | 2 hours | ~$2,000 |
| **Total** | | | **~$3,000/year** |

## Conclusion

This architecture provides:

✅ **No Single Point of Failure:** Shamir 5-of-9 + TPM hardware binding
✅ **Automatic Rotation:** VaultKey rotates every 7 days
✅ **Compliance Ready:** Meets SOC 2, PCI-DSS, HIPAA requirements
✅ **Offline:** No cloud dependencies, airgapped operation
✅ **Hardware-Backed:** TPM tamper-resistant security
✅ **Auditable:** Immutable hash-chained logs
✅ **Cost-Effective:** ~$3k/year vs $20k/year for cloud KMS

**Next Steps:**
1. Review and approve architecture
2. Procure hardware (if YubiKeys needed)
3. Begin Phase 1 implementation (TPM integration)
4. Schedule security audit with third party
