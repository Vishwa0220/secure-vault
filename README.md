# Secure Vault - Offline Secret Management Service

A production-grade, offline secret management service built with Go, MongoDB, and libsodium cryptography. Designed for maximum security with zero internet access.

## Features

- **Cryptographically Secure**: Uses ONLY libsodium API functions (no custom crypto)
- **Offline First**: Runs completely isolated with internal-only Docker network
- **Key Hierarchy**: Strict RootKey → VaultKey → SecretKeys architecture
- **Secret Versioning**: Full version history with rotation support
- **Grace Periods**: Smooth secret rotation with configurable grace periods
- **Audit Log**: Hash-chained, tamper-evident audit trail
- **Encrypted Backups**: Export vault data (encrypted, useless without passphrase)
- **Zero Plaintext**: No secrets ever written to disk, env vars, or logs

## Architecture

### Key Hierarchy

```
Passphrase (user input)
    ↓ crypto_pwhash (Argon2id)
RootKey (ephemeral, derived at unlock, never stored)
    ↓ crypto_aead_xchacha20poly1305_ietf_encrypt
VaultKey (stored encrypted, decrypted at unlock, in-memory)
    ↓ crypto_kdf_derive_from_key
SecretKeys (per-secret derived keys)
    ↓ crypto_aead_xchacha20poly1305_ietf_encrypt
Secrets (stored encrypted in MongoDB)
```

### Cryptographic Operations (libsodium API only)

| Operation | libsodium Function | Purpose |
|-----------|-------------------|---------|
| Key Derivation | `crypto_pwhash` (Argon2id) | Derive RootKey from passphrase |
| Encryption/Decryption | `crypto_aead_xchacha20poly1305_ietf_*` | Encrypt VaultKey and all secrets |
| Key Derivation | `crypto_kdf_derive_from_key` | Derive per-secret keys from VaultKey |
| Audit Hashing | `crypto_generichash` | Hash-chain audit log entries |

### Components

1. **Crypto Module** (`pkg/crypto/crypto.go`)
   - Pure libsodium API wrapper
   - No custom cryptography
   - All operations use library functions

2. **Vault Service** (`pkg/vault/vault.go`)
   - Core business logic
   - Manages key hierarchy
   - Enforces security policies

3. **API Server** (`cmd/server/`)
   - REST API for vault operations
   - Runs on port 8080 (localhost only)

4. **CLI Tool** (`cmd/cli/`)
   - User-friendly command-line interface
   - Supports all vault operations

5. **MongoDB**
   - Stores encrypted vault data only
   - No plaintext ever persists

## Installation

### Prerequisites

- Docker and Docker Compose
- Go 1.21+ (for local development)

### Quick Start

1. **Clone and build**:
```bash
cd /home/ubuntu/go/src/secure-vault
docker-compose up -d --build
```

2. **Verify services are running**:
```bash
docker-compose ps
curl http://localhost:8080/health
```

3. **Access the Web UI**:
```
Open your browser to: http://localhost:8080
```

4. **Build CLI locally** (optional):
```bash
go build -o vault-cli ./cmd/cli
```

## Usage

### Web Interface (Recommended)

The easiest way to interact with the vault is through the web interface:

1. **Open browser**: Navigate to `http://localhost:8080`
2. **Initialize vault**: Go to the "Initialize" tab and create a passphrase
3. **Manage secrets**: Use the intuitive UI to store, retrieve, and rotate secrets
4. **Monitor operations**: View real-time console output for all operations
5. **Verify integrity**: Check audit log integrity with one click

**Features**:
- Beautiful, responsive UI
- Real-time status indicators
- Secure passphrase input (masked)
- Secret visibility toggle (blurred by default)
- One-click backup and download
- Audit log verification
- Console output for all operations

### CLI Tool

For automation and scripting, use the command-line interface:

### Initialize Vault

```bash
./vault-cli init
# Enter passphrase: ****
# Confirm passphrase: ****
# ✓ Vault initialized successfully
```

### Unlock Vault

```bash
./vault-cli unlock
# Enter passphrase: ****
# ✓ Vault unlocked successfully
```

### Store Secret

```bash
./vault-cli put database_password "super_secret_123"
# ✓ Secret 'database_password' stored successfully

# With metadata
./vault-cli put api_key "key123" --metadata '{"env":"production","rotation_date":"2024-01-15"}'
```

### Retrieve Secret

```bash
./vault-cli get database_password
# Secret ID: database_password
# Version: 1
# Value: super_secret_123

# Get specific version
./vault-cli get database_password --version 2
```

### Rotate Secret

```bash
./vault-cli rotate database_password "new_super_secret_456" --grace-period 48
# ✓ Secret 'database_password' rotated successfully
# Grace period: 48 hours
```

During the grace period:
- New version is active (version 2)
- Old version remains accessible (version 1)
- Applications can gradually migrate

### Create Backup

```bash
./vault-cli backup -o backup.json
# ✓ Backup saved to backup.json
```

**Important**: Backup contains only encrypted data. It's useless without the passphrase.

### Verify Audit Log

```bash
./vault-cli verify-audit
# ✓ Audit log is valid - no tampering detected
```

If tampering is detected:
```bash
./vault-cli verify-audit
# ✗ Audit log integrity check FAILED - tampering detected!
#
# Errors:
#   - Entry 5: hash mismatch (tampering detected)
#   - Entry 6: previous hash mismatch (chain broken)
```

### Lock Vault

```bash
./vault-cli lock
# ✓ Vault locked successfully
```

### Check Status

```bash
./vault-cli status
# Initialized: true
# Unlocked: false
```

## API Reference

### REST API Endpoints

Base URL: `http://localhost:8080/api/v1`

#### POST /init
Initialize vault with passphrase.

```bash
curl -X POST http://localhost:8080/api/v1/init \
  -H "Content-Type: application/json" \
  -d '{"passphrase":"my_secure_passphrase"}'
```

#### POST /unlock
Unlock vault with passphrase.

```bash
curl -X POST http://localhost:8080/api/v1/unlock \
  -H "Content-Type: application/json" \
  -d '{"passphrase":"my_secure_passphrase"}'
```

#### POST /lock
Lock vault (clear VaultKey from memory).

```bash
curl -X POST http://localhost:8080/api/v1/lock
```

#### GET /status
Get vault status.

```bash
curl http://localhost:8080/api/v1/status
```

#### POST /secrets
Store a secret.

```bash
curl -X POST http://localhost:8080/api/v1/secrets \
  -H "Content-Type: application/json" \
  -d '{
    "secret_id": "my_secret",
    "value": "secret_value",
    "metadata": {"env": "prod"}
  }'
```

#### GET /secrets
Retrieve a secret.

```bash
curl "http://localhost:8080/api/v1/secrets?secret_id=my_secret"
curl "http://localhost:8080/api/v1/secrets?secret_id=my_secret&version=2"
```

#### POST /secrets/rotate
Rotate a secret.

```bash
curl -X POST http://localhost:8080/api/v1/secrets/rotate \
  -H "Content-Type: application/json" \
  -d '{
    "secret_id": "my_secret",
    "new_value": "new_secret_value",
    "grace_period_hours": 24
  }'
```

#### GET /backup
Create encrypted backup.

```bash
curl http://localhost:8080/api/v1/backup > backup.json
```

#### GET /audit/verify
Verify audit log integrity.

```bash
curl http://localhost:8080/api/v1/audit/verify
```

## Security Guarantees

### Cryptographic Guarantees

1. **No Custom Cryptography**: Every cryptographic operation uses libsodium API functions
2. **Key Derivation**: Argon2id with interactive parameters (64MB memory, 2 ops)
3. **Encryption**: XChaCha20-Poly1305 AEAD (authenticated encryption)
4. **Key Isolation**: Per-secret keys derived using crypto_kdf
5. **Audit Integrity**: Hash-chained using crypto_generichash (BLAKE2b)

### Operational Security

1. **RootKey**: Derived only at unlock, immediately cleared after use, never stored
2. **VaultKey**: Stored encrypted, kept in memory only when unlocked
3. **Secrets**: Always encrypted at rest, decrypted only in memory for API responses
4. **No Plaintext Leakage**: No secrets in logs, environment variables, or disk
5. **Memory Clearing**: Sensitive data zeroed after use
6. **Offline Operation**: Internal-only Docker network, zero internet access
7. **Localhost Only**: API bound to 127.0.0.1, not accessible externally

### Audit Trail

- Every operation logged with hash chaining
- Tamper-evident: any modification breaks the chain
- Includes: action, timestamp, secret ID, version, success/failure
- Verifiable with `verify-audit` command

## Network Isolation

The Docker Compose configuration uses an **internal-only network**:

```yaml
networks:
  vault_internal:
    driver: bridge
    internal: true  # NO internet access
```

- Services can only communicate with each other
- No outbound internet connectivity
- No inbound external access (except localhost:8080)

## Development

### Project Structure

```
secure-vault/
├── cmd/
│   ├── server/          # API server
│   └── cli/             # CLI tool
├── pkg/
│   ├── crypto/          # Cryptography (libsodium only)
│   ├── models/          # Data models
│   ├── vault/           # Core vault logic
│   └── api/             # API handlers
├── Dockerfile           # Multi-stage build
├── docker-compose.yml   # Isolated deployment
├── go.mod              # Go dependencies
└── README.md           # This file
```

### Building Locally

```bash
# Install libsodium
# Ubuntu/Debian:
sudo apt-get install libsodium-dev

# macOS:
brew install libsodium

# Build
go build -o vault-server ./cmd/server
go build -o vault-cli ./cmd/cli

# Run server
export MONGO_URI="mongodb://localhost:27017"
./vault-server

# Use CLI
./vault-cli --api http://localhost:8080 status
```

### Testing

```bash
# Run all tests
go test ./...

# Test with race detector
go test -race ./...

# Test crypto module
go test ./pkg/crypto -v
```

## Operational Guidelines

### Backup Strategy

1. **Regular Backups**: Schedule regular encrypted backups
2. **Secure Storage**: Store backups in encrypted, access-controlled location
3. **Test Restores**: Periodically verify backup restoration
4. **Passphrase Management**: Use strong passphrases, consider key splitting

### Secret Rotation

1. **Grace Periods**: Use appropriate grace periods (24-48 hours typical)
2. **Version Tracking**: Monitor which applications use which versions
3. **Cleanup**: Remove old versions after grace period expires
4. **Automation**: Consider automating rotation for high-security secrets

### Monitoring

1. **Audit Log**: Regularly verify audit log integrity
2. **Access Patterns**: Monitor unusual access patterns
3. **Lock/Unlock**: Track unlock events
4. **Failed Operations**: Alert on authentication failures

### Disaster Recovery

1. **Passphrase Recovery**: Implement secure passphrase recovery process
2. **Backup Restoration**: Document and test backup restoration procedures
3. **Data Loss**: Plan for MongoDB data loss scenarios
4. **Container Failure**: Use Docker restart policies

## Performance Considerations

- **Argon2id**: Interactive parameters balance security and speed
- **Connection Pooling**: MongoDB driver handles connection pooling
- **In-Memory Keys**: VaultKey cached in memory when unlocked
- **Batch Operations**: Consider batching for multiple secret operations

## Limitations

1. **Single Vault**: One vault per deployment (can run multiple instances)
2. **No Clustering**: MongoDB not configured for replication (add if needed)
3. **No Access Control**: Single passphrase, no multi-user support (could extend)
4. **Memory Storage**: VaultKey lost on process restart (must unlock again)

## Security Considerations

### Threat Model

**Protected Against**:
- Disk compromise (all data encrypted)
- Network eavesdropping (internal-only network)
- Audit log tampering (hash chaining)
- Memory dumps after lock (keys cleared)

**Not Protected Against**:
- Passphrase compromise (no defense)
- Memory dumps while unlocked (VaultKey in RAM)
- Physical access to running containers
- Compromised host system

### Best Practices

1. **Strong Passphrases**: Use high-entropy passphrases (>100 bits)
2. **Lock When Idle**: Lock vault when not actively using
3. **Secure Host**: Harden the host system running Docker
4. **Audit Reviews**: Regularly review audit logs
5. **Backup Security**: Encrypt and restrict access to backups
6. **Container Updates**: Keep Docker images updated

## Troubleshooting

### Vault won't initialize
```bash
# Check if already initialized
./vault-cli status

# Check API connectivity
curl http://localhost:8080/health

# Check logs
docker-compose logs vault-server
```

### Cannot unlock vault
```bash
# Verify passphrase is correct
# Check MongoDB is running
docker-compose ps mongodb

# Check for corruption
./vault-cli verify-audit
```

### Audit verification fails
```bash
# Review audit log
docker-compose exec mongodb mongosh secure_vault --eval "db.audit_log.find()"

# Investigate reported errors
./vault-cli verify-audit
```

## License

This is a reference implementation for educational and evaluation purposes.

## Contributing

This is a self-contained reference implementation. For production use:
- Add comprehensive test coverage
- Implement access control (multi-user)
- Add MongoDB replication
- Implement key rotation for VaultKey
- Add metrics and monitoring
- Implement automated secret rotation
- Add compliance logging (FIPS, etc.)

## References

- [libsodium Documentation](https://libsodium.gitbook.io/)
- [Argon2id Specification](https://www.rfc-editor.org/rfc/rfc9106.html)
- [XChaCha20-Poly1305](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha)
- [BLAKE2 Hashing](https://www.blake2.net/)
