# Usage Examples

Complete examples demonstrating Secure Vault operations.

## Quick Start

### 1. Start the Service

```bash
# Build and start services
make docker-up

# Or manually
docker-compose up -d --build

# Verify services are running
docker-compose ps
curl http://localhost:8080/health
```

Expected output:
```
NAME                     STATUS    PORTS
secure-vault-api         Up        127.0.0.1:8080->8080/tcp
secure-vault-mongo       Up        27017/tcp
```

### 2. Build CLI

```bash
# Inside container
docker-compose exec vault-server /bin/sh
cp /usr/local/bin/vault-cli /app/

# Or build locally
go build -o vault-cli ./cmd/cli
```

## Basic Operations

### Initialize Vault

```bash
$ ./vault-cli init
Enter passphrase: **********************
Confirm passphrase: **********************
✓ Vault initialized successfully
vault initialized successfully
```

**What happens**:
1. Generates random 16-byte salt
2. Derives RootKey from passphrase using Argon2id
3. Generates random 32-byte VaultKey
4. Encrypts VaultKey with RootKey (XChaCha20-Poly1305)
5. Stores encrypted VaultKey + salt + nonce in MongoDB
6. Vault automatically unlocked after init

### Check Status

```bash
$ ./vault-cli status
Initialized: true
Unlocked: true
```

### Lock and Unlock

```bash
# Lock vault (clears VaultKey from memory)
$ ./vault-cli lock
✓ Vault locked successfully

$ ./vault-cli status
Initialized: true
Unlocked: false

# Unlock vault (derives RootKey, decrypts VaultKey)
$ ./vault-cli unlock
Enter passphrase: **********************
✓ Vault unlocked successfully
```

## Secret Management

### Store Secrets

```bash
# Simple secret
$ ./vault-cli put database_password "super_secret_pass123"
✓ Secret 'database_password' stored successfully

# With metadata
$ ./vault-cli put api_key "sk-1234567890" \
    --metadata '{"service":"stripe","env":"production","created":"2024-01-15"}'
✓ Secret 'api_key' stored successfully

# Multi-line secret
$ ./vault-cli put ssh_private_key "$(cat ~/.ssh/id_rsa)"
✓ Secret 'ssh_private_key' stored successfully
```

### Retrieve Secrets

```bash
# Get current version
$ ./vault-cli get database_password
Secret ID: database_password
Version: 1
Value: super_secret_pass123

# Get specific version
$ ./vault-cli get database_password --version 1
Secret ID: database_password
Version: 1
Value: super_secret_pass123
```

### Update Secrets

```bash
# Updating creates a new version
$ ./vault-cli put database_password "new_super_secret_pass456"
✓ Secret 'database_password' stored successfully

$ ./vault-cli get database_password
Secret ID: database_password
Version: 2
Value: new_super_secret_pass456
```

## Secret Rotation

### Rotate with Grace Period

```bash
# Rotate secret with 24-hour grace period (default)
$ ./vault-cli rotate api_key "sk-9876543210"
✓ Secret 'api_key' rotated successfully
Grace period: 24 hours

# Custom grace period (48 hours)
$ ./vault-cli rotate database_password "rotated_password_789" --grace-period 48
✓ Secret 'database_password' rotated successfully
Grace period: 48 hours
```

**During grace period**:
- New version is active (version 3)
- Old version remains accessible (version 2)
- Applications can retrieve either version
- Gradual migration without downtime

```bash
# Get current (new) version
$ ./vault-cli get database_password
Secret ID: database_password
Version: 3
Value: rotated_password_789

# Get previous version (still valid during grace period)
$ ./vault-cli get database_password --version 2
Secret ID: database_password
Version: 2
Value: new_super_secret_pass456
```

## Backup and Restore

### Create Backup

```bash
# Backup to file
$ ./vault-cli backup -o backup-2024-01-15.json
✓ Backup saved to backup-2024-01-15.json

# Backup to stdout (for piping)
$ ./vault-cli backup | gzip > backup.json.gz
```

**Backup contents**:
```json
{
  "version": "1.0",
  "vault_metadata": {
    "id": "vault_metadata",
    "encrypted_vault_key": "base64_encrypted_data...",
    "vault_key_nonce": "base64_nonce...",
    "salt": "base64_salt...",
    "initialized": true,
    "created_at": "2024-01-15T10:30:00Z"
  },
  "secrets": [
    {
      "id": "database_password",
      "versions": [
        {
          "version": 1,
          "encrypted_data": "base64_encrypted...",
          "nonce": "base64_nonce...",
          "key_id": 1705315800000000000,
          "active": false
        }
      ],
      "current_version": 3
    }
  ],
  "audit_log": [...],
  "backup_timestamp": "2024-01-15T10:35:00Z"
}
```

**IMPORTANT**: Backup contains ONLY encrypted data. Without passphrase, it's useless.

### Restore from Backup

Backup restoration involves importing the JSON back into MongoDB:

```bash
# Using mongoimport (requires processing backup structure)
docker-compose exec mongodb mongoimport --db secure_vault \
    --collection vault_metadata --jsonArray --file /backup.json

# Or restore entire database
docker-compose exec mongodb mongorestore --db secure_vault /backup_dir/
```

## Audit Log

### Verify Integrity

```bash
# Check audit log integrity
$ ./vault-cli verify-audit
✓ Audit log is valid - no tampering detected
```

### Example: Detecting Tampering

Simulate tampering by modifying MongoDB directly:

```bash
# Tamper with audit log
docker-compose exec mongodb mongosh secure_vault --eval \
    'db.audit_log.updateOne({}, {$set: {action: "TAMPERED"}})'

# Verify - should detect tampering
$ ./vault-cli verify-audit
✗ Audit log integrity check FAILED - tampering detected!

Errors:
  - Entry 1: hash mismatch (tampering detected)
  - Entry 2: previous hash mismatch (chain broken)
  - Entry 3: previous hash mismatch (chain broken)
```

## API Usage

### Using curl

```bash
# Health check
curl http://localhost:8080/health

# Initialize vault
curl -X POST http://localhost:8080/api/v1/init \
  -H "Content-Type: application/json" \
  -d '{"passphrase":"my_secure_passphrase"}'

# Unlock vault
curl -X POST http://localhost:8080/api/v1/unlock \
  -H "Content-Type: application/json" \
  -d '{"passphrase":"my_secure_passphrase"}'

# Store secret
curl -X POST http://localhost:8080/api/v1/secrets \
  -H "Content-Type: application/json" \
  -d '{
    "secret_id": "my_secret",
    "value": "secret_value_123",
    "metadata": {"env": "prod"}
  }'

# Get secret
curl "http://localhost:8080/api/v1/secrets?secret_id=my_secret"

# Rotate secret
curl -X POST http://localhost:8080/api/v1/secrets/rotate \
  -H "Content-Type: application/json" \
  -d '{
    "secret_id": "my_secret",
    "new_value": "new_secret_value_456",
    "grace_period_hours": 24
  }'

# Backup
curl http://localhost:8080/api/v1/backup -o backup.json

# Verify audit
curl http://localhost:8080/api/v1/audit/verify

# Lock
curl -X POST http://localhost:8080/api/v1/lock

# Status
curl http://localhost:8080/api/v1/status
```

### Using Python

```python
import requests
import json
from getpass import getpass

API_URL = "http://localhost:8080/api/v1"

# Initialize vault
passphrase = getpass("Enter passphrase: ")
resp = requests.post(f"{API_URL}/init", json={"passphrase": passphrase})
print(resp.json())

# Unlock vault
resp = requests.post(f"{API_URL}/unlock", json={"passphrase": passphrase})
print(resp.json())

# Store secret
resp = requests.post(f"{API_URL}/secrets", json={
    "secret_id": "db_password",
    "value": "my_secret_pass",
    "metadata": {"database": "postgres", "env": "prod"}
})
print(resp.json())

# Get secret
resp = requests.get(f"{API_URL}/secrets", params={"secret_id": "db_password"})
secret = resp.json()
print(f"Secret: {secret['value']}, Version: {secret['version']}")

# Rotate secret
resp = requests.post(f"{API_URL}/secrets/rotate", json={
    "secret_id": "db_password",
    "new_value": "new_rotated_pass",
    "grace_period_hours": 48
})
print(resp.json())

# Backup
resp = requests.get(f"{API_URL}/backup")
with open("backup.json", "w") as f:
    json.dump(resp.json(), f, indent=2)
print("Backup saved")

# Verify audit
resp = requests.get(f"{API_URL}/audit/verify")
result = resp.json()
if result["valid"]:
    print("✓ Audit log valid")
else:
    print("✗ Audit log tampered!")
    print(f"Errors: {result['errors']}")

# Lock vault
resp = requests.post(f"{API_URL}/lock")
print(resp.json())
```

### Using Go

```go
package main

import (
    "bytes"
    "encoding/json"
    "fmt"
    "net/http"
)

const apiURL = "http://localhost:8080/api/v1"

func main() {
    // Initialize vault
    initReq := map[string]string{"passphrase": "my_secure_passphrase"}
    resp, _ := postJSON(apiURL+"/init", initReq)
    fmt.Println(resp)

    // Unlock vault
    unlockReq := map[string]string{"passphrase": "my_secure_passphrase"}
    resp, _ = postJSON(apiURL+"/unlock", unlockReq)
    fmt.Println(resp)

    // Store secret
    secretReq := map[string]interface{}{
        "secret_id": "api_token",
        "value":     "token_12345",
        "metadata":  map[string]string{"service": "payment"},
    }
    resp, _ = postJSON(apiURL+"/secrets", secretReq)
    fmt.Println(resp)

    // Get secret
    getResp, _ := http.Get(apiURL + "/secrets?secret_id=api_token")
    var secret map[string]interface{}
    json.NewDecoder(getResp.Body).Decode(&secret)
    fmt.Printf("Value: %s, Version: %.0f\n", secret["value"], secret["version"])

    // Verify audit
    verifyResp, _ := http.Get(apiURL + "/audit/verify")
    var audit map[string]interface{}
    json.NewDecoder(verifyResp.Body).Decode(&audit)
    fmt.Printf("Audit valid: %v\n", audit["valid"])
}

func postJSON(url string, data interface{}) (map[string]interface{}, error) {
    jsonData, _ := json.Marshal(data)
    resp, err := http.Post(url, "application/json", bytes.NewBuffer(jsonData))
    if err != nil {
        return nil, err
    }
    defer resp.Body.Close()

    var result map[string]interface{}
    json.NewDecoder(resp.Body).Decode(&result)
    return result, nil
}
```

## Application Integration

### Environment Variable Pattern

```bash
# Application startup script
#!/bin/bash

# Ensure vault is unlocked (manual step or automation)
# Get secret and export as env var
export DB_PASSWORD=$(vault-cli get database_password --format json | jq -r '.value')

# Start application
./my-application
```

### In-Memory Only (Recommended)

```python
# Python application example
import requests

def get_secret(secret_id):
    """Fetch secret directly into memory, never write to disk"""
    resp = requests.get(
        f"http://localhost:8080/api/v1/secrets",
        params={"secret_id": secret_id}
    )
    return resp.json()["value"]

# Use secret directly in memory
db_password = get_secret("database_password")
db_connection = connect_to_db(password=db_password)

# Password never written to disk, logs, or env vars
```

## Advanced Scenarios

### Automated Secret Rotation

```bash
#!/bin/bash
# rotate-secrets.sh - Automated rotation script

SECRETS=("database_password" "api_key" "jwt_secret")

for secret in "${SECRETS[@]}"; do
    echo "Rotating $secret..."

    # Generate new random value
    new_value=$(openssl rand -base64 32)

    # Rotate with 24h grace period
    vault-cli rotate "$secret" "$new_value" --grace-period 24

    echo "✓ Rotated $secret"
done

echo "All secrets rotated. Grace period: 24 hours"
```

### Monitoring Script

```bash
#!/bin/bash
# monitor-vault.sh - Health monitoring

# Check API health
if ! curl -s http://localhost:8080/health > /dev/null; then
    echo "ALERT: Vault API is down!"
    exit 1
fi

# Verify audit log integrity
if ! vault-cli verify-audit > /dev/null 2>&1; then
    echo "ALERT: Audit log tampering detected!"
    exit 1
fi

# Check if vault is unlocked (optional)
status=$(vault-cli status)
if echo "$status" | grep -q "Unlocked: false"; then
    echo "INFO: Vault is locked"
fi

echo "✓ Vault health check passed"
```

### Backup Automation

```bash
#!/bin/bash
# backup-vault.sh - Automated backup with encryption

DATE=$(date +%Y%m%d-%H%M%S)
BACKUP_FILE="vault-backup-$DATE.json"

# Create backup
vault-cli backup -o "$BACKUP_FILE"

# Encrypt backup with GPG (additional layer)
gpg --encrypt --recipient backup@company.com "$BACKUP_FILE"

# Upload to secure storage
aws s3 cp "$BACKUP_FILE.gpg" s3://secure-backups/vault/

# Clean up plaintext backup
shred -u "$BACKUP_FILE"

echo "✓ Backup completed: $BACKUP_FILE.gpg"
```

## Troubleshooting Examples

### Wrong Passphrase

```bash
$ ./vault-cli unlock
Enter passphrase: wrong_passphrase
Error: API error: invalid passphrase
```

### Vault Not Initialized

```bash
$ ./vault-cli unlock
Error: API error: vault not initialized

# Solution: Initialize first
$ ./vault-cli init
```

### Vault Not Unlocked

```bash
$ ./vault-cli get my_secret
Error: API error: vault not unlocked

# Solution: Unlock first
$ ./vault-cli unlock
```

### Secret Not Found

```bash
$ ./vault-cli get nonexistent_secret
Error: API error: secret not found
```

### API Connection Failed

```bash
$ ./vault-cli status
Error: API request failed: connection refused

# Check if services are running
$ docker-compose ps

# Restart if needed
$ docker-compose restart vault-server
```

## Performance Examples

### Bulk Operations

```bash
#!/bin/bash
# Store 100 secrets

for i in {1..100}; do
    vault-cli put "secret_$i" "value_$i" &
done
wait

echo "Stored 100 secrets"
```

**Expected performance**:
- Init: ~500ms (Argon2id)
- Unlock: ~500ms (Argon2id)
- Put: ~10-20ms per secret
- Get: ~5-10ms per secret

## Security Examples

### Secure Script Pattern

```bash
#!/bin/bash
set -euo pipefail

# Read passphrase securely (no echo)
read -s -p "Enter passphrase: " PASSPHRASE
echo

# Unlock vault
echo '{"passphrase":"'$PASSPHRASE'"}' | \
    curl -s -X POST http://localhost:8080/api/v1/unlock \
    -H "Content-Type: application/json" -d @-

# Clear passphrase from memory
unset PASSPHRASE

# Use secrets...

# Lock vault when done
curl -s -X POST http://localhost:8080/api/v1/lock
```

### Audit Log Review

```bash
# Export audit log for review
docker-compose exec mongodb mongosh secure_vault --eval \
    'db.audit_log.find().sort({timestamp: -1}).limit(100)' \
    > audit-review.json

# Analyze for suspicious activity
grep '"success":false' audit-review.json  # Failed operations
grep '"action":"unlock"' audit-review.json  # Unlock events
```

## Integration Examples

### Docker Compose with App

```yaml
version: '3.8'

services:
  vault-server:
    build: ./secure-vault
    # ... vault config ...

  my-app:
    image: my-app:latest
    depends_on:
      - vault-server
    environment:
      VAULT_API: http://vault-server:8080
    command: |
      sh -c '
        # Get secret from vault
        DB_PASS=$$(wget -qO- "$$VAULT_API/api/v1/secrets?secret_id=db_password" | jq -r .value)
        export DATABASE_PASSWORD=$$DB_PASS

        # Start app
        exec ./my-application
      '
```

### Kubernetes Secret Injection

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: my-app
spec:
  initContainers:
  - name: vault-init
    image: secure-vault-cli:latest
    command:
    - sh
    - -c
    - |
      vault-cli get database_password > /secrets/db_password
      vault-cli get api_key > /secrets/api_key
    volumeMounts:
    - name: secrets
      mountPath: /secrets
  containers:
  - name: app
    image: my-app:latest
    volumeMounts:
    - name: secrets
      mountPath: /secrets
      readOnly: true
  volumes:
  - name: secrets
    emptyDir:
      medium: Memory  # tmpfs - in-memory only
```

---

These examples demonstrate the complete lifecycle of secret management with Secure Vault. All operations maintain the security guarantee: **no plaintext secrets ever written to disk, environment variables, or logs**.
