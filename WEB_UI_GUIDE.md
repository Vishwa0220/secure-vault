# Web UI Guide

## Overview

The Secure Vault Web Interface provides an intuitive, browser-based interface for managing your encrypted secrets. Built with vanilla JavaScript (no frameworks), it offers a clean and responsive experience.

## Accessing the Interface

1. Start the services: `docker-compose up -d`
2. Open browser: `http://localhost:8080`
3. The interface will automatically redirect from root to `/web/`

## Interface Layout

### Header
- **Status Bar**: Shows real-time vault status
  - Initialized: ✓ Yes / ✗ No
  - Unlocked: ✓ Yes / ✗ No
  - Refresh Status button for manual updates

### Tabs
Six main sections accessible via tabs:

1. **Initialize** - Create a new vault
2. **Unlock/Lock** - Manage vault access
3. **Secrets** - Store and retrieve secrets
4. **Rotate** - Rotate secrets with grace periods
5. **Backup** - Create and download encrypted backups
6. **Audit** - Verify audit log integrity

### Console
- Real-time output for all operations
- Color-coded messages (info, success, error, warning)
- Timestamps for all events
- Clear button to reset console

## Step-by-Step Usage

### 1. Initialize Vault (First Time Only)

**Steps**:
1. Click the **Initialize** tab
2. Enter a strong passphrase (minimum 8 characters recommended)
3. Confirm the passphrase
4. Click **Initialize Vault**

**What happens**:
- Salt generated (16 bytes random)
- RootKey derived from passphrase using Argon2id (~500ms)
- VaultKey generated (32 bytes random)
- VaultKey encrypted with RootKey (XChaCha20-Poly1305)
- Encrypted VaultKey + salt stored in MongoDB
- Vault automatically unlocked

**Security notes**:
- Passphrase is NEVER stored
- RootKey is cleared from memory immediately
- Only encrypted data is persisted

### 2. Unlock Vault

After locking or restarting the service:

**Steps**:
1. Click the **Unlock/Lock** tab
2. Enter your passphrase
3. Click **Unlock**

**What happens**:
- RootKey derived from passphrase (Argon2id)
- Encrypted VaultKey retrieved from MongoDB
- VaultKey decrypted and loaded into memory
- RootKey cleared immediately
- Vault ready for operations

**Note**: If passphrase is wrong, decryption will fail with error message.

### 3. Lock Vault

When you're done working:

**Steps**:
1. Click the **Unlock/Lock** tab
2. Click **Lock Vault**

**What happens**:
- VaultKey cleared from memory (zeroed)
- All secret operations disabled
- Vault must be unlocked again for access

### 4. Store Secrets

**Steps**:
1. Click the **Secrets** tab
2. In the "Store Secret" section:
   - Enter **Secret ID** (e.g., `database_password`)
   - Enter **Secret Value** (supports multi-line)
   - Optionally add **Metadata** as JSON (e.g., `{"env":"prod","owner":"team"}`)
3. Click **Store Secret**

**What happens**:
- SecretKey derived from VaultKey using crypto_kdf
- Secret encrypted with SecretKey (XChaCha20-Poly1305)
- Encrypted secret stored in MongoDB with version number
- SecretKey cleared from memory
- Audit log entry created

**Versioning**:
- First store creates version 1
- Subsequent stores create new versions (2, 3, ...)
- All versions retained (encrypted)

### 5. Retrieve Secrets

**Steps**:
1. Click the **Secrets** tab
2. In the "Retrieve Secret" section:
   - Enter **Secret ID**
   - Set **Version** (0 = current, or specific version number)
3. Click **Get Secret**

**Result display**:
- Secret ID shown
- Version number displayed
- **Value is blurred by default** for security
- Click **Show** button to reveal value
- Click **Hide** to blur again

**What happens**:
- Encrypted secret retrieved from MongoDB
- SecretKey derived from VaultKey
- Secret decrypted in memory
- Displayed in UI (never logged)
- SecretKey cleared

**Security**:
- Secret value is displayed blurred by default
- Must explicitly click "Show" to reveal
- Prevents shoulder surfing

### 6. Rotate Secrets

**Steps**:
1. Click the **Rotate** tab
2. Enter:
   - **Secret ID** of secret to rotate
   - **New Value** for the secret
   - **Grace Period** in hours (default: 24)
3. Click **Rotate Secret**

**What happens**:
- New version created with new value
- Old version marked with grace period end time
- Both versions remain accessible during grace period
- Applications can gradually migrate to new version

**Example scenario**:
```
Time 0:00 - Rotate database_password (grace period: 24h)
  - Version 2 created (new password)
  - Version 1 active until 24:00

Time 0:00-24:00 - Both versions work
  - Legacy apps use version 1
  - New apps use version 2

Time 24:00+ - Only version 2 accessible
  - Version 1 grace period expired
```

### 7. Create Backup

**Steps**:
1. Click the **Backup** tab
2. Click **Create Backup**
3. Review backup information:
   - Timestamp
   - Number of secrets
   - Number of audit entries
   - Preview of JSON data
4. Click **Download Backup JSON** to save file

**Backup contents**:
- Vault metadata (encrypted VaultKey, salt, nonce)
- All secrets (all versions, encrypted)
- Complete audit log (hash chain)
- Backup timestamp

**Critical**: Backup contains ONLY encrypted data
- Useless without passphrase
- Safe to store in less secure locations
- Still recommend encrypting with GPG for additional layer

**File format**:
```json
{
  "version": "1.0",
  "vault_metadata": { ... },
  "secrets": [ ... ],
  "audit_log": [ ... ],
  "backup_timestamp": "2024-01-15T10:30:00Z"
}
```

### 8. Verify Audit Log

**Steps**:
1. Click the **Audit** tab
2. Click **Verify Audit Log**

**Results**:
- **Valid**: Green box with ✓ message
  - "Audit log is valid - No tampering detected"
- **Invalid**: Red box with ✗ message
  - "Audit log integrity check FAILED - Tampering detected!"
  - List of specific errors shown

**What's checked**:
- Hash chain integrity (each entry hashes to next)
- Previous hash references (chain links)
- No missing entries
- No modified entries

**Example errors**:
- "Entry 5: hash mismatch (tampering detected)"
- "Entry 6: previous hash mismatch (chain broken)"

## Console Output

The console at the bottom shows all operations in real-time:

### Message Types

**Info (Blue)**:
- API requests
- Status updates
- General information

**Success (Green)**:
- Successful operations
- Confirmations
- Completions

**Error (Red)**:
- Failed operations
- API errors
- Validation failures

**Warning (Yellow)**:
- Validation warnings
- Recommendations
- Non-critical issues

### Example Console Session

```
[10:30:15] Secure Vault Web Interface loaded
[10:30:15] All secrets are encrypted using libsodium (Argon2id + XChaCha20-Poly1305)
[10:30:15] GET /status
[10:30:15] Status: Initialized=false, Unlocked=false
[10:30:30] POST /init
[10:30:31] ✓ vault initialized successfully
[10:30:31] Vault initialized and unlocked
[10:30:45] POST /secrets
[10:30:45] ✓ secret stored successfully
[10:31:00] GET /secrets?secret_id=database_password
[10:31:00] Retrieved secret: database_password (version 1)
```

## Keyboard Shortcuts

- **Enter** in passphrase fields: Submit form
  - Initialize confirm field → Initialize vault
  - Unlock passphrase field → Unlock vault

## Security Best Practices

### Passphrase Management
1. Use strong, unique passphrases (>20 characters)
2. Never reuse passphrases from other systems
3. Consider using a password manager
4. Don't write passphrase down in plaintext

### During Use
1. Lock vault when not actively using
2. Close browser tab when done
3. Don't leave secrets visible on screen
4. Use "Hide" button for secret values
5. Clear console if it contains sensitive info

### Screen Security
1. Be aware of shoulder surfing
2. Use privacy screen if in public
3. Don't take screenshots of revealed secrets
4. Blur is default for a reason - use it!

### Network Security
1. Only use over localhost (never expose to internet)
2. Consider SSH tunnel if accessing remote system
3. Don't use over insecure networks
4. Web UI communicates only with local API

## Troubleshooting

### Can't Access Web UI

**Problem**: Browser shows "Can't reach this page"

**Solutions**:
1. Check services are running: `docker-compose ps`
2. Verify port 8080 is accessible: `curl http://localhost:8080/health`
3. Check Docker logs: `docker-compose logs vault-server`
4. Restart services: `docker-compose restart`

### Vault Not Initialized

**Problem**: Error "vault not initialized" when unlocking

**Solution**: Must initialize vault first (Initialize tab)

### Invalid Passphrase

**Problem**: "invalid passphrase" error when unlocking

**Solutions**:
1. Double-check passphrase (case-sensitive)
2. Verify you're using the correct vault
3. If passphrase is lost, vault cannot be recovered
4. Restore from backup if available

### Operations Fail with "vault not unlocked"

**Problem**: Can't store/get secrets

**Solution**: Unlock vault first (Unlock/Lock tab)

### Secret Not Found

**Problem**: "secret not found" when retrieving

**Solutions**:
1. Verify secret ID spelling (case-sensitive)
2. Check vault is unlocked
3. Confirm secret was actually stored

### Console Shows Errors

**Problem**: Red error messages in console

**Solutions**:
1. Read error message carefully
2. Check vault status (initialized/unlocked)
3. Verify input fields are filled correctly
4. Try refreshing page if persistent issues

## Technical Details

### Technology Stack
- **Frontend**: Vanilla HTML5, CSS3, JavaScript (ES6+)
- **No frameworks**: Zero dependencies
- **API**: REST API (JSON)
- **Security**: All crypto happens server-side

### Browser Compatibility
- Chrome/Edge 90+
- Firefox 88+
- Safari 14+
- No IE support (legacy)

### Performance
- **Initialize**: ~500ms (Argon2id)
- **Unlock**: ~500ms (Argon2id)
- **Store secret**: ~10-20ms
- **Get secret**: ~5-10ms
- **Page load**: <100ms

### Data Flow

```
Browser (UI)
    ↓ HTTPS (localhost)
API Server (Go + Gin)
    ↓ libsodium API calls
Cryptographic Operations
    ↓ Encrypted data
MongoDB Storage
```

### What's Sent to Server
- Passphrases (for init/unlock only)
- Secret IDs and values (encrypted server-side)
- Operation requests

### What's NEVER Sent
- Pre-derived keys
- Intermediate cryptographic values
- Browser's internal state

### Storage
- **Browser**: No localStorage, no cookies
- **Server memory**: VaultKey (when unlocked)
- **MongoDB**: Only encrypted data

## Advanced Features

### Metadata Usage

When storing secrets, you can add metadata:

```json
{
  "env": "production",
  "owner": "platform-team",
  "rotation_date": "2024-02-15",
  "compliance": "PCI-DSS"
}
```

**Use cases**:
- Track secret ownership
- Document rotation schedules
- Compliance requirements
- Environment tagging

### Version Management

During grace period, you can access specific versions:

1. **Version 0** (default): Gets current version
2. **Version N**: Gets specific version (if in grace period)

Example:
```
Secret "api_key":
  - Version 1: Original key (grace period until 24:00)
  - Version 2: New key (current)

Get version 0 → Returns version 2 (current)
Get version 1 → Returns version 1 (if before 24:00)
Get version 2 → Returns version 2
```

### Backup Workflow

Recommended backup workflow:

1. **Regular backups**: Create daily/weekly backups
2. **Download**: Save JSON file locally
3. **Encrypt**: Optionally encrypt with GPG
4. **Store**: Keep in secure location (encrypted storage)
5. **Test**: Periodically test restoration

Example GPG encryption:
```bash
gpg --encrypt --recipient backup@company.com vault-backup.json
```

## FAQ

**Q: Is the web interface secure?**
A: Yes. All cryptography happens server-side using libsodium. The UI is just a client for the API. Secrets are blurred by default, and nothing is stored in the browser.

**Q: Can I use this over the internet?**
A: No. This is designed for local/internal use only. The Docker network is internal-only with no internet access.

**Q: What happens if I forget my passphrase?**
A: The vault cannot be recovered. The passphrase is the only way to derive the RootKey. Keep backups and secure passphrases.

**Q: Can I change my passphrase?**
A: Not currently supported. Would require re-encrypting the VaultKey with a new RootKey.

**Q: How do I access this from another machine?**
A: Use SSH tunnel: `ssh -L 8080:localhost:8080 user@vault-host`. Then access `http://localhost:8080` on your machine.

**Q: Can multiple users access simultaneously?**
A: Yes, but there's no access control. Anyone who unlocks the vault has full access.

**Q: Is this FIPS 140-2 compliant?**
A: libsodium is not FIPS certified, but uses the same algorithms (with better implementations). For FIPS compliance, you'd need to use OpenSSL FIPS module.

## Support

For issues, questions, or contributions:
- Check the main README.md for architecture details
- Review SECURITY.md for cryptographic implementation
- See EXAMPLES.md for usage patterns
- Check Docker logs: `docker-compose logs`
