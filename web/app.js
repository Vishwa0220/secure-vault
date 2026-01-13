// API Base URL
const API_BASE = '/api/v1';

// State
let backupData = null;

// Console logging
function logConsole(message, type = 'info') {
    const consoleOutput = document.getElementById('consoleOutput');
    const timestamp = new Date().toLocaleTimeString();
    const messageDiv = document.createElement('div');
    messageDiv.className = `console-message ${type}`;
    messageDiv.innerHTML = `<span class="timestamp">[${timestamp}]</span>${message}`;
    consoleOutput.appendChild(messageDiv);
    consoleOutput.scrollTop = consoleOutput.scrollHeight;
}

function clearConsole() {
    document.getElementById('consoleOutput').innerHTML = '';
}

// API Helper
async function apiRequest(endpoint, method = 'GET', body = null) {
    try {
        const options = {
            method,
            headers: {
                'Content-Type': 'application/json',
            },
        };

        if (body) {
            options.body = JSON.stringify(body);
        }

        logConsole(`${method} ${endpoint}`, 'info');

        const response = await fetch(API_BASE + endpoint, options);
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || 'API request failed');
        }

        logConsole(`✓ ${data.message || 'Success'}`, 'success');
        return data;
    } catch (error) {
        logConsole(`✗ Error: ${error.message}`, 'error');
        throw error;
    }
}

// Status Management
async function refreshStatus() {
    try {
        const status = await fetch(API_BASE + '/status').then(r => r.json());

        document.getElementById('initStatus').textContent = status.initialized ? '✓ Yes' : '✗ No';
        document.getElementById('initStatus').style.color = status.initialized ? '#10b981' : '#ef4444';

        document.getElementById('unlockStatus').textContent = status.unlocked ? '✓ Yes' : '✗ No';
        document.getElementById('unlockStatus').style.color = status.unlocked ? '#10b981' : '#ef4444';

        logConsole(`Status: Initialized=${status.initialized}, Unlocked=${status.unlocked}`, 'info');
    } catch (error) {
        logConsole(`Failed to refresh status: ${error.message}`, 'error');
    }
}

// Tab Management
function initTabs() {
    const tabBtns = document.querySelectorAll('.tab-btn');
    const tabContents = document.querySelectorAll('.tab-content');

    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const tabName = btn.getAttribute('data-tab');

            // Remove active class from all
            tabBtns.forEach(b => b.classList.remove('active'));
            tabContents.forEach(c => c.classList.remove('active'));

            // Add active class to clicked
            btn.classList.add('active');
            document.getElementById(`tab-${tabName}`).classList.add('active');
        });
    });
}

// Initialize Vault
async function initializeVault() {
    const passphrase = document.getElementById('initPassphrase').value;
    const confirm = document.getElementById('initPassphraseConfirm').value;

    if (!passphrase || !confirm) {
        logConsole('Please enter passphrase in both fields', 'warning');
        return;
    }

    if (passphrase !== confirm) {
        logConsole('Passphrases do not match', 'error');
        return;
    }

    if (passphrase.length < 8) {
        logConsole('Passphrase should be at least 8 characters', 'warning');
    }

    try {
        await apiRequest('/init', 'POST', { passphrase });

        // Clear inputs
        document.getElementById('initPassphrase').value = '';
        document.getElementById('initPassphraseConfirm').value = '';

        await refreshStatus();
        logConsole('Vault initialized and unlocked', 'success');
    } catch (error) {
        // Error already logged in apiRequest
    }
}

// Unlock Vault
async function unlockVault() {
    const passphrase = document.getElementById('unlockPassphrase').value;

    if (!passphrase) {
        logConsole('Please enter passphrase', 'warning');
        return;
    }

    try {
        await apiRequest('/unlock', 'POST', { passphrase });

        // Clear input
        document.getElementById('unlockPassphrase').value = '';

        await refreshStatus();
    } catch (error) {
        // Error already logged
    }
}

// Lock Vault
async function lockVault() {
    try {
        await apiRequest('/lock', 'POST');
        await refreshStatus();
    } catch (error) {
        // Error already logged
    }
}

// Put Secret
async function putSecret() {
    const secretId = document.getElementById('putSecretId').value;
    const value = document.getElementById('putSecretValue').value;
    const metadataStr = document.getElementById('putSecretMetadata').value;

    if (!secretId || !value) {
        logConsole('Secret ID and Value are required', 'warning');
        return;
    }

    const payload = {
        secret_id: secretId,
        value: value,
    };

    // Parse metadata if provided
    if (metadataStr.trim()) {
        try {
            payload.metadata = JSON.parse(metadataStr);
        } catch (e) {
            logConsole('Invalid JSON in metadata field', 'error');
            return;
        }
    }

    try {
        await apiRequest('/secrets', 'POST', payload);

        // Clear form
        document.getElementById('putSecretId').value = '';
        document.getElementById('putSecretValue').value = '';
        document.getElementById('putSecretMetadata').value = '';
    } catch (error) {
        // Error already logged
    }
}

// Get Secret
async function getSecret() {
    const secretId = document.getElementById('getSecretId').value;
    const version = document.getElementById('getSecretVersion').value;

    if (!secretId) {
        logConsole('Secret ID is required', 'warning');
        return;
    }

    try {
        let url = `/secrets?secret_id=${encodeURIComponent(secretId)}`;
        if (version && version !== '0') {
            url += `&version=${version}`;
        }

        const response = await fetch(API_BASE + url);
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || 'Failed to get secret');
        }

        // Display result
        document.getElementById('resultSecretId').textContent = data.secret_id;
        document.getElementById('resultSecretVersion').textContent = data.version;
        document.getElementById('resultSecretValue').textContent = data.value;
        document.getElementById('resultSecretValue').classList.remove('blurred');
        document.getElementById('toggleSecretBtn').textContent = 'Hide';
        document.getElementById('secretResult').style.display = 'block';

        logConsole(`Retrieved secret: ${data.secret_id} (version ${data.version})`, 'success');
    } catch (error) {
        logConsole(`✗ Error: ${error.message}`, 'error');
        document.getElementById('secretResult').style.display = 'none';
    }
}

// Toggle secret visibility
function toggleSecretVisibility() {
    const valueElement = document.getElementById('resultSecretValue');
    const btn = document.getElementById('toggleSecretBtn');

    if (valueElement.classList.contains('blurred')) {
        valueElement.classList.remove('blurred');
        btn.textContent = 'Hide';
    } else {
        valueElement.classList.add('blurred');
        btn.textContent = 'Show';
    }
}

// Rotate Secret
async function rotateSecret() {
    const secretId = document.getElementById('rotateSecretId').value;
    const newValue = document.getElementById('rotateNewValue').value;
    const gracePeriod = parseInt(document.getElementById('rotateGracePeriod').value);

    if (!secretId || !newValue) {
        logConsole('Secret ID and New Value are required', 'warning');
        return;
    }

    try {
        await apiRequest('/secrets/rotate', 'POST', {
            secret_id: secretId,
            new_value: newValue,
            grace_period_hours: gracePeriod,
        });

        // Clear form
        document.getElementById('rotateSecretId').value = '';
        document.getElementById('rotateNewValue').value = '';
        document.getElementById('rotateGracePeriod').value = '24';

        logConsole(`Secret rotated with ${gracePeriod}h grace period`, 'success');
    } catch (error) {
        // Error already logged
    }
}

// Create Backup
async function createBackup() {
    try {
        logConsole('Creating backup...', 'info');

        const response = await fetch(API_BASE + '/backup');
        backupData = await response.json();

        if (!response.ok) {
            throw new Error(backupData.error || 'Failed to create backup');
        }

        // Display backup info
        document.getElementById('backupTimestamp').textContent =
            new Date(backupData.backup_timestamp).toLocaleString();
        document.getElementById('backupSecretCount').textContent = backupData.secrets.length;
        document.getElementById('backupAuditCount').textContent = backupData.audit_log.length;
        document.getElementById('backupData').textContent =
            JSON.stringify(backupData, null, 2).substring(0, 500) + '...';

        document.getElementById('backupResult').style.display = 'block';
        document.getElementById('downloadBackupBtn').style.display = 'inline-block';

        logConsole(`✓ Backup created (${backupData.secrets.length} secrets, ${backupData.audit_log.length} audit entries)`, 'success');
    } catch (error) {
        logConsole(`✗ Error: ${error.message}`, 'error');
        document.getElementById('backupResult').style.display = 'none';
    }
}

// Download Backup
function downloadBackup() {
    if (!backupData) {
        logConsole('No backup data available', 'warning');
        return;
    }

    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const filename = `vault-backup-${timestamp}.json`;

    const blob = new Blob([JSON.stringify(backupData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);

    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();

    URL.revokeObjectURL(url);

    logConsole(`Downloaded backup: ${filename}`, 'success');
}

// Verify Audit Log
async function verifyAuditLog() {
    try {
        logConsole('Verifying audit log...', 'info');

        const response = await fetch(API_BASE + '/audit/verify');
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || 'Failed to verify audit log');
        }

        const statusDiv = document.getElementById('auditStatus');
        const errorsDiv = document.getElementById('auditErrors');

        if (data.valid) {
            statusDiv.textContent = '✓ Audit log is valid - No tampering detected';
            statusDiv.className = 'audit-status valid';
            errorsDiv.style.display = 'none';
            logConsole('✓ Audit log verified - integrity intact', 'success');
        } else {
            statusDiv.textContent = '✗ Audit log integrity check FAILED - Tampering detected!';
            statusDiv.className = 'audit-status invalid';

            if (data.errors && data.errors.length > 0) {
                const errorList = document.getElementById('auditErrorList');
                errorList.innerHTML = '';

                data.errors.forEach(error => {
                    const li = document.createElement('li');
                    li.textContent = error;
                    errorList.appendChild(li);
                });

                errorsDiv.style.display = 'block';
            }

            logConsole(`✗ Audit log verification failed: ${data.errors.length} errors`, 'error');
        }

        document.getElementById('auditResult').style.display = 'block';
    } catch (error) {
        logConsole(`✗ Error: ${error.message}`, 'error');
        document.getElementById('auditResult').style.display = 'none';
    }
}

// Event Listeners
document.addEventListener('DOMContentLoaded', () => {
    // Initialize tabs
    initTabs();

    // Initial status refresh
    refreshStatus();

    // Status
    document.getElementById('refreshStatusBtn').addEventListener('click', refreshStatus);

    // Initialize tab
    document.getElementById('initBtn').addEventListener('click', initializeVault);

    // Unlock/Lock tab
    document.getElementById('unlockBtn').addEventListener('click', unlockVault);
    document.getElementById('lockBtn').addEventListener('click', lockVault);

    // Secrets tab
    document.getElementById('putSecretBtn').addEventListener('click', putSecret);
    document.getElementById('getSecretBtn').addEventListener('click', getSecret);
    document.getElementById('toggleSecretBtn').addEventListener('click', toggleSecretVisibility);

    // Rotate tab
    document.getElementById('rotateBtn').addEventListener('click', rotateSecret);

    // Backup tab
    document.getElementById('backupBtn').addEventListener('click', createBackup);
    document.getElementById('downloadBackupBtn').addEventListener('click', downloadBackup);

    // Audit tab
    document.getElementById('verifyAuditBtn').addEventListener('click', verifyAuditLog);

    // Console
    document.getElementById('clearConsoleBtn').addEventListener('click', clearConsole);

    // Enter key support for password fields
    document.getElementById('initPassphraseConfirm').addEventListener('keypress', (e) => {
        if (e.key === 'Enter') initializeVault();
    });

    document.getElementById('unlockPassphrase').addEventListener('keypress', (e) => {
        if (e.key === 'Enter') unlockVault();
    });

    // Welcome message
    logConsole('Secure Vault Web Interface loaded', 'success');
    logConsole('All secrets are encrypted using libsodium (Argon2id + XChaCha20-Poly1305)', 'info');
});
