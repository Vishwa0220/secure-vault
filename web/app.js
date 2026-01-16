// API Base URL
const API_BASE = '/api/v1';

// State
let backupData = null;
let vaultStatus = { initialized: false, unlocked: false, enterprise_mode: false, threshold: 0, share_count: 0 };
let generatedShares = null; // Temporarily store shares after init

// Console logging
function logConsole(message, type = 'info') {
    const consoleOutput = document.getElementById('consoleOutput');
    if (!consoleOutput) return;
    const timestamp = new Date().toLocaleTimeString();
    const messageDiv = document.createElement('div');
    messageDiv.className = `console-message ${type}`;
    messageDiv.innerHTML = `<span class="timestamp">[${timestamp}]</span> ${message}`;
    consoleOutput.appendChild(messageDiv);
    consoleOutput.scrollTop = consoleOutput.scrollHeight;
}

function clearConsole() {
    const consoleOutput = document.getElementById('consoleOutput');
    if (consoleOutput) consoleOutput.innerHTML = '';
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

// UI State Management
function updateUI() {
    const authScreen = document.getElementById('authScreen');
    const initView = document.getElementById('initView');
    const loginView = document.getElementById('loginView');
    const sharesView = document.getElementById('sharesView');
    const mainApp = document.getElementById('mainApp');
    const statusText = document.getElementById('vaultStatusText');

    if (!authScreen || !initView || !loginView || !mainApp || !statusText) return;

    // Hide all views first
    initView.style.display = 'none';
    loginView.style.display = 'none';
    if (sharesView) sharesView.style.display = 'none';

    // Check if we need to show shares
    if (generatedShares && generatedShares.length > 0) {
        authScreen.style.display = 'block';
        mainApp.style.display = 'none';
        if (sharesView) sharesView.style.display = 'block';
        statusText.textContent = '🔑 Save Your Shares';
        statusText.style.color = '#f59e0b';
        return;
    }

    if (!vaultStatus.initialized) {
        // Vault not initialized - show init form
        authScreen.style.display = 'block';
        initView.style.display = 'block';
        mainApp.style.display = 'none';
        statusText.textContent = '⚠️ Not Initialized';
        statusText.style.color = '#f59e0b';
    } else if (!vaultStatus.unlocked) {
        // Vault initialized but locked - show login form
        authScreen.style.display = 'block';
        loginView.style.display = 'block';
        mainApp.style.display = 'none';
        statusText.textContent = '🔒 Locked';
        statusText.style.color = '#ef4444';

        // Toggle between enterprise and standard login
        updateLoginMode();
    } else {
        // Vault unlocked - show main app
        authScreen.style.display = 'none';
        mainApp.style.display = 'block';
        statusText.textContent = '🔓 Unlocked';
        statusText.style.color = '#10b981';
    }
}

// Update login mode based on vault configuration
function updateLoginMode() {
    const enterpriseLogin = document.getElementById('enterpriseLoginMode');
    const standardLogin = document.getElementById('standardLoginMode');
    const requiredShares = document.getElementById('requiredShares');

    if (!enterpriseLogin || !standardLogin) return;

    if (vaultStatus.enterprise_mode) {
        enterpriseLogin.style.display = 'block';
        standardLogin.style.display = 'none';
        if (requiredShares) {
            requiredShares.textContent = vaultStatus.threshold || 5;
        }
        // Initialize share inputs
        initShareInputs();
    } else {
        enterpriseLogin.style.display = 'none';
        standardLogin.style.display = 'block';
    }
}

// Initialize share input fields for enterprise unlock
function initShareInputs() {
    const container = document.getElementById('sharesInputContainer');
    if (!container) return;
    
    // Clear existing
    container.innerHTML = '';
    
    // Add initial share inputs (threshold count)
    const threshold = vaultStatus.threshold || 5;
    for (let i = 0; i < threshold; i++) {
        addShareInput();
    }
}

// Add a share input field with optional value
function addShareInput(value = '') {
    const container = document.getElementById('sharesInputContainer');
    if (!container) return;

    const inputCount = container.children.length + 1;
    const div = document.createElement('div');
    div.className = 'share-input-row';
    div.innerHTML = `
        <label>Share ${inputCount}:</label>
        <input type="text" class="share-input" placeholder="Paste share value here..." value="${value}" />
        <button class="btn-small btn-remove" onclick="this.parentElement.remove(); renumberShareInputs();">×</button>
    `;
    container.appendChild(div);
}

// Renumber share input labels after removal
function renumberShareInputs() {
    const container = document.getElementById('sharesInputContainer');
    if (!container) return;
    
    const rows = container.querySelectorAll('.share-input-row');
    rows.forEach((row, index) => {
        const label = row.querySelector('label');
        if (label) {
            label.textContent = `Share ${index + 1}:`;
        }
    });
}

// Parse and fill shares from pasted text (handles multiple formats)
function parseAndFillShares(text) {
    const container = document.getElementById('sharesInputContainer');
    if (!container) return;
    
    // Clear existing inputs
    container.innerHTML = '';
    
    // Split by newlines and parse each share
    const lines = text.trim().split('\n');
    const shares = [];
    
    for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('===') || trimmed.startsWith('---') || 
            trimmed.startsWith('IMPORTANT') || trimmed.startsWith('Threshold') ||
            trimmed.startsWith('Generated')) {
            continue; // Skip header/footer lines
        }
        
        // Match format: "SHARE-N: hexvalue" or just "hexvalue"
        const match = trimmed.match(/^(?:SHARE-\d+:\s*)?([a-fA-F0-9]+)$/);
        if (match) {
            shares.push(match[1]);
        }
    }
    
    // Add inputs for each share
    if (shares.length > 0) {
        shares.forEach(share => addShareInput(share));
        logConsole(`📋 Parsed ${shares.length} shares`, 'success');
        return true;
    } else {
        // If no shares found, restore threshold number of empty inputs
        const threshold = vaultStatus.threshold || 5;
        for (let i = 0; i < threshold; i++) {
            addShareInput();
        }
        logConsole('⚠️ No valid shares found in pasted text', 'warning');
        return false;
    }
}

// Parse shares from the bulk textarea
function parseSharesFromTextarea() {
    const textarea = document.getElementById('bulkSharesInput');
    if (!textarea) return;
    
    const text = textarea.value;
    if (!text.trim()) {
        logConsole('⚠️ Please paste shares into the text area first', 'warning');
        return;
    }
    
    const success = parseAndFillShares(text);
    if (success) {
        textarea.value = ''; // Clear textarea after successful parse
    }
}

// Paste shares from clipboard (fallback)
async function pasteSharesFromClipboard() {
    try {
        const text = await navigator.clipboard.readText();
        parseAndFillShares(text);
    } catch (error) {
        logConsole('Failed to read from clipboard. Please paste manually.', 'error');
    }
}

// Status Management
async function refreshStatus() {
    try {
        const status = await fetch(API_BASE + '/status').then(r => r.json());
        vaultStatus = status;
        updateUI();
        logConsole(`Status: Initialized=${status.initialized}, Unlocked=${status.unlocked}, Enterprise=${status.enterprise_mode}`, 'info');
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
    const enterpriseToggle = document.getElementById('enterpriseModeToggle');
    const isEnterprise = enterpriseToggle ? enterpriseToggle.checked : true;

    if (isEnterprise) {
        await initializeEnterpriseVault();
    } else {
        await initializeStandardVault();
    }
}

// Enterprise Mode Initialization (Shamir)
async function initializeEnterpriseVault() {
    const sharesCount = parseInt(document.getElementById('sharesCount')?.value) || 9;
    const thresholdCount = parseInt(document.getElementById('thresholdCount')?.value) || 5;

    if (thresholdCount > sharesCount) {
        logConsole('Threshold cannot be greater than total shares', 'error');
        return;
    }

    if (thresholdCount < 2) {
        logConsole('Threshold must be at least 2', 'error');
        return;
    }

    try {
        const response = await fetch(API_BASE + '/init/enterprise', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ shares: sharesCount, threshold: thresholdCount })
        });
        
        const data = await response.json();
        
        if (!response.ok) {
            throw new Error(data.error || 'Failed to initialize vault');
        }

        logConsole('🎉 Vault initialized with Shamir secret sharing!', 'success');
        logConsole(`📊 ${data.total} shares created, ${data.threshold} required to unlock`, 'info');

        // Store shares and display them
        generatedShares = data.shares;
        displayShares(data.shares, data.threshold, data.total);
        
        await refreshStatus();
    } catch (error) {
        logConsole(`✗ Error: ${error.message}`, 'error');
    }
}

// Display generated shares for user to save
function displayShares(shares, threshold, total) {
    const sharesList = document.getElementById('sharesList');
    const sharesThreshold = document.getElementById('sharesThreshold');
    const sharesTotalDisplay = document.getElementById('sharesTotalDisplay');
    
    if (!sharesList) return;

    // Update threshold display
    if (sharesThreshold) sharesThreshold.textContent = threshold;
    if (sharesTotalDisplay) sharesTotalDisplay.textContent = total;

    // Clear and populate shares list
    sharesList.innerHTML = '';
    shares.forEach((share, index) => {
        const shareDiv = document.createElement('div');
        shareDiv.className = 'share-item';
        shareDiv.innerHTML = `
            <div class="share-header">
                <span class="share-label">🔑 Share ${share.index}</span>
                <button class="btn-small" onclick="copyShareToClipboard(${index})">📋 Copy</button>
            </div>
            <code class="share-value" id="share-${index}">${share.value}</code>
        `;
        sharesList.appendChild(shareDiv);
    });

    updateUI();
}

// Copy single share to clipboard
function copyShareToClipboard(index) {
    if (!generatedShares || !generatedShares[index]) return;
    const share = generatedShares[index];
    const text = `SHARE-${share.index}: ${share.value}`;
    navigator.clipboard.writeText(text).then(() => {
        logConsole(`📋 Share ${share.index} copied to clipboard`, 'success');
    }).catch(err => {
        logConsole('Failed to copy to clipboard', 'error');
    });
}

// Copy all shares to clipboard
function copyAllShares() {
    if (!generatedShares) return;
    const text = generatedShares.map(s => `SHARE-${s.index}: ${s.value}`).join('\n');
    navigator.clipboard.writeText(text).then(() => {
        logConsole('📋 All shares copied to clipboard', 'success');
    }).catch(err => {
        logConsole('Failed to copy to clipboard', 'error');
    });
}

// Download shares as file
function downloadSharesFile() {
    if (!generatedShares) return;
    
    const content = [
        '=== SECURE VAULT RECOVERY SHARES ===',
        '',
        'IMPORTANT: Keep these shares secure and distribute to trusted key holders.',
        `Threshold: ${vaultStatus.threshold || 5} of ${generatedShares.length} shares required to unlock.`,
        '',
        '--- SHARES ---',
        '',
        ...generatedShares.map(s => `SHARE-${s.index}: ${s.value}`),
        '',
        '--- END OF SHARES ---',
        '',
        'Generated: ' + new Date().toISOString()
    ].join('\n');

    const blob = new Blob([content], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vault-shares-${Date.now()}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    
    logConsole('💾 Shares downloaded', 'success');
}

// Continue after saving shares
function continueAfterShares() {
    // Clear shares from memory for security
    generatedShares = null;
    updateUI();
    logConsole('🔓 Vault is now ready to use', 'success');
}

// Standard Mode Initialization (Passphrase)
async function initializeStandardVault() {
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
        logConsole('Passphrase must be at least 8 characters', 'warning');
        return;
    }

    try {
        await apiRequest('/init', 'POST', { passphrase });

        // Clear inputs
        document.getElementById('initPassphrase').value = '';
        document.getElementById('initPassphraseConfirm').value = '';

        await refreshStatus();
        logConsole('🎉 Vault initialized and unlocked successfully!', 'success');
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
        logConsole('🔓 Vault unlocked successfully!', 'success');
    } catch (error) {
        // Error already logged
    }
}

// Unlock Vault with Shares (Enterprise)
async function unlockVaultWithShares() {
    const container = document.getElementById('sharesInputContainer');
    if (!container) return;

    const inputs = container.querySelectorAll('.share-input');
    const shares = [];

    inputs.forEach((input, index) => {
        const value = input.value.trim();
        if (value) {
            // Handle both formats: "SHARE-N: value" and just "value"
            let shareValue = value;
            const match = value.match(/^SHARE-(\d+):\s*(.+)$/i);
            if (match) {
                shareValue = match[2].trim();
            }
            shares.push({ index: index + 1, value: shareValue });
        }
    });

    if (shares.length < (vaultStatus.threshold || 5)) {
        logConsole(`Need at least ${vaultStatus.threshold || 5} shares to unlock`, 'warning');
        return;
    }

    try {
        const response = await fetch(API_BASE + '/unlock/enterprise', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ shares })
        });

        const data = await response.json();
        
        if (!response.ok) {
            throw new Error(data.error || 'Failed to unlock vault');
        }

        // Clear inputs
        inputs.forEach(input => input.value = '');

        await refreshStatus();
        logConsole('🔓 Vault unlocked with shares successfully!', 'success');
    } catch (error) {
        logConsole(`✗ Error: ${error.message}`, 'error');
    }
}

// Lock Vault
async function lockVault() {
    try {
        await apiRequest('/lock', 'POST');
        await refreshStatus();
        logConsole('🔒 Vault locked successfully!', 'success');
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
        logConsole(`📥 Secret '${secretId}' stored successfully!`, 'success');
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
        document.getElementById('resultSecretValue').classList.add('blurred');
        document.getElementById('toggleSecretBtn').textContent = 'Show';
        document.getElementById('secretResult').style.display = 'block';

        logConsole(`📤 Retrieved secret: ${data.secret_id} (version ${data.version})`, 'success');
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

        logConsole(`🔄 Secret '${secretId}' rotated with ${gracePeriod}h grace period`, 'success');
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

        logConsole(`💾 Backup created (${backupData.secrets.length} secrets, ${backupData.audit_log.length} audit entries)`, 'success');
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

    logConsole(`📥 Downloaded backup: ${filename}`, 'success');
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
            logConsole('✅ Audit log verified - integrity intact', 'success');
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

            logConsole(`⚠️ Audit log verification failed: ${data.errors.length} errors`, 'error');
        }

        document.getElementById('auditResult').style.display = 'block';
    } catch (error) {
        logConsole(`✗ Error: ${error.message}`, 'error');
        document.getElementById('auditResult').style.display = 'none';
    }
}

// Helper to safely add event listeners
function addClickListener(id, handler) {
    const el = document.getElementById(id);
    if (el) el.addEventListener('click', handler);
}

function addKeypressListener(id, key, handler) {
    const el = document.getElementById(id);
    if (el) el.addEventListener('keypress', (e) => {
        if (e.key === key) handler();
    });
}

// Event Listeners
document.addEventListener('DOMContentLoaded', () => {
    // Initialize tabs
    initTabs();

    // Initial status refresh
    refreshStatus();

    // Status
    addClickListener('refreshStatusBtn', refreshStatus);

    // Initialize
    addClickListener('initBtn', initializeVault);

    // Enterprise mode toggle
    const enterpriseToggle = document.getElementById('enterpriseModeToggle');
    if (enterpriseToggle) {
        enterpriseToggle.addEventListener('change', (e) => {
            const enterpriseSettings = document.getElementById('enterpriseSettings');
            const standardSettings = document.getElementById('standardSettings');
            if (e.target.checked) {
                if (enterpriseSettings) enterpriseSettings.style.display = 'block';
                if (standardSettings) standardSettings.style.display = 'none';
            } else {
                if (enterpriseSettings) enterpriseSettings.style.display = 'none';
                if (standardSettings) standardSettings.style.display = 'block';
            }
        });
    }

    // Share display buttons
    addClickListener('copyAllSharesBtn', copyAllShares);
    addClickListener('downloadSharesBtn', downloadSharesFile);
    addClickListener('continueAfterSharesBtn', continueAfterShares);

    // Confirm saved shares checkbox
    const confirmSavedShares = document.getElementById('confirmSavedShares');
    if (confirmSavedShares) {
        confirmSavedShares.addEventListener('change', (e) => {
            const continueBtn = document.getElementById('continueAfterSharesBtn');
            if (continueBtn) {
                continueBtn.disabled = !e.target.checked;
            }
        });
    }

    // Unlock/Lock
    addClickListener('unlockBtn', unlockVault);
    addClickListener('unlockEnterpriseBtn', unlockVaultWithShares);
    addClickListener('addShareInputBtn', () => addShareInput());
    addClickListener('parseSharesBtn', parseSharesFromTextarea);
    addClickListener('lockBtn', lockVault);

    // Secrets
    addClickListener('putSecretBtn', putSecret);
    addClickListener('getSecretBtn', getSecret);
    addClickListener('toggleSecretBtn', toggleSecretVisibility);

    // Rotate
    addClickListener('rotateBtn', rotateSecret);

    // Backup
    addClickListener('backupBtn', createBackup);
    addClickListener('downloadBackupBtn', downloadBackup);

    // Audit
    addClickListener('verifyAuditBtn', verifyAuditLog);

    // Console
    addClickListener('clearConsoleBtn', clearConsole);

    // Enter key support for password fields
    addKeypressListener('initPassphraseConfirm', 'Enter', initializeVault);
    addKeypressListener('unlockPassphrase', 'Enter', unlockVault);

    // Welcome message
    logConsole('🔐 Secure Vault Web Interface loaded', 'success');
    logConsole('🛡️ Using Argon2id + XChaCha20-Poly1305 + BLAKE2b', 'info');
});
