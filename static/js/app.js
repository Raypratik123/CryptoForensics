/* ============================================================
   CryptoForensics Toolkit - Frontend Application
   Handles all UI interactions, API calls, and data display
   ============================================================ */

// ==================== Navigation ====================
document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', () => {
        const section = item.getAttribute('data-section');
        if (!section) return;

        // Update nav
        document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
        item.classList.add('active');

        // Update sections
        document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
        const target = document.getElementById(section);
        if (target) target.classList.add('active');
    });
});

// ==================== Sub-tabs ====================
document.querySelectorAll('.sub-tab').forEach(tab => {
    tab.addEventListener('click', () => {
        const subtab = tab.getAttribute('data-subtab');
        const card = tab.closest('.card');

        card.querySelectorAll('.sub-tab').forEach(t => t.classList.remove('active'));
        tab.classList.add('active');

        card.querySelectorAll('.sub-content').forEach(c => c.classList.remove('active'));
        const target = card.querySelector('#' + subtab);
        if (target) target.classList.add('active');
    });

// ==================== Home Page Tabs ====================
document.querySelectorAll('.home-tab').forEach(tab => {
    tab.addEventListener('click', () => {
        const target = tab.getAttribute('data-home-tab');
        document.querySelectorAll('.home-tab').forEach(t => t.classList.remove('active'));
        tab.classList.add('active');
        document.querySelectorAll('.home-tab-panel').forEach(p => p.classList.remove('active'));
        const panel = document.getElementById('home-panel-' + target);
        if (panel) panel.classList.add('active');
    });
});
});

// ==================== Radio Card Selection ====================
document.querySelectorAll('.radio-card').forEach(card => {
    card.addEventListener('click', () => {
        const group = card.closest('.radio-group');
        group.querySelectorAll('.radio-card').forEach(c => c.classList.remove('active'));
        card.classList.add('active');
        const radio = card.querySelector('input[type="radio"]');
        if (radio) radio.checked = true;

        // Update classical cipher key label
        if (card.closest('.algo-selector') && card.querySelector('input[name="classical-cipher"]')) {
            updateClassicalKeyLabel();
        }
    });
});

// ==================== Utility Functions ====================

function togglePassword(inputId, btn) {
    const input = document.getElementById(inputId);
    if (input.type === 'password') {
        input.type = 'text';
        btn.innerHTML = '&#128064;';
    } else {
        input.type = 'password';
        btn.innerHTML = '&#128065;';
    }
}

function showNotification(message, type = 'success') {
    const notification = document.getElementById('notification');
    notification.textContent = message;
    notification.className = `notification ${type} show`;
    setTimeout(() => notification.classList.remove('show'), 3500);
}

async function apiCall(url, options = {}) {
    try {
        const response = await fetch(url, options);
        const data = await response.json();
        if (!response.ok) {
            throw new Error(data.error || `HTTP ${response.status}`);
        }
        return data;
    } catch (error) {
        throw error;
    }
}

function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => {
        showNotification('Copied to clipboard', 'success');
    }).catch(() => {
        // Fallback
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        showNotification('Copied to clipboard', 'success');
    });
}

// ==================== Result Rendering ====================

function renderResult(containerId, data, title = 'Result') {
    const container = document.getElementById(containerId);
    container.classList.remove('hidden');

    let html = `<div class="result-label">${title}</div>`;

    if (typeof data === 'string') {
        html += `<div class="result-value">${escapeHtml(data)}
            <button class="copy-btn" onclick="copyToClipboard(\`${escapeForJs(data)}\`)">COPY</button>
        </div>`;
    } else if (typeof data === 'object') {
        html += renderObject(data);
    }

    container.innerHTML = html;
    container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function renderObject(obj, depth = 0) {
    let html = '';
    for (const [key, value] of Object.entries(obj)) {
        if (key === 'success' || key.startsWith('_')) continue;

        const label = key.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());

        if (value === null || value === undefined) continue;

        if (typeof value === 'object' && !Array.isArray(value)) {
            html += `<div class="result-label" style="margin-top:12px">${label}</div>`;
            html += renderObject(value, depth + 1);
        } else if (Array.isArray(value)) {
            html += `<div class="result-label" style="margin-top:12px">${label}</div>`;
            if (value.length > 0 && typeof value[0] === 'object') {
                value.forEach((item, i) => {
                    html += `<div class="result-value" style="margin-left:${(depth + 1) * 8}px">`;
                    for (const [k, v] of Object.entries(item)) {
                        html += `<span style="color:var(--accent-cyan)">${k}:</span> ${escapeHtml(String(v))}<br>`;
                    }
                    html += '</div>';
                });
            } else {
                value.forEach(item => {
                    html += `<div class="result-value" style="margin-left:${(depth + 1) * 8}px">${escapeHtml(String(item))}</div>`;
                });
            }
        } else {
            const strValue = String(value);
            const isLong = strValue.length > 80;
            const statusClass = getStatusClass(key, value);

            html += `<div class="result-label">${label}</div>`;
            html += `<div class="result-value ${statusClass}">`;
            html += escapeHtml(strValue);
            if (isLong) {
                html += `<button class="copy-btn" onclick="copyToClipboard(\`${escapeForJs(strValue)}\`)">COPY</button>`;
            }
            html += '</div>';
        }
    }
    return html;
}

function getStatusClass(key, value) {
    const str = String(value).toLowerCase();
    if (key === 'match' && value === true) return 'success';
    if (key === 'match' && value === false) return 'warning';
    if (str.includes('verified') || str.includes('valid')) return 'success';
    if (str.includes('violation') || str.includes('invalid') || str.includes('broken')) return 'warning';
    return '';
}

function escapeHtml(str) {
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
              .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

function escapeForJs(str) {
    return str.replace(/\\/g, '\\\\').replace(/`/g, '\\`').replace(/\$/g, '\\$');
}

// ==================== Symmetric Encryption ====================

let lastSymmetricEncrypted = null;

async function symmetricEncrypt() {
    const plaintext = document.getElementById('sym-plaintext').value.trim();
    const password = document.getElementById('sym-password').value;
    const algorithm = document.querySelector('input[name="sym-algo"]:checked').value;

    if (!plaintext) return showNotification('Enter text to encrypt', 'error');
    if (!password) return showNotification('Enter a password', 'error');

    try {
        const data = await apiCall('/api/symmetric/encrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text: plaintext, password, algorithm })
        });

        lastSymmetricEncrypted = { algorithm, data };
        renderResult('sym-result', data, '🔒 ENCRYPTED');
        showNotification(`Encrypted with ${data.algorithm}`, 'success');
    } catch (error) {
        showNotification('Encryption failed: ' + error.message, 'error');
    }
}

async function symmetricDecrypt() {
    const password = document.getElementById('sym-password').value;
    const algorithm = document.querySelector('input[name="sym-algo"]:checked').value;

    if (!password) return showNotification('Enter the password', 'error');

    if (!lastSymmetricEncrypted || lastSymmetricEncrypted.algorithm !== algorithm) {
        return showNotification('Encrypt something first with the same algorithm', 'error');
    }

    try {
        const encData = lastSymmetricEncrypted.data;
        const data = await apiCall('/api/symmetric/decrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                password,
                algorithm,
                encrypted_data: {
                    ciphertext: encData.ciphertext,
                    nonce: encData.nonce,
                    salt: encData.salt,
                    iterations: encData.iterations,
                }
            })
        });

        renderResult('sym-result', data, '🔓 DECRYPTED');
        showNotification('Decrypted successfully', 'success');
    } catch (error) {
        showNotification('Decryption failed: ' + error.message, 'error');
    }
}

// ==================== Hybrid Encryption ====================

let lastHybridEncrypted = null;

async function hybridEncrypt() {
    const plaintext = document.getElementById('hybrid-plaintext').value.trim();
    if (!plaintext) return showNotification('Enter text to encrypt', 'error');

    try {
        const data = await apiCall('/api/hybrid/encrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text: plaintext })
        });

        lastHybridEncrypted = data;
        renderResult('hybrid-result', data, '🔒 HYBRID ENCRYPTED (AES-256-GCM + RSA-2048)');
        showNotification('Hybrid encryption complete', 'success');
    } catch (error) {
        showNotification('Encryption failed: ' + error.message, 'error');
    }
}

async function hybridDecrypt() {
    if (!lastHybridEncrypted) {
        return showNotification('Encrypt something first', 'error');
    }

    try {
        const data = await apiCall('/api/hybrid/decrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                encrypted_data: {
                    ciphertext: lastHybridEncrypted.ciphertext,
                    nonce: lastHybridEncrypted.nonce,
                    encrypted_key: lastHybridEncrypted.encrypted_key,
                }
            })
        });

        renderResult('hybrid-result', data, '🔓 HYBRID DECRYPTED');
        showNotification('Decrypted successfully', 'success');
    } catch (error) {
        showNotification('Decryption failed: ' + error.message, 'error');
    }
}

// ==================== RSA ====================

let lastRsaEncrypted = null;
let lastRsaSignature = null;

async function rsaGenerate() {
    const keySize = parseInt(document.querySelector('input[name="rsa-keysize"]:checked').value);

    try {
        showNotification(`Generating RSA-${keySize} key pair...`, 'success');
        const data = await apiCall('/api/rsa/generate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ key_size: keySize })
        });

        renderResult('rsa-key-result', data, `🔑 RSA-${keySize} KEY PAIR GENERATED`);
        showNotification(`RSA-${keySize} keys generated in ${data.generation_time_ms}ms`, 'success');
    } catch (error) {
        showNotification('Key generation failed: ' + error.message, 'error');
    }
}

async function rsaEncrypt() {
    const plaintext = document.getElementById('rsa-plaintext').value.trim();
    if (!plaintext) return showNotification('Enter text to encrypt', 'error');

    try {
        const data = await apiCall('/api/rsa/encrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text: plaintext })
        });

        lastRsaEncrypted = data.ciphertext;
        renderResult('rsa-encrypt-result', data, '🔒 RSA ENCRYPTED');
        showNotification('RSA encryption complete', 'success');
    } catch (error) {
        showNotification('RSA encryption failed: ' + error.message, 'error');
    }
}

async function rsaDecrypt() {
    if (!lastRsaEncrypted) {
        return showNotification('Encrypt something first', 'error');
    }

    try {
        const data = await apiCall('/api/rsa/decrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ciphertext: lastRsaEncrypted })
        });

        renderResult('rsa-encrypt-result', data, '🔓 RSA DECRYPTED');
        showNotification('RSA decryption complete', 'success');
    } catch (error) {
        showNotification('RSA decryption failed: ' + error.message, 'error');
    }
}

async function rsaSign() {
    const message = document.getElementById('rsa-sign-message').value.trim();
    if (!message) return showNotification('Enter a message to sign', 'error');

    try {
        const data = await apiCall('/api/rsa/sign', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ message })
        });

        lastRsaSignature = { message, signature: data.signature };
        renderResult('rsa-sign-result', data, '✍️ DIGITAL SIGNATURE CREATED');
        showNotification('Message signed successfully', 'success');
    } catch (error) {
        showNotification('Signing failed: ' + error.message, 'error');
    }
}

async function rsaVerify() {
    if (!lastRsaSignature) {
        return showNotification('Sign a message first', 'error');
    }

    const message = document.getElementById('rsa-sign-message').value.trim();

    try {
        const data = await apiCall('/api/rsa/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                message: message || lastRsaSignature.message,
                signature: lastRsaSignature.signature
            })
        });

        renderResult('rsa-sign-result', data, '✅ SIGNATURE VERIFICATION');
        showNotification(data.status, data.valid ? 'success' : 'error');
    } catch (error) {
        showNotification('Verification failed: ' + error.message, 'error');
    }
}

// ==================== Classical Ciphers ====================

function updateClassicalKeyLabel() {
    const cipher = document.querySelector('input[name="classical-cipher"]:checked').value;
    const label = document.getElementById('classical-key-label');
    const group = document.getElementById('classical-key-group');

    switch (cipher) {
        case 'caesar':
            label.textContent = 'Key (Shift Value: 1-25)';
            document.getElementById('classical-key').placeholder = '3';
            group.style.display = 'block';
            break;
        case 'vigenere':
            label.textContent = 'Key (Alphabetic Keyword)';
            document.getElementById('classical-key').placeholder = 'SECRET';
            group.style.display = 'block';
            break;
        case 'rail_fence':
            label.textContent = 'Key (Number of Rails: 2+)';
            document.getElementById('classical-key').placeholder = '3';
            group.style.display = 'block';
            break;
        case 'atbash':
            group.style.display = 'none';
            break;
    }
}

async function classicalEncrypt() {
    const text = document.getElementById('classical-text').value.trim();
    const cipher = document.querySelector('input[name="classical-cipher"]:checked').value;
    const key = document.getElementById('classical-key').value.trim();

    if (!text) return showNotification('Enter text', 'error');

    try {
        const data = await apiCall('/api/classical/encrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text, cipher, key })
        });

        renderResult('classical-result', data, `🔒 ${data.algorithm} ENCRYPTED`);
        // Auto-populate input with ciphertext for easy decrypt round-trip
        if (data.ciphertext) {
            document.getElementById('classical-text').value = data.ciphertext;
        }
        showNotification(`Encrypted with ${data.algorithm}`, 'success');
    } catch (error) {
        showNotification('Encryption failed: ' + error.message, 'error');
    }
}

async function classicalDecrypt() {
    const text = document.getElementById('classical-text').value.trim();
    const cipher = document.querySelector('input[name="classical-cipher"]:checked').value;
    const key = document.getElementById('classical-key').value.trim();

    if (!text) return showNotification('Enter text', 'error');

    try {
        const data = await apiCall('/api/classical/decrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text, cipher, key })
        });

        renderResult('classical-result', data, `🔓 ${data.algorithm} DECRYPTED`);
        // Auto-populate input with plaintext for easy re-encrypt round-trip
        if (data.plaintext) {
            document.getElementById('classical-text').value = data.plaintext;
        }
        showNotification(`Decrypted with ${data.algorithm}`, 'success');
    } catch (error) {
        showNotification('Decryption failed: ' + error.message, 'error');
    }
}

async function cipherBruteForce() {
    const text = document.getElementById('classical-text').value.trim();
    const cipher = document.querySelector('input[name="classical-cipher"]:checked').value;
    const key = document.getElementById('classical-key').value.trim();
    if (!text) return showNotification('Enter text to brute force', 'error');

    try {
        // Step 1: Encrypt the text first to get ciphertext
        const encData = await apiCall('/api/classical/encrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text, cipher, key })
        });

        const ciphertext = encData.ciphertext;

        // Update input field with ciphertext
        if (ciphertext) {
            document.getElementById('classical-text').value = ciphertext;
        }

        // Step 2: Brute force the ciphertext
        const data = await apiCall('/api/classical/bruteforce', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text: ciphertext, cipher })
        });

        // Step 3: Render with encryption info + brute force results
        const container = document.getElementById('classical-result');
        container.classList.remove('hidden');

        let html = `<div class="result-label">💥 ${data.target} BRUTE FORCE ATTACK</div>`;
        html += `<div class="result-label">Original Plaintext</div>`;
        html += `<div class="result-value">${escapeHtml(text)}</div>`;
        html += `<div class="result-label">Ciphertext (Input to Brute Force)</div>`;
        html += `<div class="result-value">${escapeHtml(ciphertext)}
            <button class="copy-btn" onclick="copyToClipboard(\`${escapeForJs(ciphertext)}\`)">COPY</button>
        </div>`;
        html += `<div class="result-label">Attack</div>`;
        html += `<div class="result-value">${escapeHtml(data.attack)}</div>`;
        html += `<div class="result-label">Total Keys Tried</div>`;
        html += `<div class="result-value">${data.total_keys_tried}</div>`;
        html += `<div class="result-label">Time</div>`;
        html += `<div class="result-value">${data.time_ms} ms</div>`;
        html += `<div class="result-label" style="margin-top:16px">All Possible Decryptions</div>`;

        data.results.forEach((item, i) => {
            // Highlight the matching plaintext
            const isMatch = item.plaintext === text;
            const matchStyle = isMatch
                ? 'border-left:4px solid var(--primary);background:rgba(80,70,229,0.08);padding:8px;border-radius:4px;'
                : '';
            const matchBadge = isMatch
                ? ' <span style="color:var(--primary);font-weight:700;">✓ MATCH (Original Plaintext)</span>'
                : '';

            html += `<div class="result-value" style="margin-bottom:4px;${matchStyle}">`;
            for (const [k, v] of Object.entries(item)) {
                html += `<span style="color:var(--accent-cyan)">${k}:</span> ${escapeHtml(String(v))}<br>`;
            }
            if (matchBadge) html += matchBadge;
            html += '</div>';
        });

        html += `<div class="result-label" style="margin-top:12px">Conclusion</div>`;
        html += `<div class="result-value">${escapeHtml(data.conclusion)}</div>`;

        container.innerHTML = html;
        container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

        showNotification(`${data.total_keys_tried} keys tried in ${data.time_ms}ms`, 'success');
    } catch (error) {
        showNotification('Brute force failed: ' + error.message, 'error');
    }
}

// ==================== Hashing ====================

async function hashAll() {
    const text = document.getElementById('hash-text').value.trim();
    if (!text) return showNotification('Enter text to hash', 'error');

    try {
        const data = await apiCall('/api/hash/all', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text })
        });

        const container = document.getElementById('hash-result');
        container.classList.remove('hidden');

        let html = '<div class="result-label">📋 HASH COMPARISON (All Algorithms)</div>';

        for (const [algo, result] of Object.entries(data.results)) {
            const statusClass = result.status.includes('BROKEN') || result.status.includes('DEPRECATED')
                ? 'warning' : 'success';

            html += `
                <div style="margin-bottom:16px">
                    <div class="result-label">${result.algorithm} (${result.hash_length_bits}-bit)</div>
                    <div class="result-value ${statusClass}">
                        ${result.hash_hex}
                        <button class="copy-btn" onclick="copyToClipboard('${result.hash_hex}')">COPY</button>
                    </div>
                    <div class="result-meta">
                        Status: ${result.status} | Standard: ${result.standard} | Time: ${result.time_ms}ms
                    </div>
                </div>
            `;
        }

        container.innerHTML = html;
        container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        showNotification('All hashes computed', 'success');
    } catch (error) {
        showNotification('Hashing failed: ' + error.message, 'error');
    }
}

async function verifyHash() {
    const text = document.getElementById('verify-text').value.trim();
    const expectedHash = document.getElementById('verify-hash').value.trim();
    const algorithm = document.getElementById('verify-algo').value;

    if (!text || !expectedHash) return showNotification('Enter text and expected hash', 'error');

    try {
        const data = await apiCall('/api/hash/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text, expected_hash: expectedHash, algorithm })
        });

        renderResult('verify-result', data, data.match ? '✅ INTEGRITY VERIFIED' : '❌ INTEGRITY VIOLATION');
        showNotification(data.status, data.match ? 'success' : 'error');
    } catch (error) {
        showNotification('Verification failed: ' + error.message, 'error');
    }
}

// ==================== Password Analysis ====================

async function analyzePassword() {
    const password = document.getElementById('password-input').value;
    if (!password) return showNotification('Enter a password to analyze', 'error');

    try {
        const data = await apiCall('/api/password/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ password })
        });

        const container = document.getElementById('password-result');
        container.classList.remove('hidden');

        const score = data.score;
        const strength = data.strength;
        let meterColor = '#ef4444';
        if (score >= 90) meterColor = '#00ff88';
        else if (score >= 75) meterColor = '#3b82f6';
        else if (score >= 60) meterColor = '#06b6d4';
        else if (score >= 40) meterColor = '#f59e0b';
        else if (score >= 20) meterColor = '#f97316';

        let html = `
            <div class="strength-label" style="color:${meterColor}">${strength} (${score}/100)</div>
            <div class="strength-meter">
                <div class="meter-fill" style="width:${score}%; background:${meterColor}"></div>
            </div>
        `;

        // Remove score and strength from display since we show them in meter
        const displayData = { ...data };
        delete displayData.score;
        delete displayData.strength;
        delete displayData.success;

        html += renderObject(displayData);

        container.innerHTML = html;
        container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        showNotification(`Password strength: ${strength} (${score}/100)`, score >= 60 ? 'success' : 'error');
    } catch (error) {
        showNotification('Analysis failed: ' + error.message, 'error');
    }
}

// ==================== Frequency Analysis ====================

async function frequencyAnalysis() {
    const text = document.getElementById('freq-text').value.trim();
    if (!text) return showNotification('Enter text to analyze', 'error');

    try {
        const data = await apiCall('/api/classical/frequency', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text })
        });

        const container = document.getElementById('freq-result');
        container.classList.remove('hidden');

        let html = '<div class="result-label">📊 FREQUENCY ANALYSIS</div>';

        // Bar chart
        if (data.frequency_distribution) {
            const freqs = data.frequency_distribution;
            const maxFreq = Math.max(...Object.values(freqs));

            html += '<div class="freq-bar-container">';
            for (const [letter, pct] of Object.entries(freqs)) {
                const height = (pct / maxFreq) * 100;
                html += `<div class="freq-bar" style="height:${height}%" title="${letter}: ${pct}%"></div>`;
            }
            html += '</div>';

            html += '<div class="freq-labels">';
            for (const letter of Object.keys(freqs)) {
                html += `<span>${letter}</span>`;
            }
            html += '</div>';
        }

        // Stats
        html += renderObject({
            total_characters: data.total_characters,
            total_letters: data.total_letters,
            unique_letters: data.unique_letters,
            most_common_letters: data.most_common ? data.most_common.join(', ') : 'N/A',
            forensic_note: data.forensic_note,
        });

        container.innerHTML = html;
        container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        showNotification('Frequency analysis complete', 'success');
    } catch (error) {
        showNotification('Analysis failed: ' + error.message, 'error');
    }
}

// ==================== Steganography ====================

async function stegoEncode() {
    const imageInput = document.getElementById('stego-encode-image');
    const message = document.getElementById('stego-message').value.trim();

    if (!imageInput.files.length) return showNotification('Select a carrier image', 'error');
    if (!message) return showNotification('Enter a secret message', 'error');

    const formData = new FormData();
    formData.append('image', imageInput.files[0]);
    formData.append('message', message);

    try {
        showNotification('Embedding message...', 'success');
        const data = await apiCall('/api/stego/encode', {
            method: 'POST',
            body: formData
        });

        const container = document.getElementById('stego-encode-result');
        container.classList.remove('hidden');

        let html = '<div class="result-label">🖼️ MESSAGE HIDDEN IN IMAGE</div>';

        if (data.stego_image) {
            html += `<div style="margin-bottom:16px">
                <img src="data:image/png;base64,${data.stego_image}" style="max-width:300px;border-radius:8px;border:1px solid var(--border-color)">
                <br><br>
                <a href="data:image/png;base64,${data.stego_image}" download="stego_image.png" 
                   class="btn btn-primary" style="text-decoration:none;display:inline-flex">
                    Download Stego Image
                </a>
            </div>`;
        }

        const displayData = { ...data };
        delete displayData.stego_image;
        delete displayData.success;
        html += renderObject(displayData);

        container.innerHTML = html;
        container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        showNotification('Message hidden successfully!', 'success');
    } catch (error) {
        showNotification('Steganography failed: ' + error.message, 'error');
    }
}

async function stegoDecode() {
    const imageInput = document.getElementById('stego-decode-image');
    if (!imageInput.files.length) return showNotification('Select a steganographic image', 'error');

    const formData = new FormData();
    formData.append('image', imageInput.files[0]);

    try {
        showNotification('Extracting hidden data...', 'success');
        const data = await apiCall('/api/stego/decode', {
            method: 'POST',
            body: formData
        });

        renderResult('stego-decode-result', data, '🔍 EXTRACTED HIDDEN MESSAGE');
        showNotification(data.message ? 'Hidden message found!' : 'No hidden message detected', 
                        data.message ? 'success' : 'error');
    } catch (error) {
        showNotification('Extraction failed: ' + error.message, 'error');
    }
}

async function stegoAnalyze() {
    const imageInput = document.getElementById('stego-analyze-image');
    if (!imageInput.files.length) return showNotification('Select an image to analyze', 'error');

    const formData = new FormData();
    formData.append('image', imageInput.files[0]);

    try {
        showNotification('Running steganalysis...', 'success');
        const data = await apiCall('/api/stego/analyze', {
            method: 'POST',
            body: formData
        });

        renderResult('stego-analyze-result', data, '🔬 STEGANALYSIS REPORT');
        showNotification(`Suspicion level: ${data.suspicion_level}`, 'success');
    } catch (error) {
        showNotification('Analysis failed: ' + error.message, 'error');
    }
}

// ==================== File Encryption ====================

let lastFileEncrypted = null;

async function encryptFile() {
    const fileInput = document.getElementById('file-encrypt-input');
    if (!fileInput.files.length) return showNotification('Select a file to encrypt', 'error');

    const formData = new FormData();
    formData.append('file', fileInput.files[0]);

    try {
        showNotification('Encrypting file...', 'success');
        const data = await apiCall('/api/file/encrypt', {
            method: 'POST',
            body: formData
        });

        lastFileEncrypted = data;

        // Create downloadable JSON
        const exportData = {
            algorithm: data.algorithm,
            ciphertext: data.ciphertext,
            nonce: data.nonce,
            key: data.key,
            original_filename: data.original_filename,
            encrypted_at: new Date().toISOString()
        };

        const container = document.getElementById('file-encrypt-result');
        container.classList.remove('hidden');

        const displayData = { ...data };
        delete displayData.ciphertext;
        delete displayData.success;

        let html = '<div class="result-label">🔒 FILE ENCRYPTED</div>';
        html += renderObject(displayData);
        html += `<br><button class="btn btn-primary" onclick='downloadFileEncrypted()'>
            Download Encrypted JSON
        </button>`;

        container.innerHTML = html;
        container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        showNotification(`File encrypted: ${data.original_filename}`, 'success');
    } catch (error) {
        showNotification('File encryption failed: ' + error.message, 'error');
    }
}

function downloadFileEncrypted() {
    if (!lastFileEncrypted) return;

    const exportData = {
        algorithm: lastFileEncrypted.algorithm,
        ciphertext: lastFileEncrypted.ciphertext,
        nonce: lastFileEncrypted.nonce,
        key: lastFileEncrypted.key,
        original_filename: lastFileEncrypted.original_filename,
        encrypted_at: new Date().toISOString()
    };

    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `encrypted_${lastFileEncrypted.original_filename}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showNotification('Encrypted file downloaded', 'success');
}

async function decryptFile() {
    const jsonData = document.getElementById('file-decrypt-data').value.trim();
    if (!jsonData) return showNotification('Paste encrypted JSON data', 'error');

    try {
        const encData = JSON.parse(jsonData);

        const data = await apiCall('/api/file/decrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                ciphertext: encData.ciphertext,
                nonce: encData.nonce,
                key: encData.key,
                filename: encData.original_filename || 'decrypted_file'
            })
        });

        // Download decrypted file
        if (data.file_data) {
            const byteArray = Uint8Array.from(atob(data.file_data), c => c.charCodeAt(0));
            const blob = new Blob([byteArray]);
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = encData.original_filename || 'decrypted_file';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        }

        renderResult('file-decrypt-result', data, '🔓 FILE DECRYPTED');
        showNotification('File decrypted and downloaded', 'success');
    } catch (error) {
        if (error instanceof SyntaxError) {
            showNotification('Invalid JSON data', 'error');
        } else {
            showNotification('Decryption failed: ' + error.message, 'error');
        }
    }
}

// ==================== Audit Log ====================

async function loadAuditLog() {
    try {
        const data = await apiCall('/api/audit/log');
        const container = document.getElementById('audit-entries');

        if (!data.entries || data.entries.length === 0) {
            container.innerHTML = '<div style="text-align:center;color:var(--text-dim);padding:40px;font-family:var(--font-mono)">No audit log entries yet. Perform some operations first.</div>';
            return;
        }

        // Show stats
        if (data.statistics) {
            renderResult('audit-result', data.statistics, '📊 AUDIT STATISTICS');
        }

        let html = '';
        data.entries.forEach(entry => {
            const statusClass = entry.status === 'SUCCESS' ? 'success' : 'failed';
            const time = new Date(entry.timestamp).toLocaleString();

            html += `
                <div class="audit-entry">
                    <span class="audit-id">#${entry.entry_id}</span>
                    <span class="audit-op">${entry.operation}</span>
                    <span class="audit-algo">${entry.algorithm}</span>
                    <span class="audit-status ${statusClass}">${entry.status}</span>
                    <span class="audit-time">${time}</span>
                </div>
            `;
        });

        container.innerHTML = html;
        showNotification(`Loaded ${data.entries.length} audit entries`, 'success');
    } catch (error) {
        showNotification('Failed to load audit log: ' + error.message, 'error');
    }
}

async function verifyAuditLog() {
    try {
        const data = await apiCall('/api/audit/verify');
        renderResult('audit-result', data, 
            data.status === 'VERIFIED' ? '✅ AUDIT LOG INTEGRITY VERIFIED' : '❌ INTEGRITY VIOLATION');
        showNotification(data.message, data.status === 'VERIFIED' ? 'success' : 'error');
    } catch (error) {
        showNotification('Verification failed: ' + error.message, 'error');
    }
}

async function clearAuditLog() {
    if (!confirm('Clear the entire audit log? This cannot be undone.')) return;

    try {
        const data = await apiCall('/api/audit/clear', { method: 'POST' });
        document.getElementById('audit-entries').innerHTML = '';
        renderResult('audit-result', data, '🗑️ AUDIT LOG CLEARED');
        showNotification('Audit log cleared', 'success');
    } catch (error) {
        showNotification('Failed to clear: ' + error.message, 'error');
    }
}

// ==================== Initialize ====================
console.log('%cCryptoForensics Toolkit v2.0', 'color: #5046e5; font-size: 14px; font-weight: bold;');
console.log('%cCybersecurity & Digital Forensics Research Platform', 'color: #5c5c72; font-size: 11px;');
