# 🔐 CryptoForensics Toolkit v2.0

**A Comprehensive Cryptographic Analysis & Digital Forensics Platform**

Built for Cybersecurity & Digital Forensics (CSDF) academic research, this toolkit provides hands-on experience with modern and classical cryptographic algorithms, forensic audit logging, steganography, and password analysis — all through a professional web interface.

---

## 🎯 Key Features

| Module | Description | Algorithms / Techniques |
|--------|-------------|------------------------|
| **Symmetric Encryption** | Password-based encryption with PBKDF2 key derivation | AES-256-GCM, ChaCha20-Poly1305, Fernet |
| **Hybrid Encryption** | Industry-standard approach combining speed + security | AES-256-GCM + RSA-2048 OAEP |
| **RSA Operations** | Full public-key cryptography suite | RSA-2048/4096, OAEP padding, PSS signatures |
| **Classical Ciphers** | Historical cipher analysis & cryptanalysis | Caesar, Vigenère, Rail Fence, Atbash |
| **Cryptographic Hashing** | Multi-algorithm hashing with integrity verification | MD5, SHA-1, SHA-256, SHA-512, SHA3-256, BLAKE2b |
| **Password Analysis** | NIST SP 800-63B compliant strength evaluation | Entropy, crack-time estimation, pattern detection |
| **Frequency Analysis** | Cryptanalytic letter distribution tool | Statistical distribution, forensic notes |
| **Image Steganography** | LSB data hiding + chi-square steganalysis | Least Significant Bit embedding, statistical detection |
| **File Encryption** | Encrypt any file type | AES-256-GCM with random key generation |
| **Forensic Audit Log** | Tamper-evident operation logging | SHA-256 hash chain integrity verification |

---

## 🏗️ Architecture

```
Project/
├── app.py                          # Flask web server (26 API endpoints)
├── requirements.txt
├── crypto_engine/                   # Core cryptographic modules (9 modules)
│   ├── __init__.py
│   ├── symmetric.py                # AES-GCM, ChaCha20, Fernet + PBKDF2
│   ├── asymmetric.py               # RSA key management & operations
│   ├── hybrid.py                   # AES+RSA hybrid encryption
│   ├── hashing.py                  # 6 hash algorithms + verification
│   ├── classical.py                # Classical ciphers + cryptanalysis
│   ├── password_analysis.py        # NIST-compliant password analysis
│   ├── file_crypto.py              # File encryption/decryption
│   ├── steganography.py            # LSB steganography + steganalysis
│   └── forensics.py                # Hash-chain audit logging
├── templates/
│   └── index.html                  # Single Page Application
├── static/
│   ├── css/style.css               # Professional warm-tone theme
│   ├── js/app.js                   # Frontend logic
│   └── images/                     # Hero & banner background images
├── sample_files/                   # Sample test files
├── logs/                           # Audit logs (auto-created)
└── uploads/                        # Temporary file uploads (auto-created)
```

---

## 🚀 Quick Start

### Prerequisites
- Python 3.9+
- pip

### Installation

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Launch the application
python app.py

# 3. Open in browser
# Navigate to http://127.0.0.1:5000
```

---

## 🔬 Technical Highlights

### Security Standards
- **PBKDF2-HMAC-SHA256** key derivation with **600,000 iterations** (NIST SP 800-132, 2023 guidance)
- **AES-256-GCM** authenticated encryption (NIST SP 800-38D)
- **RSA-OAEP** with SHA-256 padding (PKCS#1 v2.2)
- **RSA-PSS** digital signatures (PKCS#1 v2.1)
- **ChaCha20-Poly1305** AEAD cipher (RFC 8439)
- **BLAKE2b** high-performance hashing (RFC 7693)
- Timing-attack resistant hash comparison via `hmac.compare_digest`

### Forensic Features
- **Hash-chain audit log**: Every cryptographic operation is logged with a SHA-256 hash chain. Each entry's hash includes the previous entry's hash, making tampering detectable.
- **Steganalysis**: 5-test differential analysis (delimiter detection, autocorrelation, chi-square, run-length, byte entropy) to detect hidden data in images.
- **Password entropy**: Shannon entropy calculation with multi-vector crack time estimation.
- **Frequency analysis**: Letter distribution analysis for cryptanalysis of substitution ciphers.

### Design Principles
- **No plaintext key storage** — all symmetric keys derived from passwords via PBKDF2
- **Authenticated encryption** — GCM/Poly1305 modes prevent tampering
- **Unique nonces** — `os.urandom()` for every encryption operation
- **Salt-per-key** — unique 16-byte salts prevent rainbow table attacks

---

## 📡 API Reference

All endpoints accept/return JSON unless noted. Base URL: `http://127.0.0.1:5000`

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/symmetric/encrypt` | Symmetric encryption |
| POST | `/api/symmetric/decrypt` | Symmetric decryption |
| POST | `/api/hybrid/encrypt` | Hybrid AES+RSA encryption |
| POST | `/api/hybrid/decrypt` | Hybrid AES+RSA decryption |
| POST | `/api/rsa/generate` | Generate RSA key pair |
| POST | `/api/rsa/encrypt` | RSA encryption |
| POST | `/api/rsa/decrypt` | RSA decryption |
| POST | `/api/rsa/sign` | RSA digital signature |
| POST | `/api/rsa/verify` | Verify RSA signature |
| POST | `/api/hash` | Single algorithm hash |
| POST | `/api/hash/all` | All algorithms hash |
| POST | `/api/hash/verify` | Hash integrity check |
| POST | `/api/classical/encrypt` | Classical cipher encrypt |
| POST | `/api/classical/decrypt` | Classical cipher decrypt |
| POST | `/api/classical/bruteforce` | Brute force attack (Caesar, Vigenère, Rail Fence, Atbash) |
| POST | `/api/classical/frequency` | Frequency analysis |
| POST | `/api/password/analyze` | Password strength analysis |
| POST | `/api/file/encrypt` | File encryption (multipart) |
| POST | `/api/file/decrypt` | File decryption |
| POST | `/api/stego/encode` | LSB steganography encode (multipart) |
| POST | `/api/stego/decode` | LSB steganography decode (multipart) |
| POST | `/api/stego/analyze` | Chi-square steganalysis (multipart) |
| GET  | `/api/audit/log` | Retrieve audit log |
| GET  | `/api/audit/verify` | Verify audit integrity |
| POST | `/api/audit/clear` | Clear audit log |
| GET  | `/api/info/algorithms` | List all supported algorithms |

---

## 📚 Academic Context

This project demonstrates proficiency in:

1. **Applied Cryptography** — Implementing and comparing symmetric, asymmetric, and hybrid encryption schemes
2. **Digital Forensics** — Tamper-evident logging, integrity verification, steganalysis
3. **Cryptanalysis** — Brute force attacks, frequency analysis, classical cipher weaknesses
4. **Security Engineering** — NIST-compliant key derivation, authenticated encryption, proper nonce management
5. **Password Security** — Entropy analysis, pattern detection, compliance checking
6. **Steganography & Steganalysis** — Data hiding techniques and statistical detection methods
7. **Full-Stack Development** — Flask REST API, responsive SPA, professional UI/UX

---

## 🛡️ Disclaimer

This toolkit is designed for **educational and research purposes only**. The cryptographic implementations use well-established libraries (`cryptography`, Python standard library) but this software has not undergone formal security audit. Do not use for production security-critical applications without proper review.

---

## 📄 License

Built by [Pratik Ray](https://github.com/Raypratik123).

---

*CryptoForensics Toolkit v2.0 — Text Encryption & Decryption Using Cryptographic Algorithms*
