"""
CryptoForensics Toolkit - Main Application
=============================================
A comprehensive cryptographic analysis and encryption platform
built for Cybersecurity & Digital Forensics education and research.

Features:
    - Symmetric Encryption: AES-256-GCM, ChaCha20-Poly1305, Fernet
    - Asymmetric Encryption: RSA-2048/4096 with OAEP padding
    - Hybrid Encryption: AES + RSA (industry standard)
    - Classical Ciphers: Caesar, Vigenere, Rail Fence, Atbash
    - Cryptographic Hashing: MD5, SHA-1, SHA-256, SHA-512, SHA3-256, BLAKE2b
    - Password Strength Analysis: Entropy, NIST compliance, crack time
    - File/Image Encryption: AES-256-GCM for any file type
    - Image Steganography: LSB embedding and extraction
    - Forensic Audit Log: Tamper-evident operation logging

Author: Pratik Ray (https://github.com/Raypratik123)
License: MIT
"""

import os
import sys
import json
import base64
import time
import traceback
from datetime import datetime

from flask import (Flask, render_template, request, jsonify,
                   send_from_directory, send_file)

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crypto_engine.symmetric import (
    symmetric_encrypt, symmetric_decrypt, SYMMETRIC_ALGORITHMS
)
from crypto_engine.asymmetric import RSAKeyManager
from crypto_engine.hybrid import HybridEncryptor
from crypto_engine.hashing import hash_text, hash_all, verify_hash, hash_file, HASH_ALGORITHMS
from crypto_engine.classical import (
    CLASSICAL_CIPHERS, caesar_brute_force, vigenere_brute_force,
    rail_fence_brute_force, atbash_brute_force, frequency_analysis
)
from crypto_engine.password_analysis import analyze_password
from crypto_engine.file_crypto import encrypt_file, decrypt_file
from crypto_engine.forensics import ForensicAuditLog

# ======================== App Setup ========================

app = Flask(__name__,
            template_folder='templates',
            static_folder='static')

app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB max upload
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(__file__), 'uploads')
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Initialize components
audit_log = ForensicAuditLog(log_dir=os.path.join(os.path.dirname(__file__), 'logs'))

# RSA key manager (generated at startup)
rsa_manager = None
hybrid_encryptor = None


def init_rsa():
    """Initialize RSA key pairs."""
    global rsa_manager, hybrid_encryptor
    rsa_manager = RSAKeyManager(key_size=2048)
    hybrid_encryptor = HybridEncryptor(rsa_key_size=2048)


# ======================== Routes ========================

@app.route('/')
def index():
    """Serve the main application page."""
    return render_template('index.html')


@app.route('/static/<path:filename>')
def serve_static(filename):
    """Serve static files."""
    return send_from_directory('static', filename)


# ======================== Symmetric Encryption API ========================

@app.route('/api/symmetric/encrypt', methods=['POST'])
def api_symmetric_encrypt():
    """Encrypt text using symmetric encryption."""
    try:
        data = request.json
        plaintext = data.get('text', '')
        password = data.get('password', '')
        algorithm = data.get('algorithm', 'aes-gcm')

        if not plaintext:
            return jsonify({"error": "No text provided"}), 400
        if not password:
            return jsonify({"error": "No password provided"}), 400

        result = symmetric_encrypt(plaintext, password, algorithm)

        audit_log.log_operation(
            "SYMMETRIC_ENCRYPT", result["algorithm"],
            {"plaintext_length": len(plaintext), "algorithm": algorithm}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        audit_log.log_operation("SYMMETRIC_ENCRYPT", algorithm,
                               {"error": str(e)}, status="FAILED")
        return jsonify({"error": str(e)}), 500


@app.route('/api/symmetric/decrypt', methods=['POST'])
def api_symmetric_decrypt():
    """Decrypt symmetric encrypted text."""
    try:
        data = request.json
        password = data.get('password', '')
        algorithm = data.get('algorithm', 'aes-gcm')
        encrypted_data = data.get('encrypted_data', {})

        if not password:
            return jsonify({"error": "No password provided"}), 400
        if not encrypted_data:
            return jsonify({"error": "No encrypted data provided"}), 400

        result = symmetric_decrypt(encrypted_data, password, algorithm)

        audit_log.log_operation(
            "SYMMETRIC_DECRYPT", result["algorithm"],
            {"algorithm": algorithm}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        audit_log.log_operation("SYMMETRIC_DECRYPT", algorithm,
                               {"error": str(e)}, status="FAILED")
        return jsonify({"error": str(e)}), 500


# ======================== Hybrid Encryption API ========================

@app.route('/api/hybrid/encrypt', methods=['POST'])
def api_hybrid_encrypt():
    """Encrypt using hybrid AES+RSA encryption."""
    try:
        global hybrid_encryptor
        if hybrid_encryptor is None:
            init_rsa()

        data = request.json
        plaintext = data.get('text', '')

        if not plaintext:
            return jsonify({"error": "No text provided"}), 400

        result = hybrid_encryptor.encrypt(plaintext)

        audit_log.log_operation(
            "HYBRID_ENCRYPT", result["algorithm"],
            {"plaintext_length": len(plaintext)}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        audit_log.log_operation("HYBRID_ENCRYPT", "AES+RSA",
                               {"error": str(e)}, status="FAILED")
        return jsonify({"error": str(e)}), 500


@app.route('/api/hybrid/decrypt', methods=['POST'])
def api_hybrid_decrypt():
    """Decrypt hybrid encrypted data."""
    try:
        global hybrid_encryptor
        if hybrid_encryptor is None:
            return jsonify({"error": "No encryption session active. Encrypt something first."}), 400

        data = request.json
        encrypted_data = data.get('encrypted_data', {})

        if not encrypted_data:
            return jsonify({"error": "No encrypted data provided"}), 400

        result = hybrid_encryptor.decrypt(encrypted_data)

        audit_log.log_operation(
            "HYBRID_DECRYPT", result["algorithm"], {}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        audit_log.log_operation("HYBRID_DECRYPT", "AES+RSA",
                               {"error": str(e)}, status="FAILED")
        return jsonify({"error": str(e)}), 500


# ======================== RSA API ========================

@app.route('/api/rsa/generate', methods=['POST'])
def api_rsa_generate():
    """Generate new RSA key pair."""
    try:
        global rsa_manager
        data = request.json
        key_size = data.get('key_size', 2048)

        rsa_manager = RSAKeyManager(key_size=key_size)
        info = rsa_manager.get_key_info()

        audit_log.log_operation(
            "RSA_KEYGEN", f"RSA-{key_size}",
            {"key_size": key_size, "generation_time_ms": info["generation_time_ms"]}
        )

        return jsonify({"success": True, **info}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/rsa/encrypt', methods=['POST'])
def api_rsa_encrypt():
    """Encrypt with RSA."""
    try:
        global rsa_manager
        if rsa_manager is None:
            init_rsa()

        data = request.json
        plaintext = data.get('text', '')

        if not plaintext:
            return jsonify({"error": "No text provided"}), 400

        result = rsa_manager.encrypt(plaintext)

        audit_log.log_operation(
            "RSA_ENCRYPT", result["algorithm"],
            {"plaintext_length": len(plaintext)}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/rsa/decrypt', methods=['POST'])
def api_rsa_decrypt():
    """Decrypt with RSA."""
    try:
        global rsa_manager
        if rsa_manager is None:
            return jsonify({"error": "Generate RSA keys first"}), 400

        data = request.json
        ciphertext = data.get('ciphertext', '')

        if not ciphertext:
            return jsonify({"error": "No ciphertext provided"}), 400

        result = rsa_manager.decrypt(ciphertext)

        audit_log.log_operation(
            "RSA_DECRYPT", result["algorithm"], {}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/rsa/sign', methods=['POST'])
def api_rsa_sign():
    """Create digital signature."""
    try:
        global rsa_manager
        if rsa_manager is None:
            init_rsa()

        data = request.json
        message = data.get('message', '')

        if not message:
            return jsonify({"error": "No message provided"}), 400

        result = rsa_manager.sign(message)

        audit_log.log_operation(
            "DIGITAL_SIGN", result["algorithm"],
            {"message_length": len(message)}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/rsa/verify', methods=['POST'])
def api_rsa_verify():
    """Verify digital signature."""
    try:
        global rsa_manager
        if rsa_manager is None:
            return jsonify({"error": "Generate RSA keys first"}), 400

        data = request.json
        message = data.get('message', '')
        signature = data.get('signature', '')

        if not message or not signature:
            return jsonify({"error": "Message and signature required"}), 400

        result = rsa_manager.verify(message, signature)

        audit_log.log_operation(
            "SIGNATURE_VERIFY", f"RSA-{rsa_manager.key_size}-PSS",
            {"valid": result["valid"]}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ======================== Hashing API ========================

@app.route('/api/hash', methods=['POST'])
def api_hash():
    """Hash text with specified algorithm."""
    try:
        data = request.json
        text = data.get('text', '')
        algorithm = data.get('algorithm', 'sha256')

        if not text:
            return jsonify({"error": "No text provided"}), 400

        result = hash_text(text, algorithm)

        audit_log.log_operation(
            "HASH", result["algorithm"],
            {"input_length": len(text), "algorithm": algorithm}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/hash/all', methods=['POST'])
def api_hash_all():
    """Hash text with ALL algorithms for comparison."""
    try:
        data = request.json
        text = data.get('text', '')

        if not text:
            return jsonify({"error": "No text provided"}), 400

        results = hash_all(text)

        audit_log.log_operation(
            "HASH_ALL", "Multiple",
            {"input_length": len(text), "algorithms": list(results.keys())}
        )

        return jsonify({"success": True, "results": results}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/hash/verify', methods=['POST'])
def api_hash_verify():
    """Verify text integrity by comparing hashes."""
    try:
        data = request.json
        text = data.get('text', '')
        expected_hash = data.get('expected_hash', '')
        algorithm = data.get('algorithm', 'sha256')

        if not text or not expected_hash:
            return jsonify({"error": "Text and expected hash required"}), 400

        result = verify_hash(text, expected_hash, algorithm)

        audit_log.log_operation(
            "HASH_VERIFY", result["algorithm"],
            {"match": result["match"]}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ======================== Classical Ciphers API ========================

@app.route('/api/classical/encrypt', methods=['POST'])
def api_classical_encrypt():
    """Encrypt with classical cipher."""
    try:
        data = request.json
        plaintext = data.get('text', '')
        cipher = data.get('cipher', 'caesar')
        key = data.get('key', '')

        if not plaintext:
            return jsonify({"error": "No text provided"}), 400

        cipher_info = CLASSICAL_CIPHERS.get(cipher)
        if not cipher_info:
            return jsonify({"error": f"Unknown cipher: {cipher}"}), 400

        # Handle different key types
        if cipher == 'caesar':
            result = cipher_info["encrypt"](plaintext, int(key) if key else 3)
        elif cipher == 'vigenere':
            result = cipher_info["encrypt"](plaintext, key if key else "SECRET")
        elif cipher == 'rail_fence':
            result = cipher_info["encrypt"](plaintext, int(key) if key else 3)
        elif cipher == 'atbash':
            result = cipher_info["encrypt"](plaintext)

        audit_log.log_operation(
            "CLASSICAL_ENCRYPT", result["algorithm"],
            {"cipher": cipher, "plaintext_length": len(plaintext)}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/classical/decrypt', methods=['POST'])
def api_classical_decrypt():
    """Decrypt classical cipher."""
    try:
        data = request.json
        ciphertext = data.get('text', '')
        cipher = data.get('cipher', 'caesar')
        key = data.get('key', '')

        if not ciphertext:
            return jsonify({"error": "No text provided"}), 400

        cipher_info = CLASSICAL_CIPHERS.get(cipher)
        if not cipher_info:
            return jsonify({"error": f"Unknown cipher: {cipher}"}), 400

        if cipher == 'caesar':
            result = cipher_info["decrypt"](ciphertext, int(key) if key else 3)
        elif cipher == 'vigenere':
            result = cipher_info["decrypt"](ciphertext, key if key else "SECRET")
        elif cipher == 'rail_fence':
            result = cipher_info["decrypt"](ciphertext, int(key) if key else 3)
        elif cipher == 'atbash':
            result = cipher_info["decrypt"](ciphertext)

        audit_log.log_operation(
            "CLASSICAL_DECRYPT", result["algorithm"],
            {"cipher": cipher}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/classical/bruteforce', methods=['POST'])
def api_classical_bruteforce():
    """Brute force attack on selected classical cipher."""
    try:
        data = request.json
        ciphertext = data.get('text', '')
        cipher = data.get('cipher', 'caesar')

        if not ciphertext:
            return jsonify({"error": "No text provided"}), 400

        if cipher == 'vigenere':
            result = vigenere_brute_force(ciphertext)
        elif cipher == 'rail_fence':
            result = rail_fence_brute_force(ciphertext)
        elif cipher == 'atbash':
            result = atbash_brute_force(ciphertext)
        else:
            result = caesar_brute_force(ciphertext)

        audit_log.log_operation(
            "CLASSICAL_BRUTEFORCE", result["target"],
            {"ciphertext_length": len(ciphertext), "cipher": cipher}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/classical/frequency', methods=['POST'])
def api_classical_frequency():
    """Perform frequency analysis on text."""
    try:
        data = request.json
        text = data.get('text', '')

        if not text:
            return jsonify({"error": "No text provided"}), 400

        result = frequency_analysis(text)

        audit_log.log_operation(
            "FREQUENCY_ANALYSIS", "Statistical",
            {"text_length": len(text)}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ======================== Password Analysis API ========================

@app.route('/api/password/analyze', methods=['POST'])
def api_password_analyze():
    """Analyze password strength."""
    try:
        data = request.json
        password = data.get('password', '')

        if not password:
            return jsonify({"error": "No password provided"}), 400

        result = analyze_password(password)

        audit_log.log_operation(
            "PASSWORD_ANALYSIS", "Entropy/NIST",
            {"password_length": len(password), "score": result.get("score", 0)}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ======================== File Encryption API ========================

@app.route('/api/file/encrypt', methods=['POST'])
def api_file_encrypt():
    """Encrypt uploaded file."""
    try:
        if 'file' not in request.files:
            return jsonify({"error": "No file provided"}), 400

        file = request.files['file']
        if file.filename == '':
            return jsonify({"error": "No file selected"}), 400

        # Save temporarily
        temp_path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
        file.save(temp_path)

        # Encrypt
        result = encrypt_file(temp_path)

        # Clean up temp file
        os.remove(temp_path)

        audit_log.log_operation(
            "FILE_ENCRYPT", "AES-256-GCM",
            {"filename": file.filename, "size": result["original_size_bytes"]}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/file/decrypt', methods=['POST'])
def api_file_decrypt():
    """Decrypt encrypted file data."""
    try:
        data = request.json
        ciphertext = data.get('ciphertext', '')
        nonce = data.get('nonce', '')
        key = data.get('key', '')
        filename = data.get('filename', 'decrypted_file')

        if not all([ciphertext, nonce, key]):
            return jsonify({"error": "Missing encryption data"}), 400

        output_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        result = decrypt_file(ciphertext, nonce, key, output_path)

        # Read decrypted file for download
        with open(output_path, 'rb') as f:
            file_data = base64.b64encode(f.read()).decode()

        os.remove(output_path)

        audit_log.log_operation(
            "FILE_DECRYPT", "AES-256-GCM",
            {"filename": filename}
        )

        return jsonify({"success": True, "file_data": file_data, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ======================== Steganography API ========================

@app.route('/api/stego/encode', methods=['POST'])
def api_stego_encode():
    """Hide message in image."""
    try:
        from crypto_engine.steganography import encode_image

        if 'image' not in request.files:
            return jsonify({"error": "No image provided"}), 400

        message = request.form.get('message', '')
        if not message:
            return jsonify({"error": "No message provided"}), 400

        image_file = request.files['image']
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], image_file.filename)
        image_file.save(input_path)

        output_path = os.path.join(app.config['UPLOAD_FOLDER'],
                                    f"stego_{image_file.filename}")

        result = encode_image(input_path, message, output_path)

        # Read stego image for download
        with open(output_path, 'rb') as f:
            stego_data = base64.b64encode(f.read()).decode()

        # Clean up
        os.remove(input_path)
        os.remove(output_path)

        audit_log.log_operation(
            "STEGO_ENCODE", "LSB Steganography",
            {"message_length": len(message), "image": image_file.filename}
        )

        return jsonify({"success": True, "stego_image": stego_data, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/stego/decode', methods=['POST'])
def api_stego_decode():
    """Extract hidden message from image."""
    try:
        from crypto_engine.steganography import decode_image

        if 'image' not in request.files:
            return jsonify({"error": "No image provided"}), 400

        image_file = request.files['image']
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], image_file.filename)
        image_file.save(input_path)

        result = decode_image(input_path)

        os.remove(input_path)

        audit_log.log_operation(
            "STEGO_DECODE", "LSB Extraction",
            {"image": image_file.filename, "message_found": bool(result.get("message"))}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/stego/analyze', methods=['POST'])
def api_stego_analyze():
    """Analyze image for hidden data."""
    try:
        from crypto_engine.steganography import analyze_image_for_steganography

        if 'image' not in request.files:
            return jsonify({"error": "No image provided"}), 400

        image_file = request.files['image']
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], image_file.filename)
        image_file.save(input_path)

        result = analyze_image_for_steganography(input_path)

        os.remove(input_path)

        audit_log.log_operation(
            "STEGANALYSIS", "Chi-Square LSB Analysis",
            {"image": image_file.filename, "suspicion": result.get("suspicion_level")}
        )

        return jsonify({"success": True, **result}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ======================== Audit Log API ========================

@app.route('/api/audit/log', methods=['GET'])
def api_audit_log():
    """Get audit log entries."""
    try:
        limit = request.args.get('limit', 50, type=int)
        entries = audit_log.get_log(limit=limit)
        stats = audit_log.get_statistics()
        return jsonify({"success": True, "entries": entries, "statistics": stats}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/audit/verify', methods=['GET'])
def api_audit_verify():
    """Verify audit log integrity."""
    try:
        result = audit_log.verify_integrity()
        return jsonify({"success": True, **result}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/audit/clear', methods=['POST'])
def api_audit_clear():
    """Clear audit log."""
    try:
        result = audit_log.clear_log()
        return jsonify({"success": True, **result}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ======================== Info API ========================

@app.route('/api/info/algorithms', methods=['GET'])
def api_algorithms_info():
    """Get information about all available algorithms."""
    info = {
        "symmetric": {k: {kk: v for kk, v in v.items() if kk not in ('encrypt', 'decrypt')}
                      for k, v in SYMMETRIC_ALGORITHMS.items()},
        "hash": HASH_ALGORITHMS,
        "classical": {k: {kk: v for kk, v in v.items() if kk not in ('encrypt', 'decrypt')}
                      for k, v in CLASSICAL_CIPHERS.items()},
    }
    return jsonify(info), 200


# ======================== Main ========================

if __name__ == '__main__':
    print("\n" + "=" * 60)
    print("  CryptoForensics Toolkit v2.0")
    print("  Cybersecurity & Digital Forensics Platform")
    print("=" * 60)
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Server:  http://localhost:5000")
    print("=" * 60 + "\n")

    init_rsa()
    app.run(debug=False, host='localhost', port=5000)
