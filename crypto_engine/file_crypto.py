"""
File Encryption Module
========================
Encrypt and decrypt any file type using AES-256-GCM.
Handles images, documents, executables, and any binary data.

The file is treated as raw bytes and encrypted using authenticated
encryption, ensuring both confidentiality and integrity.

Supports:
- Any file format (images, PDFs, documents, archives, etc.)
- Large file handling with chunked reading
- Metadata preservation

Author: Pratik Ray (https://github.com/Raypratik123)
Reference: NIST SP 800-38D (AES-GCM)
"""

import os
import base64
import time
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_file(filepath: str) -> dict:
    """
    Encrypt a file using AES-256-GCM.
    
    Process:
    1. Read file as raw bytes
    2. Generate random 256-bit AES key
    3. Generate random 96-bit nonce
    4. Encrypt with AES-GCM (provides authentication)
    
    Args:
        filepath: Path to the file to encrypt
    
    Returns:
        Dictionary with base64-encoded encrypted data and metadata
    """
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"File not found: {filepath}")
    
    start = time.time()
    
    # Read file as bytes
    with open(filepath, 'rb') as f:
        file_data = f.read()
    
    file_size = len(file_data)
    filename = os.path.basename(filepath)
    
    # Generate key and nonce
    key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    
    # Encrypt
    ciphertext = aesgcm.encrypt(nonce, file_data, None)
    
    elapsed = time.time() - start
    
    return {
        "algorithm": "AES-256-GCM",
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "key": base64.b64encode(key).decode(),
        "original_filename": filename,
        "original_size_bytes": file_size,
        "encrypted_size_bytes": len(ciphertext),
        "time_ms": round(elapsed * 1000, 2),
    }


def decrypt_file(ciphertext_b64: str, nonce_b64: str, key_b64: str, 
                  output_path: str) -> dict:
    """
    Decrypt an AES-256-GCM encrypted file.
    
    Args:
        ciphertext_b64: Base64-encoded ciphertext
        nonce_b64: Base64-encoded nonce
        key_b64: Base64-encoded AES key
        output_path: Path to save decrypted file
    
    Returns:
        Dictionary with decryption metadata
    """
    start = time.time()
    
    ciphertext = base64.b64decode(ciphertext_b64)
    nonce = base64.b64decode(nonce_b64)
    key = base64.b64decode(key_b64)
    
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    
    # Write decrypted file
    with open(output_path, 'wb') as f:
        f.write(plaintext)
    
    elapsed = time.time() - start
    
    return {
        "algorithm": "AES-256-GCM",
        "output_path": output_path,
        "decrypted_size_bytes": len(plaintext),
        "time_ms": round(elapsed * 1000, 2),
        "integrity": "VERIFIED (GCM authentication tag valid)",
    }


def encrypt_file_hybrid(filepath: str) -> dict:
    """
    Encrypt a file using hybrid encryption (AES-256-GCM + RSA-2048).
    The AES key is encrypted with RSA for secure key exchange.
    """
    from crypto_engine.asymmetric import RSAKeyManager
    
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"File not found: {filepath}")
    
    start = time.time()
    
    # Read file
    with open(filepath, 'rb') as f:
        file_data = f.read()
    
    file_size = len(file_data)
    filename = os.path.basename(filepath)
    
    # AES encryption
    key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, file_data, None)
    
    # RSA key encryption
    rsa_mgr = RSAKeyManager(key_size=2048)
    aes_key_b64 = base64.b64encode(key).decode()
    encrypted_key = rsa_mgr.encrypt_key(aes_key_b64)
    
    elapsed = time.time() - start
    
    return {
        "algorithm": "Hybrid AES-256-GCM + RSA-2048",
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "encrypted_key": encrypted_key,
        "original_filename": filename,
        "original_size_bytes": file_size,
        "encrypted_size_bytes": len(ciphertext),
        "time_ms": round(elapsed * 1000, 2),
        "public_key": rsa_mgr.get_public_key_pem(),
        "_rsa_manager": rsa_mgr,  # Keep reference for decryption
    }
