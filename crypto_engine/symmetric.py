"""
Symmetric Encryption Module
============================
Implements industry-standard symmetric encryption algorithms:
- AES-256-GCM (Galois/Counter Mode) - Authenticated encryption
- ChaCha20-Poly1305 - Modern stream cipher with authentication
- Fernet (AES-128-CBC + HMAC-SHA256) - High-level symmetric encryption

Each algorithm provides both encryption and decryption with proper
key derivation, nonce/IV generation, and authentication tag handling.

Author: Pratik Ray (https://github.com/Raypratik123)
Reference: NIST SP 800-38D (AES-GCM), RFC 8439 (ChaCha20-Poly1305)
"""

import os
import base64
import time
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet


def derive_key_pbkdf2(password: str, salt: bytes = None, key_length: int = 32,
                       iterations: int = 600_000) -> tuple:
    """
    Derive a cryptographic key from a password using PBKDF2-HMAC-SHA256.
    
    NIST recommends PBKDF2 with at least 600,000 iterations (2023 guidance).
    
    Args:
        password: User-provided password
        salt: Random salt (generated if not provided)
        key_length: Desired key length in bytes (32 = 256-bit)
        iterations: PBKDF2 iteration count
    
    Returns:
        Tuple of (derived_key, salt, iterations)
    """
    if salt is None:
        salt = os.urandom(16)
    
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=key_length,
        salt=salt,
        iterations=iterations,
    )
    key = kdf.derive(password.encode('utf-8'))
    return key, salt, iterations


# ======================== AES-256-GCM ========================

def aes_gcm_encrypt(plaintext: str, password: str) -> dict:
    """
    Encrypt text using AES-256-GCM with PBKDF2 key derivation.
    
    AES-GCM provides both confidentiality and integrity (AEAD).
    - 256-bit key derived via PBKDF2-HMAC-SHA256
    - 96-bit random nonce (recommended by NIST)
    - 128-bit authentication tag (built into GCM)
    
    Args:
        plaintext: Text to encrypt
        password: User password for key derivation
    
    Returns:
        Dictionary with base64-encoded components
    """
    start_time = time.time()
    
    key, salt, iterations = derive_key_pbkdf2(password)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # 96-bit nonce per NIST SP 800-38D
    
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
    
    elapsed = time.time() - start_time
    
    return {
        "algorithm": "AES-256-GCM",
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "salt": base64.b64encode(salt).decode(),
        "iterations": iterations,
        "key_length_bits": 256,
        "nonce_length_bits": 96,
        "time_ms": round(elapsed * 1000, 2),
        "plaintext_length": len(plaintext),
        "ciphertext_length": len(ciphertext),
    }


def aes_gcm_decrypt(encrypted_data: dict, password: str) -> dict:
    """
    Decrypt AES-256-GCM encrypted data.
    
    Args:
        encrypted_data: Dictionary from aes_gcm_encrypt()
        password: Password used during encryption
    
    Returns:
        Dictionary with decrypted plaintext and metadata
    """
    start_time = time.time()
    
    salt = base64.b64decode(encrypted_data["salt"])
    iterations = encrypted_data.get("iterations", 600_000)
    nonce = base64.b64decode(encrypted_data["nonce"])
    ciphertext = base64.b64decode(encrypted_data["ciphertext"])
    
    key, _, _ = derive_key_pbkdf2(password, salt=salt, iterations=iterations)
    aesgcm = AESGCM(key)
    
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    elapsed = time.time() - start_time
    
    return {
        "algorithm": "AES-256-GCM",
        "plaintext": plaintext.decode('utf-8'),
        "time_ms": round(elapsed * 1000, 2),
    }


# ======================== ChaCha20-Poly1305 ========================

def chacha20_encrypt(plaintext: str, password: str) -> dict:
    """
    Encrypt text using ChaCha20-Poly1305 with PBKDF2 key derivation.
    
    ChaCha20-Poly1305 is a modern AEAD cipher:
    - Resistant to timing attacks (no table lookups)
    - Excellent performance on devices without AES hardware acceleration
    - Used by Google (HTTPS), WireGuard VPN, SSH
    - 256-bit key, 96-bit nonce, Poly1305 MAC
    
    Args:
        plaintext: Text to encrypt
        password: User password for key derivation
    
    Returns:
        Dictionary with base64-encoded components
    """
    start_time = time.time()
    
    key, salt, iterations = derive_key_pbkdf2(password)
    chacha = ChaCha20Poly1305(key)
    nonce = os.urandom(12)
    
    ciphertext = chacha.encrypt(nonce, plaintext.encode('utf-8'), None)
    elapsed = time.time() - start_time
    
    return {
        "algorithm": "ChaCha20-Poly1305",
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "salt": base64.b64encode(salt).decode(),
        "iterations": iterations,
        "key_length_bits": 256,
        "nonce_length_bits": 96,
        "time_ms": round(elapsed * 1000, 2),
        "plaintext_length": len(plaintext),
        "ciphertext_length": len(ciphertext),
    }


def chacha20_decrypt(encrypted_data: dict, password: str) -> dict:
    """
    Decrypt ChaCha20-Poly1305 encrypted data.
    """
    start_time = time.time()
    
    salt = base64.b64decode(encrypted_data["salt"])
    iterations = encrypted_data.get("iterations", 600_000)
    nonce = base64.b64decode(encrypted_data["nonce"])
    ciphertext = base64.b64decode(encrypted_data["ciphertext"])
    
    key, _, _ = derive_key_pbkdf2(password, salt=salt, iterations=iterations)
    chacha = ChaCha20Poly1305(key)
    
    plaintext = chacha.decrypt(nonce, ciphertext, None)
    elapsed = time.time() - start_time
    
    return {
        "algorithm": "ChaCha20-Poly1305",
        "plaintext": plaintext.decode('utf-8'),
        "time_ms": round(elapsed * 1000, 2),
    }


# ======================== Fernet ========================

def fernet_encrypt(plaintext: str, password: str) -> dict:
    """
    Encrypt text using Fernet (AES-128-CBC + HMAC-SHA256).
    
    Fernet is a high-level symmetric encryption scheme:
    - AES-128 in CBC mode for confidentiality
    - HMAC-SHA256 for authentication
    - Includes timestamp for token expiration support
    - Base64 URL-safe encoding
    
    Args:
        plaintext: Text to encrypt
        password: User password for key derivation
    
    Returns:
        Dictionary with encrypted token and metadata
    """
    start_time = time.time()
    
    key, salt, iterations = derive_key_pbkdf2(password, key_length=32)
    fernet_key = base64.urlsafe_b64encode(key)
    f = Fernet(fernet_key)
    
    token = f.encrypt(plaintext.encode('utf-8'))
    elapsed = time.time() - start_time
    
    return {
        "algorithm": "Fernet (AES-128-CBC + HMAC-SHA256)",
        "ciphertext": token.decode(),
        "salt": base64.b64encode(salt).decode(),
        "iterations": iterations,
        "key_length_bits": 128,
        "time_ms": round(elapsed * 1000, 2),
        "plaintext_length": len(plaintext),
        "ciphertext_length": len(token),
    }


def fernet_decrypt(encrypted_data: dict, password: str) -> dict:
    """
    Decrypt Fernet encrypted data.
    """
    start_time = time.time()
    
    salt = base64.b64decode(encrypted_data["salt"])
    iterations = encrypted_data.get("iterations", 600_000)
    token = encrypted_data["ciphertext"].encode()
    
    key, _, _ = derive_key_pbkdf2(password, salt=salt, key_length=32, iterations=iterations)
    fernet_key = base64.urlsafe_b64encode(key)
    f = Fernet(fernet_key)
    
    plaintext = f.decrypt(token)
    elapsed = time.time() - start_time
    
    return {
        "algorithm": "Fernet (AES-128-CBC + HMAC-SHA256)",
        "plaintext": plaintext.decode('utf-8'),
        "time_ms": round(elapsed * 1000, 2),
    }


# ======================== Dispatcher ========================

SYMMETRIC_ALGORITHMS = {
    "aes-gcm": {
        "name": "AES-256-GCM",
        "encrypt": aes_gcm_encrypt,
        "decrypt": aes_gcm_decrypt,
        "description": "Advanced Encryption Standard with Galois/Counter Mode. NIST-approved AEAD cipher. Used in TLS 1.3, IPsec, SSH.",
        "key_size": "256-bit",
        "mode": "GCM (Authenticated)",
        "security_level": "HIGH - Industry Standard",
    },
    "chacha20": {
        "name": "ChaCha20-Poly1305",
        "encrypt": chacha20_encrypt,
        "decrypt": chacha20_decrypt,
        "description": "Modern stream cipher by Daniel Bernstein. Used by Google HTTPS, WireGuard VPN, Signal Protocol.",
        "key_size": "256-bit",
        "mode": "Stream + Poly1305 MAC",
        "security_level": "HIGH - Modern Standard",
    },
    "fernet": {
        "name": "Fernet (AES-128-CBC + HMAC)",
        "encrypt": fernet_encrypt,
        "decrypt": fernet_decrypt,
        "description": "High-level symmetric encryption. AES-128-CBC for confidentiality with HMAC-SHA256 for integrity.",
        "key_size": "128-bit",
        "mode": "CBC + HMAC",
        "security_level": "HIGH - Cryptography Library Default",
    },
}


def symmetric_encrypt(plaintext: str, password: str, algorithm: str = "aes-gcm") -> dict:
    """Universal symmetric encryption dispatcher."""
    if algorithm not in SYMMETRIC_ALGORITHMS:
        raise ValueError(f"Unknown algorithm: {algorithm}. Available: {list(SYMMETRIC_ALGORITHMS.keys())}")
    return SYMMETRIC_ALGORITHMS[algorithm]["encrypt"](plaintext, password)


def symmetric_decrypt(encrypted_data: dict, password: str, algorithm: str = "aes-gcm") -> dict:
    """Universal symmetric decryption dispatcher."""
    if algorithm not in SYMMETRIC_ALGORITHMS:
        raise ValueError(f"Unknown algorithm: {algorithm}")
    return SYMMETRIC_ALGORITHMS[algorithm]["decrypt"](encrypted_data, password)
