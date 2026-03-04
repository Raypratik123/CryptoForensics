"""
Hybrid Encryption Module
=========================
Combines symmetric (AES-256-GCM) and asymmetric (RSA-2048) encryption
for the best of both worlds:
- AES for fast bulk data encryption
- RSA for secure key exchange

This is the same approach used in:
- TLS/HTTPS (web security)
- PGP/GPG (email encryption)
- Signal Protocol (secure messaging)
- SSH (remote access)

Workflow:
1. Generate random AES-256 key
2. Encrypt plaintext with AES-GCM
3. Encrypt AES key with RSA public key
4. Transmit: encrypted_data + encrypted_key + nonce

Author: Pratik Ray (https://github.com/Raypratik123)
Reference: NIST SP 800-56B, RFC 5652 (CMS)
"""

import os
import base64
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from crypto_engine.asymmetric import RSAKeyManager


class HybridEncryptor:
    """
    Hybrid encryption system combining AES-256-GCM with RSA-2048/4096.
    
    Provides:
    - Unlimited plaintext size (AES handles bulk encryption)
    - Secure key exchange (RSA protects the AES key)
    - Authenticated encryption (GCM provides integrity)
    """
    
    def __init__(self, rsa_key_size: int = 2048):
        """
        Initialize hybrid encryptor with RSA key pair.
        
        Args:
            rsa_key_size: RSA key size (2048 or 4096)
        """
        self.rsa = RSAKeyManager(key_size=rsa_key_size)
        self.rsa_key_size = rsa_key_size
    
    def encrypt(self, plaintext: str) -> dict:
        """
        Encrypt using hybrid AES-256-GCM + RSA scheme.
        
        Process:
        1. Generate random 256-bit AES key
        2. Generate random 96-bit nonce
        3. Encrypt plaintext with AES-GCM
        4. Encrypt AES key with RSA-OAEP
        5. Bundle all components
        
        Args:
            plaintext: Text to encrypt
        
        Returns:
            Dictionary with all encrypted components
        """
        start = time.time()
        
        # Step 1: Generate random AES-256 key
        aes_key = AESGCM.generate_key(bit_length=256)
        aesgcm = AESGCM(aes_key)
        
        # Step 2: Generate random nonce
        nonce = os.urandom(12)
        
        # Step 3: Encrypt with AES-GCM
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
        
        # Step 4: Encrypt AES key with RSA
        aes_key_b64 = base64.b64encode(aes_key).decode()
        encrypted_aes_key = self.rsa.encrypt_key(aes_key_b64)
        
        elapsed = time.time() - start
        
        return {
            "algorithm": f"Hybrid AES-256-GCM + RSA-{self.rsa_key_size}",
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "encrypted_key": encrypted_aes_key,
            "rsa_key_size": self.rsa_key_size,
            "aes_key_size_bits": 256,
            "time_ms": round(elapsed * 1000, 2),
            "plaintext_length": len(plaintext),
            "ciphertext_length": len(ciphertext),
            "public_key": self.rsa.get_public_key_pem(),
        }
    
    def decrypt(self, encrypted_data: dict) -> dict:
        """
        Decrypt hybrid encrypted data.
        
        Process:
        1. Decrypt AES key using RSA private key
        2. Decrypt ciphertext using AES key + nonce
        
        Args:
            encrypted_data: Dictionary from encrypt()
        
        Returns:
            Dictionary with decrypted plaintext
        """
        start = time.time()
        
        # Step 1: Decrypt AES key
        aes_key_b64 = self.rsa.decrypt_key(encrypted_data["encrypted_key"])
        aes_key = base64.b64decode(aes_key_b64)
        
        # Step 2: Decrypt data
        nonce = base64.b64decode(encrypted_data["nonce"])
        ciphertext = base64.b64decode(encrypted_data["ciphertext"])
        
        aesgcm = AESGCM(aes_key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        
        elapsed = time.time() - start
        
        return {
            "algorithm": f"Hybrid AES-256-GCM + RSA-{self.rsa_key_size}",
            "plaintext": plaintext.decode('utf-8'),
            "time_ms": round(elapsed * 1000, 2),
        }
