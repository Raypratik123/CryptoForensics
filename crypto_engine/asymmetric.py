"""
Asymmetric (Public-Key) Encryption Module
==========================================
Implements RSA-2048/4096 for asymmetric encryption operations:
- RSA key pair generation (2048 and 4096 bit)
- RSA-OAEP encryption/decryption
- Key serialization (PEM format)
- Digital signatures (RSA-PSS)

Used for secure key exchange in hybrid encryption schemes
and digital signature verification in forensic contexts.

Author: Pratik Ray (https://github.com/Raypratik123)
Reference: NIST SP 800-56B Rev. 2 (RSA Key Transport)
"""

import base64
import time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import utils


class RSAKeyManager:
    """
    Manages RSA key pair generation, serialization, and cryptographic operations.
    
    Supports 2048-bit and 4096-bit key sizes.
    Uses OAEP padding with SHA-256 for encryption (recommended by NIST).
    Uses PSS padding for digital signatures.
    """
    
    def __init__(self, key_size: int = 2048):
        """
        Initialize RSA key manager and generate a key pair.
        
        Args:
            key_size: RSA key size in bits (2048 or 4096)
        """
        if key_size not in (2048, 4096):
            raise ValueError("Key size must be 2048 or 4096 bits")
        
        self.key_size = key_size
        start = time.time()
        
        self._private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
        )
        self._public_key = self._private_key.public_key()
        
        self.generation_time_ms = round((time.time() - start) * 1000, 2)
    
    def get_public_key_pem(self) -> str:
        """Export public key in PEM format."""
        pem = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem.decode('utf-8')
    
    def get_private_key_pem(self, password: str = None) -> str:
        """
        Export private key in PEM format.
        Optionally encrypted with a password.
        """
        encryption = serialization.NoEncryption()
        if password:
            encryption = serialization.BestAvailableEncryption(password.encode())
        
        pem = self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption
        )
        return pem.decode('utf-8')
    
    def encrypt(self, plaintext: str) -> dict:
        """
        Encrypt text using RSA-OAEP.
        
        Note: RSA can only encrypt data smaller than the key size minus padding.
        For RSA-2048 with OAEP-SHA256: max ~190 bytes.
        For larger data, use hybrid encryption.
        
        Args:
            plaintext: Text to encrypt (must be small enough for RSA)
        
        Returns:
            Dictionary with encrypted data and metadata
        """
        start = time.time()
        
        plaintext_bytes = plaintext.encode('utf-8')
        max_size = (self.key_size // 8) - 66  # OAEP-SHA256 overhead
        
        if len(plaintext_bytes) > max_size:
            raise ValueError(
                f"Plaintext too large for RSA-{self.key_size}. "
                f"Max: {max_size} bytes, Got: {len(plaintext_bytes)} bytes. "
                f"Use hybrid encryption for larger data."
            )
        
        ciphertext = self._public_key.encrypt(
            plaintext_bytes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        elapsed = time.time() - start
        
        return {
            "algorithm": f"RSA-{self.key_size}-OAEP",
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "key_size_bits": self.key_size,
            "padding": "OAEP (SHA-256, MGF1-SHA256)",
            "time_ms": round(elapsed * 1000, 2),
            "plaintext_length": len(plaintext),
            "ciphertext_length": len(ciphertext),
            "public_key": self.get_public_key_pem(),
        }
    
    def decrypt(self, ciphertext_b64: str) -> dict:
        """
        Decrypt RSA-OAEP encrypted data.
        
        Args:
            ciphertext_b64: Base64-encoded ciphertext
        
        Returns:
            Dictionary with decrypted plaintext
        """
        start = time.time()
        
        ciphertext = base64.b64decode(ciphertext_b64)
        
        plaintext = self._private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        elapsed = time.time() - start
        
        return {
            "algorithm": f"RSA-{self.key_size}-OAEP",
            "plaintext": plaintext.decode('utf-8'),
            "time_ms": round(elapsed * 1000, 2),
        }
    
    def encrypt_key(self, aes_key_b64: str) -> str:
        """
        Encrypt an AES key using RSA-OAEP (for hybrid encryption).
        
        Args:
            aes_key_b64: Base64-encoded AES key
        
        Returns:
            Base64-encoded encrypted key
        """
        encrypted = self._public_key.encrypt(
            base64.b64decode(aes_key_b64),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return base64.b64encode(encrypted).decode()
    
    def decrypt_key(self, encrypted_key_b64: str) -> str:
        """
        Decrypt an RSA-encrypted AES key (for hybrid encryption).
        
        Args:
            encrypted_key_b64: Base64-encoded encrypted AES key
        
        Returns:
            Base64-encoded decrypted AES key
        """
        decrypted = self._private_key.decrypt(
            base64.b64decode(encrypted_key_b64),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return base64.b64encode(decrypted).decode()
    
    def sign(self, message: str) -> dict:
        """
        Create a digital signature using RSA-PSS.
        
        Digital signatures provide:
        - Authentication: Proves who signed the message
        - Integrity: Detects if message was modified
        - Non-repudiation: Signer cannot deny signing
        
        Args:
            message: Message to sign
        
        Returns:
            Dictionary with signature and metadata
        """
        start = time.time()
        
        signature = self._private_key.sign(
            message.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        elapsed = time.time() - start
        
        return {
            "algorithm": f"RSA-{self.key_size}-PSS",
            "signature": base64.b64encode(signature).decode(),
            "hash_algorithm": "SHA-256",
            "time_ms": round(elapsed * 1000, 2),
            "public_key": self.get_public_key_pem(),
        }
    
    def verify(self, message: str, signature_b64: str) -> dict:
        """
        Verify a digital signature.
        
        Args:
            message: Original message
            signature_b64: Base64-encoded signature
        
        Returns:
            Dictionary with verification result
        """
        start = time.time()
        
        try:
            self._public_key.verify(
                base64.b64decode(signature_b64),
                message.encode('utf-8'),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            valid = True
            status = "VALID - Signature verified successfully"
        except Exception:
            valid = False
            status = "INVALID - Signature verification failed"
        
        elapsed = time.time() - start
        
        return {
            "valid": valid,
            "status": status,
            "time_ms": round(elapsed * 1000, 2),
        }
    
    def get_key_info(self) -> dict:
        """Get information about the current key pair."""
        return {
            "key_size_bits": self.key_size,
            "public_exponent": 65537,
            "generation_time_ms": self.generation_time_ms,
            "max_encrypt_bytes": (self.key_size // 8) - 66,
            "public_key_pem": self.get_public_key_pem(),
        }
