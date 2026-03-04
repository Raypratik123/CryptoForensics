"""
Cryptographic Hashing Module
==============================
Implements multiple hash functions for integrity verification and forensics:
- MD5 (128-bit) - Legacy, broken for collision resistance
- SHA-1 (160-bit) - Deprecated, collision attacks demonstrated (SHAttered)
- SHA-256 (256-bit) - Current standard, part of SHA-2 family
- SHA-512 (512-bit) - Higher security margin SHA-2 variant
- SHA3-256 (256-bit) - Keccak-based, NIST SHA-3 standard
- BLAKE2b (512-bit) - Faster than SHA-3, used in Argon2

Also provides:
- File hashing for forensic analysis
- Hash comparison utilities
- Integrity verification

Author: Pratik Ray (https://github.com/Raypratik123)
Reference: NIST FIPS 180-4 (SHA-2), NIST FIPS 202 (SHA-3)
"""

import hashlib
import time
import os
import base64


HASH_ALGORITHMS = {
    "md5": {
        "name": "MD5",
        "bits": 128,
        "status": "BROKEN - Collision attacks possible in seconds",
        "use_case": "Legacy checksum verification only. NOT for security.",
        "standard": "RFC 1321",
        "year": 1992,
    },
    "sha1": {
        "name": "SHA-1",
        "bits": 160,
        "status": "DEPRECATED - Collision attacks demonstrated (SHAttered, 2017)",
        "use_case": "Legacy systems. Avoid for new applications.",
        "standard": "NIST FIPS 180-4",
        "year": 1995,
    },
    "sha256": {
        "name": "SHA-256",
        "bits": 256,
        "status": "SECURE - Current industry standard",
        "use_case": "Digital signatures, certificates, blockchain, forensic hashing.",
        "standard": "NIST FIPS 180-4 (SHA-2)",
        "year": 2001,
    },
    "sha512": {
        "name": "SHA-512",
        "bits": 512,
        "status": "SECURE - Higher security margin",
        "use_case": "High-security applications, key derivation.",
        "standard": "NIST FIPS 180-4 (SHA-2)",
        "year": 2001,
    },
    "sha3_256": {
        "name": "SHA3-256",
        "bits": 256,
        "status": "SECURE - Latest NIST standard (Keccak)",
        "use_case": "Post-quantum considerations, diversity from SHA-2.",
        "standard": "NIST FIPS 202 (SHA-3)",
        "year": 2015,
    },
    "blake2b": {
        "name": "BLAKE2b",
        "bits": 512,
        "status": "SECURE - Faster than SHA-3, used in Argon2",
        "use_case": "Password hashing (Argon2), file integrity, MACs.",
        "standard": "RFC 7693",
        "year": 2012,
    },
}


def hash_text(text: str, algorithm: str = "sha256") -> dict:
    """
    Hash text using the specified algorithm.
    
    Args:
        text: Text to hash
        algorithm: Hash algorithm identifier
    
    Returns:
        Dictionary with hash value and metadata
    """
    if algorithm not in HASH_ALGORITHMS:
        raise ValueError(f"Unknown algorithm: {algorithm}. Available: {list(HASH_ALGORITHMS.keys())}")
    
    start = time.time()
    
    algo_info = HASH_ALGORITHMS[algorithm]
    
    # Map algorithm names to hashlib names
    hashlib_name = algorithm.replace("_", "-") if algorithm == "sha3_256" else algorithm
    if algorithm == "sha3_256":
        hashlib_name = "sha3_256"
    
    h = hashlib.new(hashlib_name)
    h.update(text.encode('utf-8'))
    
    digest_hex = h.hexdigest()
    digest_b64 = base64.b64encode(h.digest()).decode()
    
    elapsed = time.time() - start
    
    return {
        "algorithm": algo_info["name"],
        "hash_hex": digest_hex,
        "hash_base64": digest_b64,
        "hash_length_bits": algo_info["bits"],
        "hash_length_hex_chars": len(digest_hex),
        "input_length": len(text),
        "status": algo_info["status"],
        "standard": algo_info["standard"],
        "time_ms": round(elapsed * 1000, 4),
    }


def hash_all(text: str) -> dict:
    """
    Hash text with ALL available algorithms for comparison.
    Useful for forensic analysis and algorithm comparison.
    
    Args:
        text: Text to hash
    
    Returns:
        Dictionary with results from all algorithms
    """
    results = {}
    for algo in HASH_ALGORITHMS:
        results[algo] = hash_text(text, algo)
    return results


def verify_hash(text: str, expected_hash: str, algorithm: str = "sha256") -> dict:
    """
    Verify text integrity by comparing hash values.
    Critical for digital forensics chain of custody.
    
    Args:
        text: Text to verify
        expected_hash: Expected hash value (hex)
        algorithm: Hash algorithm to use
    
    Returns:
        Dictionary with verification result
    """
    result = hash_text(text, algorithm)
    computed = result["hash_hex"]
    
    # Constant-time comparison to prevent timing attacks
    import hmac
    match = hmac.compare_digest(computed.lower(), expected_hash.lower())
    
    return {
        "algorithm": result["algorithm"],
        "computed_hash": computed,
        "expected_hash": expected_hash,
        "match": match,
        "status": "INTEGRITY VERIFIED" if match else "INTEGRITY VIOLATION DETECTED",
        "forensic_note": "Hash match confirms data has not been altered." if match
                        else "ALERT: Data has been modified or corrupted!",
    }


def hash_file(filepath: str, algorithm: str = "sha256") -> dict:
    """
    Compute hash of a file for forensic analysis.
    Reads file in chunks for memory efficiency.
    
    Args:
        filepath: Path to the file
        algorithm: Hash algorithm to use
    
    Returns:
        Dictionary with file hash and metadata
    """
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"File not found: {filepath}")
    
    start = time.time()
    
    hashlib_name = algorithm.replace("_", "-") if algorithm == "sha3_256" else algorithm
    if algorithm == "sha3_256":
        hashlib_name = "sha3_256"
    
    h = hashlib.new(hashlib_name)
    file_size = os.path.getsize(filepath)
    
    with open(filepath, 'rb') as f:
        while chunk := f.read(8192):
            h.update(chunk)
    
    elapsed = time.time() - start
    algo_info = HASH_ALGORITHMS[algorithm]
    
    return {
        "algorithm": algo_info["name"],
        "hash_hex": h.hexdigest(),
        "hash_base64": base64.b64encode(h.digest()).decode(),
        "file_path": filepath,
        "file_size_bytes": file_size,
        "hash_length_bits": algo_info["bits"],
        "time_ms": round(elapsed * 1000, 2),
    }


def get_algorithm_info() -> dict:
    """Return information about all available hash algorithms."""
    return HASH_ALGORITHMS
