"""
Classical Ciphers Module (Educational)
========================================
Implements historical ciphers for academic comparison:
- Caesar Cipher - Shift cipher (Julius Caesar, ~50 BC)
- Vigenere Cipher - Polyalphabetic substitution (16th century)
- Rail Fence Cipher - Transposition cipher
- Atbash Cipher - Hebrew substitution cipher

These are included for EDUCATIONAL purposes to demonstrate:
1. Evolution of cryptography from classical to modern
2. Why classical ciphers are insecure (frequency analysis, brute force)
3. Fundamental concepts: substitution, transposition, polyalphabetic

WARNING: Classical ciphers provide NO real security.
They are trivially breakable and should NEVER be used for actual data protection.

Author: Pratik Ray (https://github.com/Raypratik123)
Reference: "The Code Book" by Simon Singh
"""

import time
import string


# ======================== Caesar Cipher ========================

def caesar_encrypt(plaintext: str, shift: int = 3) -> dict:
    """
    Caesar Cipher encryption (shift cipher).
    
    Historical: Used by Julius Caesar for military communications.
    Security: Trivially broken - only 25 possible keys.
    Attack: Brute force (try all 25 shifts) or frequency analysis.
    
    Args:
        plaintext: Text to encrypt
        shift: Number of positions to shift (1-25)
    
    Returns:
        Dictionary with ciphertext and analysis
    """
    start = time.time()
    shift = shift % 26
    
    result = []
    for char in plaintext:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            shifted = chr((ord(char) - base + shift) % 26 + base)
            result.append(shifted)
        else:
            result.append(char)
    
    ciphertext = ''.join(result)
    elapsed = time.time() - start
    
    return {
        "algorithm": "Caesar Cipher",
        "ciphertext": ciphertext,
        "key": f"Shift = {shift}",
        "key_space": 25,
        "security_level": "NONE - Brute force in microseconds",
        "vulnerability": "Only 25 possible keys. Breakable by frequency analysis.",
        "time_ms": round(elapsed * 1000, 4),
        "historical_note": "Used by Julius Caesar (~50 BC) for military dispatches.",
    }


def caesar_decrypt(ciphertext: str, shift: int = 3) -> dict:
    """Decrypt Caesar cipher by reversing the shift."""
    start = time.time()
    shift = shift % 26
    
    result = []
    for char in ciphertext:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            shifted = chr((ord(char) - base - shift) % 26 + base)
            result.append(shifted)
        else:
            result.append(char)
    
    plaintext = ''.join(result)
    elapsed = time.time() - start
    
    return {
        "algorithm": "Caesar Cipher",
        "plaintext": plaintext,
        "key": f"Shift = {shift}",
        "time_ms": round(elapsed * 1000, 4),
    }


def caesar_brute_force(ciphertext: str) -> dict:
    """
    Demonstrate brute force attack on Caesar cipher.
    Shows ALL 25 possible decryptions.
    """
    start = time.time()
    results = []
    
    for shift in range(1, 26):
        decrypted = caesar_decrypt(ciphertext, shift)
        results.append({
            "shift": shift,
            "plaintext": decrypted["plaintext"],
        })
    
    elapsed = time.time() - start
    
    return {
        "attack": "Brute Force",
        "target": "Caesar Cipher",
        "total_keys_tried": 25,
        "time_ms": round(elapsed * 1000, 4),
        "results": results,
        "conclusion": "Caesar cipher broken instantly - all 25 possible plaintexts shown.",
    }


def vigenere_brute_force(ciphertext: str) -> dict:
    """
    Demonstrate brute force on Vigenere with common key lengths 1-6.
    Tests all single-letter keys (equivalent to Caesar) plus common short keywords.
    Also shows all 26 single-character keys and common dictionary words.
    """
    start = time.time()
    results = []
    
    # Try all single-letter keys (A-Z) — equivalent to Caesar shifts
    for i in range(26):
        key = chr(ord('A') + i)
        decrypted = vigenere_decrypt(ciphertext, key)
        results.append({
            "key": key,
            "key_type": "single-letter",
            "plaintext": decrypted["plaintext"],
        })
    
    # Try common English keywords that might be used as Vigenere keys
    common_keys = [
        "SECRET", "KEY", "PASSWORD", "CIPHER", "CODE", "CRYPTO",
        "HIDDEN", "SECURE", "LOCK", "SAFE", "ALPHA", "BRAVO",
        "DELTA", "OMEGA", "HELLO", "WORLD", "ATTACK", "DEFEND",
        "ENCRYPT", "DECRYPT", "MYSTERY", "SHADOW", "NIGHT",
        "STORM", "FLAME", "SWORD", "SHIELD", "CROWN", "ROYAL",
        "PYTHON", "CYBER", "FORENSIC", "ADMIN", "ROOT", "LOGIN",
        "AB", "ABC", "ABCD", "ABCDEF", "TEST", "PASS", "HACK",
    ]
    
    for key in common_keys:
        decrypted = vigenere_decrypt(ciphertext, key)
        results.append({
            "key": key,
            "key_type": "dictionary",
            "plaintext": decrypted["plaintext"],
        })
    
    elapsed = time.time() - start
    
    return {
        "attack": "Dictionary + Exhaustive Brute Force",
        "target": "Vigenere Cipher",
        "total_keys_tried": len(results),
        "time_ms": round(elapsed * 1000, 4),
        "results": results,
        "conclusion": f"Tried {len(results)} keys: 26 single-letter keys + {len(common_keys)} common keywords. Real attacks use Kasiski examination to find key length first.",
    }


def rail_fence_brute_force(ciphertext: str) -> dict:
    """
    Brute force Rail Fence cipher by trying all possible rail counts (2 to len-1).
    Key space is tiny — at most len(text)-1 possibilities.
    """
    start = time.time()
    results = []
    max_rails = min(len(ciphertext) - 1, 20)  # cap at 20 for reasonable output
    
    for rails in range(2, max_rails + 1):
        try:
            decrypted = rail_fence_decrypt(ciphertext, rails)
            results.append({
                "rails": rails,
                "plaintext": decrypted["plaintext"],
            })
        except Exception:
            pass
    
    elapsed = time.time() - start
    
    return {
        "attack": "Brute Force",
        "target": "Rail Fence Cipher",
        "total_keys_tried": len(results),
        "time_ms": round(elapsed * 1000, 4),
        "results": results,
        "conclusion": f"Rail Fence broken instantly — all {len(results)} possible rail counts tried.",
    }


def atbash_brute_force(ciphertext: str) -> dict:
    """
    'Brute force' Atbash — there's only 1 possible key (it's self-reciprocal).
    Included for completeness and educational comparison.
    """
    start = time.time()
    
    decrypted = atbash_decrypt(ciphertext)
    
    elapsed = time.time() - start
    
    return {
        "attack": "Brute Force (Trivial)",
        "target": "Atbash Cipher",
        "total_keys_tried": 1,
        "time_ms": round(elapsed * 1000, 4),
        "results": [
            {
                "key": "Atbash (A↔Z, B↔Y, ...)",
                "plaintext": decrypted["plaintext"],
            }
        ],
        "conclusion": "Atbash has exactly ONE fixed mapping. No key to guess — apply the reverse and get plaintext instantly.",
    }


# ======================== Vigenere Cipher ========================

def vigenere_encrypt(plaintext: str, key: str = "SECRET") -> dict:
    """
    Vigenere Cipher encryption (polyalphabetic substitution).
    
    Historical: Known as "le chiffre indéchiffrable" (the indecipherable cipher).
    Broken by Charles Babbage and Friedrich Kasiski in the 19th century.
    
    Args:
        plaintext: Text to encrypt
        key: Alphabetic key word
    
    Returns:
        Dictionary with ciphertext and analysis
    """
    start = time.time()
    key = key.upper()
    
    if not key.isalpha():
        raise ValueError("Vigenere key must contain only letters")
    
    result = []
    key_index = 0
    
    for char in plaintext:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            shift = ord(key[key_index % len(key)]) - ord('A')
            shifted = chr((ord(char) - base + shift) % 26 + base)
            result.append(shifted)
            key_index += 1
        else:
            result.append(char)
    
    ciphertext = ''.join(result)
    elapsed = time.time() - start
    
    key_space = 26 ** len(key)
    
    return {
        "algorithm": "Vigenere Cipher",
        "ciphertext": ciphertext,
        "key": key,
        "key_length": len(key),
        "key_space": f"26^{len(key)} = {key_space:,}",
        "security_level": "WEAK - Broken by Kasiski examination",
        "vulnerability": "Repeating key pattern detectable via Kasiski/Friedman analysis.",
        "time_ms": round(elapsed * 1000, 4),
        "historical_note": "Described by Giovan Battista Bellaso (1553), attributed to Blaise de Vigenère.",
    }


def vigenere_decrypt(ciphertext: str, key: str = "SECRET") -> dict:
    """Decrypt Vigenere cipher."""
    start = time.time()
    key = key.upper()
    
    result = []
    key_index = 0
    
    for char in ciphertext:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            shift = ord(key[key_index % len(key)]) - ord('A')
            shifted = chr((ord(char) - base - shift) % 26 + base)
            result.append(shifted)
            key_index += 1
        else:
            result.append(char)
    
    plaintext = ''.join(result)
    elapsed = time.time() - start
    
    return {
        "algorithm": "Vigenere Cipher",
        "plaintext": plaintext,
        "key": key,
        "time_ms": round(elapsed * 1000, 4),
    }


# ======================== Rail Fence Cipher ========================

def rail_fence_encrypt(plaintext: str, rails: int = 3) -> dict:
    """
    Rail Fence Cipher (zigzag transposition cipher).
    
    Rearranges characters in a zigzag pattern across multiple rails.
    Example with 3 rails: "HELLO WORLD" becomes "HOREL LWLOD"
    
    Args:
        plaintext: Text to encrypt
        rails: Number of rails (rows)
    """
    start = time.time()
    
    if rails < 2:
        raise ValueError("Need at least 2 rails")
    if rails >= len(plaintext):
        raise ValueError("Rails must be less than text length")
    
    fence = [[] for _ in range(rails)]
    rail = 0
    direction = 1
    
    for char in plaintext:
        fence[rail].append(char)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction
    
    ciphertext = ''.join(''.join(row) for row in fence)
    elapsed = time.time() - start
    
    return {
        "algorithm": "Rail Fence Cipher",
        "ciphertext": ciphertext,
        "key": f"Rails = {rails}",
        "key_space": len(plaintext) - 1,
        "security_level": "NONE - Trivially broken",
        "vulnerability": "Pattern visible in ciphertext. Brute force trivial.",
        "time_ms": round(elapsed * 1000, 4),
        "type": "Transposition cipher (rearranges characters, doesn't substitute)",
    }


def rail_fence_decrypt(ciphertext: str, rails: int = 3) -> dict:
    """Decrypt Rail Fence cipher by reconstructing the zigzag read-off order."""
    start = time.time()
    
    n = len(ciphertext)
    if rails < 2:
        raise ValueError("Need at least 2 rails")
    
    # Step 1: figure out which rail each position belongs to (same zigzag as encrypt)
    rail_indices = []
    rail = 0
    direction = 1
    for i in range(n):
        rail_indices.append(rail)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction
    
    # Step 2: determine how many chars go on each rail
    rail_lengths = [0] * rails
    for r in rail_indices:
        rail_lengths[r] += 1
    
    # Step 3: split ciphertext into rail segments
    rail_chars = []
    offset = 0
    for length in rail_lengths:
        rail_chars.append(list(ciphertext[offset:offset + length]))
        offset += length
    
    # Step 4: read off in zigzag order
    rail_pointers = [0] * rails
    result = []
    for r in rail_indices:
        result.append(rail_chars[r][rail_pointers[r]])
        rail_pointers[r] += 1
    
    plaintext = ''.join(result)
    elapsed = time.time() - start
    
    return {
        "algorithm": "Rail Fence Cipher",
        "plaintext": plaintext,
        "key": f"Rails = {rails}",
        "time_ms": round(elapsed * 1000, 4),
    }


# ======================== Atbash Cipher ========================

def atbash_encrypt(plaintext: str) -> dict:
    """
    Atbash Cipher (mirror substitution).
    
    A → Z, B → Y, C → X, etc.
    Originally used with the Hebrew alphabet.
    Self-reciprocal: encrypting twice returns the original.
    """
    start = time.time()
    
    result = []
    for char in plaintext:
        if char.isalpha():
            if char.isupper():
                result.append(chr(ord('Z') - (ord(char) - ord('A'))))
            else:
                result.append(chr(ord('z') - (ord(char) - ord('a'))))
        else:
            result.append(char)
    
    ciphertext = ''.join(result)
    elapsed = time.time() - start
    
    return {
        "algorithm": "Atbash Cipher",
        "ciphertext": ciphertext,
        "key": "Fixed (A↔Z, B↔Y, C↔X, ...)",
        "key_space": 1,
        "security_level": "NONE - No key, fixed substitution",
        "vulnerability": "Single fixed mapping. Anyone who knows the cipher can decrypt.",
        "time_ms": round(elapsed * 1000, 4),
        "historical_note": "Hebrew cipher used in the Bible (Book of Jeremiah).",
        "property": "Self-reciprocal: encrypt(encrypt(text)) = text",
    }


def atbash_decrypt(ciphertext: str) -> dict:
    """Atbash is self-reciprocal, so decrypt = encrypt."""
    result = atbash_encrypt(ciphertext)
    return {
        "algorithm": "Atbash Cipher",
        "plaintext": result["ciphertext"],
        "time_ms": result["time_ms"],
    }


# ======================== Frequency Analysis ========================

def frequency_analysis(text: str) -> dict:
    """
    Perform frequency analysis on text.
    
    This is the primary cryptanalysis technique for breaking
    classical substitution ciphers. By comparing letter frequencies
    in ciphertext with known language frequencies (e.g., English),
    analysts can deduce the substitution mapping.
    
    English letter frequencies (approximate):
    E=12.7%, T=9.1%, A=8.2%, O=7.5%, I=7.0%, N=6.7%, S=6.3%, H=6.1%
    """
    # Count letter frequencies
    total_letters = 0
    freq = {}
    
    for char in text.upper():
        if char.isalpha():
            freq[char] = freq.get(char, 0) + 1
            total_letters += 1
    
    # Calculate percentages and sort
    if total_letters == 0:
        return {"error": "No alphabetic characters found"}
    
    freq_pct = {char: round(count / total_letters * 100, 2) 
                for char, count in sorted(freq.items())}
    
    # English expected frequencies
    english_freq = {
        'E': 12.70, 'T': 9.06, 'A': 8.17, 'O': 7.51, 'I': 6.97,
        'N': 6.75, 'S': 6.33, 'H': 6.09, 'R': 5.99, 'D': 4.25,
        'L': 4.03, 'C': 2.78, 'U': 2.76, 'M': 2.41, 'W': 2.36,
        'F': 2.23, 'G': 2.02, 'Y': 1.97, 'P': 1.93, 'B': 1.29,
        'V': 0.98, 'K': 0.77, 'J': 0.15, 'X': 0.15, 'Q': 0.10,
        'Z': 0.07,
    }
    
    # Sort by frequency (highest first)
    sorted_freq = dict(sorted(freq_pct.items(), key=lambda x: x[1], reverse=True))
    
    return {
        "total_characters": len(text),
        "total_letters": total_letters,
        "unique_letters": len(freq),
        "frequency_distribution": sorted_freq,
        "english_expected": english_freq,
        "most_common": list(sorted_freq.keys())[:5],
        "forensic_note": "If most common letters ≈ E,T,A,O,I → likely English monoalphabetic substitution.",
    }


# ======================== Cipher Comparison ========================

CLASSICAL_CIPHERS = {
    "caesar": {
        "name": "Caesar Cipher",
        "type": "Monoalphabetic Substitution",
        "encrypt": caesar_encrypt,
        "decrypt": caesar_decrypt,
        "year": "~50 BC",
        "key_type": "Integer (shift value)",
    },
    "vigenere": {
        "name": "Vigenere Cipher",
        "type": "Polyalphabetic Substitution",
        "encrypt": vigenere_encrypt,
        "decrypt": vigenere_decrypt,
        "year": "1553",
        "key_type": "Alphabetic keyword",
    },
    "rail_fence": {
        "name": "Rail Fence Cipher",
        "type": "Transposition",
        "encrypt": rail_fence_encrypt,
        "decrypt": rail_fence_decrypt,
        "year": "Ancient",
        "key_type": "Integer (number of rails)",
    },
    "atbash": {
        "name": "Atbash Cipher",
        "type": "Fixed Substitution",
        "encrypt": atbash_encrypt,
        "decrypt": atbash_decrypt,
        "year": "~500 BC",
        "key_type": "None (fixed mapping)",
    },
}
