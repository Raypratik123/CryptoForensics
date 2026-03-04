"""
Password Strength Analysis Module
====================================
Comprehensive password strength analyzer for cybersecurity assessment:
- Entropy calculation (Shannon entropy)
- Pattern detection (dictionary words, sequences, repeats)
- NIST SP 800-63B compliance checking
- Time-to-crack estimation
- Strength scoring and recommendations

Author: Pratik Ray (https://github.com/Raypratik123)
Reference: NIST SP 800-63B (Digital Identity Guidelines)
"""

import re
import math
import string
import time


# Common weak passwords (top 50)
COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "monkey", "1234567",
    "letmein", "trustno1", "dragon", "baseball", "iloveyou", "master", "sunshine",
    "ashley", "bailey", "passw0rd", "shadow", "123123", "654321", "superman",
    "qazwsx", "michael", "football", "password1", "password123", "batman",
    "login", "admin", "welcome", "hello", "charlie", "donald", "123456789",
    "1234567890", "000000", "111111", "1q2w3e4r", "qwerty123", "administrator",
    "letmein1", "p@ssw0rd", "p@ssword", "changeme", "test", "root", "guest",
    "access", "secret", "default",
}

# Common keyboard patterns
KEYBOARD_PATTERNS = [
    "qwerty", "qwertz", "azerty", "asdf", "zxcv", "wasd",
    "1234", "2345", "3456", "4567", "5678", "6789", "7890",
    "abcd", "bcde", "cdef", "defg",
]

# Common substitutions
LEET_MAP = {'@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i', '0': 'o', '$': 's', '5': 's', '7': 't'}


def analyze_password(password: str) -> dict:
    """
    Comprehensive password strength analysis.
    
    Evaluates:
    1. Length adequacy
    2. Character class diversity
    3. Shannon entropy
    4. Pattern detection
    5. Common password check
    6. NIST compliance
    7. Time-to-crack estimation
    
    Args:
        password: Password to analyze
    
    Returns:
        Comprehensive analysis dictionary
    """
    start = time.time()
    
    if not password:
        return {"error": "Empty password", "score": 0, "strength": "NONE"}
    
    length = len(password)
    
    # Character class analysis
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'[0-9]', password))
    has_special = bool(re.search(r'[^a-zA-Z0-9]', password))
    
    char_classes = sum([has_lower, has_upper, has_digit, has_special])
    
    # Calculate charset size
    charset_size = 0
    if has_lower: charset_size += 26
    if has_upper: charset_size += 26
    if has_digit: charset_size += 10
    if has_special: charset_size += 33
    
    # Shannon entropy
    entropy = calculate_entropy(password)
    
    # Bit strength (based on charset and length)
    bit_strength = math.log2(charset_size ** length) if charset_size > 0 else 0
    
    # Pattern checks
    patterns_found = detect_patterns(password)
    
    # Common password check
    is_common = password.lower() in COMMON_PASSWORDS
    
    # Leet-speak deobfuscation check
    deobfuscated = deobfuscate_leet(password)
    is_leet_common = deobfuscated.lower() in COMMON_PASSWORDS
    
    # NIST SP 800-63B checks
    nist_checks = check_nist_compliance(password)
    
    # Time to crack estimation
    crack_times = estimate_crack_time(charset_size, length)
    
    # Calculate overall score (0-100)
    score = calculate_score(length, char_classes, entropy, bit_strength,
                           is_common, is_leet_common, patterns_found)
    
    # Determine strength label
    if score >= 90: strength = "EXCELLENT"
    elif score >= 75: strength = "STRONG"
    elif score >= 60: strength = "GOOD"
    elif score >= 40: strength = "MODERATE"
    elif score >= 20: strength = "WEAK"
    else: strength = "VERY WEAK"
    
    # Generate recommendations
    recommendations = generate_recommendations(
        length, char_classes, has_lower, has_upper, has_digit, has_special,
        is_common, patterns_found, score
    )
    
    elapsed = time.time() - start
    
    return {
        "password_length": length,
        "score": score,
        "strength": strength,
        "entropy_bits": round(bit_strength, 2),
        "shannon_entropy": round(entropy, 4),
        "character_analysis": {
            "has_lowercase": has_lower,
            "has_uppercase": has_upper,
            "has_digits": has_digit,
            "has_special": has_special,
            "char_classes_used": char_classes,
            "charset_size": charset_size,
        },
        "vulnerability_checks": {
            "is_common_password": is_common,
            "is_leet_variant": is_leet_common,
            "patterns_found": patterns_found,
        },
        "nist_compliance": nist_checks,
        "crack_time_estimates": crack_times,
        "recommendations": recommendations,
        "analysis_time_ms": round(elapsed * 1000, 2),
    }


def calculate_entropy(password: str) -> float:
    """
    Calculate Shannon entropy of a password.
    
    Shannon entropy measures the randomness/unpredictability of data.
    Higher entropy = more random = harder to guess.
    
    Formula: H = -Σ p(x) * log2(p(x))
    """
    if not password:
        return 0.0
    
    freq = {}
    for char in password:
        freq[char] = freq.get(char, 0) + 1
    
    length = len(password)
    entropy = 0.0
    
    for count in freq.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)
    
    return entropy


def detect_patterns(password: str) -> list:
    """Detect common patterns that weaken passwords."""
    patterns = []
    lower = password.lower()
    
    # Keyboard patterns
    for pattern in KEYBOARD_PATTERNS:
        if pattern in lower:
            patterns.append(f"Keyboard pattern: '{pattern}'")
    
    # Repeated characters (3+)
    if re.search(r'(.)\1{2,}', password):
        patterns.append("Repeated characters (3+ same char)")
    
    # Sequential numbers
    for i in range(len(password) - 2):
        if password[i:i+3].isdigit():
            a, b, c = int(password[i]), int(password[i+1]), int(password[i+2])
            if b - a == 1 and c - b == 1:
                patterns.append(f"Sequential numbers: '{password[i:i+3]}'")
                break
    
    # Sequential letters
    for i in range(len(password) - 2):
        if password[i:i+3].isalpha():
            a, b, c = ord(lower[i]), ord(lower[i+1]), ord(lower[i+2])
            if b - a == 1 and c - b == 1:
                patterns.append(f"Sequential letters: '{password[i:i+3]}'")
                break
    
    # Date patterns
    if re.search(r'(19|20)\d{2}', password):
        patterns.append("Contains year pattern (19xx/20xx)")
    
    # All same character class
    if password.isdigit():
        patterns.append("Only digits - very limited charset")
    elif password.isalpha():
        patterns.append("Only letters - no digits or special characters")
    
    return patterns


def deobfuscate_leet(password: str) -> str:
    """Convert leet-speak back to regular text."""
    result = list(password.lower())
    for i, char in enumerate(result):
        if char in LEET_MAP:
            result[i] = LEET_MAP[char]
    return ''.join(result)


def check_nist_compliance(password: str) -> dict:
    """
    Check password against NIST SP 800-63B guidelines.
    
    NIST 2023 recommendations:
    - Minimum 8 characters (requirement)
    - Recommend 15+ characters
    - Check against known breached passwords
    - No composition rules (no forced special chars)
    - No periodic password rotation requirement
    """
    checks = {
        "min_length_8": len(password) >= 8,
        "recommended_length_15": len(password) >= 15,
        "not_common_password": password.lower() not in COMMON_PASSWORDS,
        "not_all_same_char": len(set(password)) > 1,
        "max_length_64": len(password) <= 64,
    }
    
    compliant = all([
        checks["min_length_8"],
        checks["not_common_password"],
        checks["not_all_same_char"],
    ])
    
    checks["nist_compliant"] = compliant
    checks["guideline"] = "NIST SP 800-63B (Digital Identity Guidelines)"
    
    return checks


def estimate_crack_time(charset_size: int, length: int) -> dict:
    """
    Estimate time to crack password via brute force.
    
    Based on different attack speeds:
    - Online attack: ~1,000 attempts/sec (rate-limited)
    - Offline (CPU): ~10 billion attempts/sec (hashcat on CPU)
    - Offline (GPU): ~100 billion attempts/sec (hashcat on GPU cluster)
    - Offline (ASIC): ~1 trillion attempts/sec (theoretical)
    """
    if charset_size == 0 or length == 0:
        return {"error": "Cannot estimate"}
    
    total_combinations = charset_size ** length
    
    speeds = {
        "online_attack_1k/s": 1_000,
        "offline_cpu_10B/s": 10_000_000_000,
        "offline_gpu_100B/s": 100_000_000_000,
        "offline_asic_1T/s": 1_000_000_000_000,
    }
    
    estimates = {"total_combinations": f"{total_combinations:.2e}"}
    
    for name, speed in speeds.items():
        seconds = total_combinations / speed / 2  # Average case (half keyspace)
        estimates[name] = format_time(seconds)
    
    return estimates


def format_time(seconds: float) -> str:
    """Format seconds into human-readable time."""
    if seconds < 0.001:
        return "Instant"
    elif seconds < 1:
        return f"{seconds*1000:.1f} milliseconds"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    elif seconds < 3600:
        return f"{seconds/60:.1f} minutes"
    elif seconds < 86400:
        return f"{seconds/3600:.1f} hours"
    elif seconds < 31536000:
        return f"{seconds/86400:.1f} days"
    elif seconds < 31536000 * 1000:
        return f"{seconds/31536000:.1f} years"
    elif seconds < 31536000 * 1e6:
        return f"{seconds/31536000:.2e} years (thousands)"
    elif seconds < 31536000 * 1e9:
        return f"{seconds/31536000:.2e} years (millions)"
    else:
        return f"{seconds/31536000:.2e} years (billions+)"


def calculate_score(length, char_classes, entropy, bit_strength,
                    is_common, is_leet_common, patterns):
    """Calculate overall password strength score (0-100)."""
    score = 0
    
    # Length scoring (max 30 points)
    if length >= 20: score += 30
    elif length >= 16: score += 25
    elif length >= 12: score += 20
    elif length >= 10: score += 15
    elif length >= 8: score += 10
    elif length >= 6: score += 5
    
    # Character diversity (max 25 points)
    score += char_classes * 6.25
    
    # Entropy (max 25 points)
    score += min(25, entropy * 6)
    
    # Bit strength bonus (max 20 points)
    if bit_strength >= 80: score += 20
    elif bit_strength >= 60: score += 15
    elif bit_strength >= 40: score += 10
    elif bit_strength >= 28: score += 5
    
    # Penalties
    if is_common: score -= 50
    if is_leet_common: score -= 30
    score -= len(patterns) * 8
    
    return max(0, min(100, round(score)))


def generate_recommendations(length, char_classes, has_lower, has_upper,
                             has_digit, has_special, is_common, patterns, score):
    """Generate actionable password improvement recommendations."""
    recs = []
    
    if is_common:
        recs.append("CRITICAL: This is a commonly used password. Change immediately!")
    
    if length < 12:
        recs.append(f"Increase length to at least 12 characters (currently {length}).")
    elif length < 16:
        recs.append(f"Consider increasing length to 16+ characters for stronger security.")
    
    if not has_upper:
        recs.append("Add uppercase letters (A-Z).")
    if not has_lower:
        recs.append("Add lowercase letters (a-z).")
    if not has_digit:
        recs.append("Add numbers (0-9).")
    if not has_special:
        recs.append("Add special characters (!@#$%^&*).")
    
    if patterns:
        recs.append("Avoid keyboard patterns, sequential characters, and repeated characters.")
    
    if score >= 75:
        recs.append("Good password! Consider using a password manager for unique passwords per site.")
    
    if not recs:
        recs.append("Excellent password strength!")
    
    return recs
