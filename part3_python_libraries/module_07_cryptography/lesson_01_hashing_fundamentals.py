"""
============================================================
MODULE 07 — LESSON 01: Hashing Fundamentals
============================================================

THEORY FIRST — Understanding Hashing

WHAT IS HASHING?
- A one-way mathematical function that converts ANY data
  into a fixed-size string of characters (the "hash" or "digest")
- Same input ALWAYS produces the same output
- IMPOSSIBLE to reverse (you can't get the original from the hash)
- Small input change → completely different output ("avalanche effect")

HASHING vs ENCRYPTION:
┌─────────────────┬───────────────────────────┐
│    HASHING       │     ENCRYPTION            │
├─────────────────┼───────────────────────────┤
│ One-way          │ Two-way (encrypt/decrypt) │
│ No key needed    │ Requires a key            │
│ Fixed output size│ Output size varies        │
│ Cannot reverse   │ CAN reverse with key      │
│ Verify integrity │ Protect confidentiality   │
└─────────────────┴───────────────────────────┘

SALTING:
- A random value added to data BEFORE hashing
- Purpose: Makes identical passwords produce DIFFERENT hashes
- Without salt: hash("password") = "5e884898..." (same for everyone)
- With salt:    hash("password" + "x7f2k") = "a1b2c3..." (unique!)

WHY SALTING MATTERS:
Without salt, attackers use "rainbow tables" — precomputed hash 
databases. With unique salt per user, rainbow tables are useless.

LIBRARIES COVERED:
- hashlib: Python built-in hashing (MD5, SHA family)
- bcrypt: Password-specific hashing (slow by design)
- passlib: Multi-algorithm password hashing framework

Install: pip install bcrypt passlib
============================================================
"""

import hashlib
import hmac
import os
import time
import secrets
import string

try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False

try:
    from passlib.hash import (
        pbkdf2_sha256, bcrypt as passlib_bcrypt, 
        argon2, sha256_crypt
    )
    PASSLIB_AVAILABLE = True
except ImportError:
    PASSLIB_AVAILABLE = False


# ============================================================
# 1. HASHLIB — Python's Built-in Hashing
# ============================================================

def hashlib_fundamentals():
    """
    hashlib provides access to secure hash algorithms.
    
    AVAILABLE ALGORITHMS:
    - MD5:     128-bit — ❌ BROKEN (collisions found)
    - SHA-1:   160-bit — ❌ BROKEN (collisions found)
    - SHA-256: 256-bit — ✅ SECURE (current standard)
    - SHA-384: 384-bit — ✅ SECURE
    - SHA-512: 512-bit — ✅ SECURE
    - SHA-3:   Variable — ✅ SECURE (latest standard)
    - BLAKE2:  Variable — ✅ SECURE (very fast)
    """
    print("=== hashlib Fundamentals ===\n")
    
    data = "Hello, Security World!"
    data_bytes = data.encode('utf-8')
    
    # --- All hash algorithms ---
    algorithms = {
        'MD5 (BROKEN)':    hashlib.md5(data_bytes).hexdigest(),
        'SHA-1 (BROKEN)':  hashlib.sha1(data_bytes).hexdigest(),
        'SHA-256':         hashlib.sha256(data_bytes).hexdigest(),
        'SHA-512':         hashlib.sha512(data_bytes).hexdigest(),
        'SHA-3-256':       hashlib.sha3_256(data_bytes).hexdigest(),
        'BLAKE2b':         hashlib.blake2b(data_bytes).hexdigest(),
        'BLAKE2s':         hashlib.blake2s(data_bytes).hexdigest(),
    }
    
    print(f"  Input: '{data}'\n")
    for algo, digest in algorithms.items():
        print(f"  {algo:<18}: {digest[:48]}{'...' if len(digest) > 48 else ''}")
    
    # --- Avalanche Effect ---
    print(f"\n--- Avalanche Effect ---")
    print("  (Tiny change in input → completely different hash)\n")
    
    msg1 = "password"
    msg2 = "Password"  # Only capital P
    msg3 = "password1" # Added '1'
    
    h1 = hashlib.sha256(msg1.encode()).hexdigest()
    h2 = hashlib.sha256(msg2.encode()).hexdigest()
    h3 = hashlib.sha256(msg3.encode()).hexdigest()
    
    print(f"  '{msg1}' → {h1[:40]}...")
    print(f"  '{msg2}' → {h2[:40]}...")
    print(f"  '{msg3}' → {h3[:40]}...")
    
    # Count differing characters
    diff = sum(1 for a, b in zip(h1, h2) if a != b)
    print(f"\n  Characters different between '{msg1}' and '{msg2}': "
          f"{diff}/{len(h1)} ({diff/len(h1)*100:.1f}%)")
    
    # --- File Hashing (Integrity Verification) ---
    print(f"\n--- File Integrity Hashing ---")
    print("""
    def hash_file(filepath, algorithm='sha256'):
        '''Hash a file in chunks (handles large files).'''
        h = hashlib.new(algorithm)
        
        with open(filepath, 'rb') as f:
            while True:
                chunk = f.read(8192)  # Read 8KB at a time
                if not chunk:
                    break
                h.update(chunk)
        
        return h.hexdigest()
    
    # Usage:
    # original_hash = hash_file("important_file.exe")
    # ...transfer file...
    # received_hash = hash_file("received_file.exe")
    # if original_hash == received_hash:
    #     print("File integrity verified!")
    """)


def hmac_authentication():
    """
    HMAC — Hash-based Message Authentication Code.
    
    WHAT IS HMAC?
    - A hash combined with a secret key
    - Proves both integrity AND authenticity
    - Used in: API authentication, JWT tokens, webhooks
    
    Regular hash: Anyone can compute it
    HMAC: Only someone with the secret key can compute it
    """
    print("\n=== HMAC (Hash-based MAC) ===\n")
    
    secret_key = b"my_secret_api_key_12345"
    message = b"user=admin&action=delete&id=42"
    
    # Create HMAC
    mac = hmac.new(secret_key, message, hashlib.sha256)
    signature = mac.hexdigest()
    
    print(f"  Message: {message.decode()}")
    print(f"  HMAC:    {signature}")
    
    # Verify HMAC
    received_signature = signature
    expected = hmac.new(secret_key, message, hashlib.sha256).hexdigest()
    
    # ✅ Use hmac.compare_digest (timing-attack safe!)
    is_valid = hmac.compare_digest(received_signature, expected)
    print(f"  Valid:   {is_valid}")
    
    # Tampered message
    tampered = b"user=admin&action=delete&id=1"
    tampered_mac = hmac.new(secret_key, tampered, hashlib.sha256).hexdigest()
    is_valid = hmac.compare_digest(tampered_mac, signature)
    print(f"  Tampered valid: {is_valid} (correctly rejected!)")


# ============================================================
# 2. BCRYPT — Password Hashing Done Right
# ============================================================

def bcrypt_password_hashing():
    """
    bcrypt: The gold standard for password hashing.
    
    WHY BCRYPT?
    - Intentionally SLOW (prevents brute force)
    - Built-in salt (no need to manage separately)
    - Configurable cost factor (scales with hardware)
    - Battle-tested (decades of use)
    
    COST FACTOR (work factor):
    - Each increment DOUBLES the computation time
    - Default: 12 (~250ms per hash)
    - 10: ~60ms  | 12: ~250ms | 14: ~1s | 16: ~4s
    
    COMPARISON:
    - SHA-256: Can hash BILLIONS per second (too fast!)
    - bcrypt:  Can hash ~4 per second (perfect for passwords!)
    """
    if not BCRYPT_AVAILABLE:
        print("\n=== bcrypt (not installed) ===")
        print("Install: pip install bcrypt")
        print("""
    import bcrypt
    
    # Hash a password
    password = b"MySecurePassword123!"
    salt = bcrypt.gensalt(rounds=12)  # 12 = cost factor
    hashed = bcrypt.hashpw(password, salt)
    print(f"Hash: {hashed}")
    
    # Verify a password
    is_correct = bcrypt.checkpw(password, hashed)
    print(f"Correct: {is_correct}")  # True
    
    wrong = b"WrongPassword"
    is_correct = bcrypt.checkpw(wrong, hashed)
    print(f"Wrong: {is_correct}")  # False
        """)
        return
    
    print("\n=== bcrypt Password Hashing ===\n")
    
    password = b"MySecurePassword123!"
    
    # Hash with default cost (12)
    start = time.time()
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password, salt)
    hash_time = time.time() - start
    
    print(f"  Password: {password.decode()}")
    print(f"  Salt:     {salt.decode()}")
    print(f"  Hash:     {hashed.decode()}")
    print(f"  Time:     {hash_time*1000:.0f}ms")
    
    # Anatomy of a bcrypt hash
    print(f"\n  Hash anatomy:")
    print(f"    $2b$12$salt_22_characters_longpassword_hash_31_chars_long")
    print(f"    │  │  │                      └── Hash (31 chars)")
    print(f"    │  │  └── Salt (22 chars)")
    print(f"    │  └── Cost factor (12)")
    print(f"    └── Algorithm ($2b$ = bcrypt)")
    
    # Verify correct password
    print(f"\n  Verification:")
    is_correct = bcrypt.checkpw(password, hashed)
    print(f"    Correct password: {is_correct}")
    
    wrong = b"WrongPassword"
    is_correct = bcrypt.checkpw(wrong, hashed)
    print(f"    Wrong password:   {is_correct}")
    
    # Cost factor comparison
    print(f"\n  Cost factor comparison:")
    for cost in [10, 12, 14]:
        start = time.time()
        bcrypt.hashpw(b"test", bcrypt.gensalt(rounds=cost))
        elapsed = time.time() - start
        print(f"    Cost {cost}: {elapsed*1000:.0f}ms per hash")


# ============================================================
# 3. PASSWORD STRENGTH AUDITING
# ============================================================

def password_strength_checker(password: str) -> dict:
    """
    Analyze password strength for auditing purposes.
    
    USE CASE: Security auditors evaluate if an organization's
    password policy is enforced correctly.
    
    Returns a dict with score, issues, and recommendations.
    """
    result = {
        'password_length': len(password),
        'score': 0,
        'max_score': 100,
        'issues': [],
        'strength': 'VERY WEAK'
    }
    
    # Length check
    if len(password) >= 8:
        result['score'] += 20
    if len(password) >= 12:
        result['score'] += 10
    if len(password) >= 16:
        result['score'] += 10
    if len(password) < 8:
        result['issues'].append("Too short (minimum 8 characters)")
    
    # Character diversity
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password))
    
    if has_lower: result['score'] += 10
    if has_upper: result['score'] += 10
    if has_digit: result['score'] += 10
    if has_special: result['score'] += 15
    
    if not has_upper: result['issues'].append("No uppercase letters")
    if not has_digit: result['issues'].append("No numbers")
    if not has_special: result['issues'].append("No special characters")
    
    # Common password check
    import re
    common_passwords = [
        'password', '123456', 'qwerty', 'admin', 'letmein',
        'welcome', 'monkey', 'dragon', 'master', 'login',
        'abc123', 'password1', '12345678', 'iloveyou',
    ]
    
    if password.lower() in common_passwords:
        result['score'] = max(0, result['score'] - 50)
        result['issues'].append("Common password (in top lists)")
    
    # Pattern detection
    if re.search(r'(.)\1{2,}', password):
        result['score'] -= 10
        result['issues'].append("Repeated characters detected")
    
    if re.search(r'(012|123|234|345|456|567|678|789|890)', password):
        result['score'] -= 10
        result['issues'].append("Sequential numbers detected")
    
    if re.search(r'(abc|bcd|cde|def|efg|xyz)', password.lower()):
        result['score'] -= 10
        result['issues'].append("Sequential letters detected")
    
    # Entropy estimate (bonus)
    charset_size = 0
    if has_lower: charset_size += 26
    if has_upper: charset_size += 26
    if has_digit: charset_size += 10
    if has_special: charset_size += 32
    
    if charset_size > 0:
        import math
        entropy = len(password) * math.log2(charset_size)
        result['entropy_bits'] = round(entropy, 1)
        if entropy > 60: result['score'] += 15
    
    # Final strength rating
    score = max(0, min(100, result['score']))
    result['score'] = score
    
    if score >= 80: result['strength'] = 'STRONG'
    elif score >= 60: result['strength'] = 'GOOD'
    elif score >= 40: result['strength'] = 'MODERATE'
    elif score >= 20: result['strength'] = 'WEAK'
    else: result['strength'] = 'VERY WEAK'
    
    return result


def password_audit_demo():
    """Demonstrate password strength auditing."""
    import re
    
    print("\n=== Password Strength Auditor ===\n")
    
    test_passwords = [
        "password",
        "Password1",
        "P@ssw0rd!",
        "MyD0g$Name1sMax!",
        "correct-horse-battery-staple",
        "Tr0ub4dor&3",
        "x7#kL9$mP2@qR5",
    ]
    
    print(f"  {'Password':<32} {'Score':<8} {'Strength':<12} {'Issues'}")
    print(f"  {'-'*32} {'-'*8} {'-'*12} {'-'*30}")
    
    for pwd in test_passwords:
        result = password_strength_checker(pwd)
        issues = '; '.join(result['issues'][:2]) if result['issues'] else 'None'
        display_pwd = pwd[:28] + '...' if len(pwd) > 28 else pwd
        print(f"  {display_pwd:<32} {result['score']:<8} "
              f"{result['strength']:<12} {issues}")


# ============================================================
# 4. HASH CRACKING (EDUCATIONAL)
# ============================================================

def educational_hash_cracking():
    """
    Understanding how password cracking works.
    
    ⚠️ THIS IS FOR EDUCATIONAL PURPOSES ONLY.
    Understanding cracking helps you understand WHY
    strong passwords and proper hashing matter.
    
    CRACKING METHODS:
    1. Dictionary Attack: Try common passwords
    2. Brute Force: Try all combinations
    3. Rainbow Tables: Precomputed hash lookup
    4. Rule-based: Apply mutations to dictionary words
    
    DEFENSE:
    - Use bcrypt/argon2 (slow hashing)
    - Use unique salts per password
    - Enforce strong password policies
    - Use MFA (even if password is cracked)
    """
    print("\n=== Hash Cracking (Educational Demo) ===\n")
    print("  ⚠️ For understanding defense, not for attack!\n")
    
    # Create some "found" hashes (simulating a leaked database)
    passwords = ["admin", "password", "letmein", "123456", "dragon"]
    target_hashes = {}
    for pwd in passwords:
        h = hashlib.sha256(pwd.encode()).hexdigest()
        target_hashes[h] = None  # Unknown password
    
    # Simple dictionary (real tools use millions of words)
    dictionary = [
        "admin", "password", "123456", "qwerty", "letmein",
        "welcome", "monkey", "dragon", "master", "login",
        "test", "root", "administrator", "user",
    ]
    
    print("  Target hashes (SHA-256):")
    for h in list(target_hashes.keys())[:3]:
        print(f"    {h[:40]}...")
    
    print(f"\n  Dictionary size: {len(dictionary)} words")
    
    # Dictionary attack
    start = time.time()
    cracked = 0
    
    for word in dictionary:
        word_hash = hashlib.sha256(word.encode()).hexdigest()
        if word_hash in target_hashes:
            target_hashes[word_hash] = word
            cracked += 1
    
    elapsed = time.time() - start
    
    print(f"\n  Results:")
    print(f"    Cracked: {cracked}/{len(target_hashes)}")
    print(f"    Time:    {elapsed*1000:.1f}ms")
    print(f"    Rate:    {len(dictionary)/elapsed:.0f} hashes/second")
    
    print("\n  Cracked passwords:")
    for h, pwd in target_hashes.items():
        status = pwd if pwd else "(not cracked)"
        print(f"    {h[:30]}... → {status}")
    
    # Show why bcrypt is better
    print(f"\n  --- Why bcrypt wins ---")
    print(f"  SHA-256: ~1 billion hashes/sec on GPU")
    print(f"  bcrypt:  ~10,000 hashes/sec on GPU")
    print(f"  Time to crack 'password' (8 chars):")
    print(f"    SHA-256: < 1 second")
    print(f"    bcrypt:  ~years")


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 60)
    print("MODULE 07 — LESSON 01: Hashing Fundamentals")
    print("=" * 60)
    
    hashlib_fundamentals()
    hmac_authentication()
    bcrypt_password_hashing()
    password_audit_demo()
    educational_hash_cracking()
    
    print("\n" + "=" * 60)
    print("Lesson 01 Complete!")
    print("Key takeaways:")
    print("  - NEVER use MD5/SHA-1 for security")
    print("  - Use bcrypt/argon2 for passwords (slow by design!)")
    print("  - Always salt passwords (per-user unique salt)")
    print("  - Understanding cracking helps build better defenses")
    print("  - HMAC provides integrity + authentication")
    print("=" * 60)


if __name__ == "__main__":
    main()
