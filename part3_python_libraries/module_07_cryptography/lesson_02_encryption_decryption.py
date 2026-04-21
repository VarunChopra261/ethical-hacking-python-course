"""
============================================================
MODULE 07 — LESSON 02: Encryption & Decryption
============================================================

THEORY:
- Symmetric encryption: Same key encrypts and decrypts (AES)
- Asymmetric encryption: Public key encrypts, private key decrypts (RSA)
- Hybrid: Use asymmetric to exchange symmetric key, then use symmetric

LIBRARIES:
- cryptography: Modern, recommended, well-maintained
- pycryptodome: Wide algorithm support, PyCrypto successor

COMMON MISTAKES HACKERS FIND:
1. Using ECB mode (patterns visible in ciphertext)
2. Hardcoded encryption keys
3. Using encryption without authentication (use AES-GCM!)
4. Weak key generation
5. Reusing IVs/nonces
6. Using deprecated algorithms (DES, RC4, Blowfish)

Install: pip install cryptography pycryptodome
============================================================
"""

import os
import base64

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import hashes, padding, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.fernet import Fernet
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False

try:
    from Crypto.Cipher import AES as PyCryptoAES, DES
    from Crypto.PublicKey import RSA as PyCryptoRSA
    from Crypto.Random import get_random_bytes
    PYCRYPTODOME_AVAILABLE = True
except ImportError:
    PYCRYPTODOME_AVAILABLE = False


# ============================================================
# 1. SYMMETRIC ENCRYPTION (AES)
# ============================================================

def aes_encryption_demo():
    """
    AES (Advanced Encryption Standard) — The industry standard.
    
    KEY CONCEPTS:
    - Key sizes: 128, 192, or 256 bits
    - Block size: 128 bits (16 bytes)
    - Modes: ECB (insecure!), CBC, CTR, GCM (best)
    
    MODES EXPLAINED:
    ┌──────┬───────────────────────────────────────────┐
    │ Mode │ Description                                │
    ├──────┼───────────────────────────────────────────┤
    │ ECB  │ ❌ Each block encrypted independently      │
    │      │    Patterns visible! NEVER use.            │
    ├──────┼───────────────────────────────────────────┤
    │ CBC  │ ⚠️ Each block XORed with previous block    │
    │      │    Needs IV. Vulnerable to padding oracle. │
    ├──────┼───────────────────────────────────────────┤
    │ CTR  │ ✅ Turns block cipher into stream cipher   │
    │      │    Parallelizable. No padding needed.      │
    ├──────┼───────────────────────────────────────────┤
    │ GCM  │ ✅✅ CTR + Authentication tag               │
    │      │    BEST MODE. Detects tampering.           │
    └──────┴───────────────────────────────────────────┘
    """
    if not CRYPTOGRAPHY_AVAILABLE:
        print("=== AES Encryption (cryptography not installed) ===")
        print("Install: pip install cryptography")
        return
    
    print("=== AES Encryption ===\n")
    
    # --- AES-GCM (Recommended!) ---
    print("--- AES-256-GCM (Authenticated Encryption) ---\n")
    
    # Generate a random 256-bit key
    key = os.urandom(32)  # 32 bytes = 256 bits
    nonce = os.urandom(12)  # 12 bytes for GCM nonce
    
    plaintext = b"Confidential: Server password is P@ssw0rd!"
    
    # Encrypt
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
    encryptor = cipher.encryptor()
    
    # Associated data (authenticated but NOT encrypted)
    aad = b"metadata: user_id=42"
    encryptor.authenticate_additional_data(aad)
    
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    tag = encryptor.tag  # Authentication tag
    
    print(f"  Plaintext:  {plaintext.decode()}")
    print(f"  Key:        {key.hex()[:32]}...")
    print(f"  Nonce:      {nonce.hex()}")
    print(f"  Ciphertext: {ciphertext.hex()[:32]}...")
    print(f"  Auth Tag:   {tag.hex()}")
    
    # Decrypt
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
    decryptor = cipher.decryptor()
    decryptor.authenticate_additional_data(aad)
    
    decrypted = decryptor.update(ciphertext) + decryptor.finalize()
    print(f"  Decrypted:  {decrypted.decode()}")
    
    # Tamper detection!
    print(f"\n  --- Tamper Detection ---")
    try:
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0xFF  # Flip one byte
        
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
        decryptor.authenticate_additional_data(aad)
        decryptor.update(bytes(tampered)) + decryptor.finalize()
        print(f"  ❌ Tampered data decrypted (this shouldn't happen!)")
    except Exception as e:
        print(f"  ✅ Tamper detected! Error: {type(e).__name__}")


def fernet_simple_encryption():
    """
    Fernet — High-level, "hard to misuse" encryption.
    
    Fernet is built on AES-128-CBC + HMAC-SHA256.
    It handles key generation, IV, padding, and authentication
    automatically. Use this when you need simple, secure encryption.
    """
    if not CRYPTOGRAPHY_AVAILABLE:
        return
    
    print(f"\n--- Fernet (Simple & Secure) ---\n")
    
    # Generate key
    key = Fernet.generate_key()
    f = Fernet(key)
    
    # Encrypt
    message = b"Secret agent report: Target located at coordinates..."
    token = f.encrypt(message)
    
    print(f"  Key:       {key.decode()[:40]}...")
    print(f"  Plaintext: {message.decode()}")
    print(f"  Encrypted: {token.decode()[:40]}...")
    
    # Decrypt
    decrypted = f.decrypt(token)
    print(f"  Decrypted: {decrypted.decode()}")
    
    # Time-limited encryption (expires after N seconds!)
    import time
    token_ttl = f.encrypt(b"This message self-destructs in 5 seconds")
    
    try:
        # Decrypt within TTL
        msg = f.decrypt(token_ttl, ttl=5)
        print(f"\n  TTL decrypt (within 5s): {msg.decode()}")
    except Exception as e:
        print(f"\n  TTL expired: {e}")


# ============================================================
# 2. ASYMMETRIC ENCRYPTION (RSA)
# ============================================================

def rsa_encryption_demo():
    """
    RSA — Public/Private key encryption.
    
    HOW RSA IS USED:
    1. Generate key pair (public + private)
    2. Share public key with everyone
    3. Anyone can ENCRYPT with public key
    4. Only you can DECRYPT with private key
    
    REAL-WORLD USE:
    - HTTPS/TLS handshake
    - SSH authentication
    - Code signing
    - Email encryption (PGP/GPG)
    - Digital signatures
    """
    if not CRYPTOGRAPHY_AVAILABLE:
        print("\n=== RSA Encryption (showing code) ===")
        return
    
    print(f"\n=== RSA Encryption ===\n")
    
    # Generate RSA key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,  # 2048 minimum, 4096 recommended
    )
    public_key = private_key.public_key()
    
    print(f"  Key size: 2048 bits")
    
    # Encrypt with public key
    plaintext = b"Top secret: The eagle has landed."
    
    ciphertext = public_key.encrypt(
        plaintext,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    print(f"  Plaintext:  {plaintext.decode()}")
    print(f"  Ciphertext: {ciphertext.hex()[:40]}... ({len(ciphertext)} bytes)")
    
    # Decrypt with private key
    decrypted = private_key.decrypt(
        ciphertext,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    print(f"  Decrypted:  {decrypted.decode()}")
    
    # Export keys (PEM format)
    print(f"\n  --- Key Export ---")
    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    print(f"  Private key (first line): {pem_private.decode().split(chr(10))[0]}")
    print(f"  Public key (first line):  {pem_public.decode().split(chr(10))[0]}")


# ============================================================
# 3. PASSWORD-BASED KEY DERIVATION (PBKDF2)
# ============================================================

def password_to_key():
    """
    PBKDF2 — Derive an encryption key from a password.
    
    WHY NOT USE THE PASSWORD DIRECTLY?
    - Passwords are short and predictable
    - Encryption keys need to be exact length (128/256 bits)
    - PBKDF2 strengthens the password with:
      1. Salt (unique per user)
      2. Many iterations (computational cost)
      3. Proper key length output
    """
    if not CRYPTOGRAPHY_AVAILABLE:
        return
    
    print(f"\n=== Password-Based Key Derivation ===\n")
    
    password = b"user_password_123"
    salt = os.urandom(16)  # Unique salt
    
    # Derive a 256-bit key from the password
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 32 bytes = 256 bits
        salt=salt,
        iterations=480000,  # OWASP recommended minimum
    )
    
    key = kdf.derive(password)
    
    print(f"  Password:   {password.decode()}")
    print(f"  Salt:       {salt.hex()}")
    print(f"  Iterations: 480,000")
    print(f"  Derived key: {key.hex()[:32]}...")
    
    # Now use this key for AES encryption
    nonce = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(b"Encrypted with password-derived key!") + encryptor.finalize()
    
    print(f"  Encrypted with derived key: ✅")
    print(f"\n  To decrypt: Need password + salt + iterations")


# ============================================================
# 4. COMMON ENCRYPTION MISTAKES
# ============================================================

def common_encryption_mistakes():
    """
    Common encryption mistakes found during pentests.
    
    These are REAL mistakes that security professionals find!
    """
    print(f"\n=== Common Encryption Mistakes ===\n")
    
    mistakes = [
        {
            'mistake': '1. Using ECB Mode',
            'why_bad': 'Identical plaintext blocks produce identical ciphertext blocks. '
                      'Patterns are clearly visible (the "ECB penguin" problem).',
            'fix': 'Use GCM mode (authenticated encryption).',
        },
        {
            'mistake': '2. Hardcoded Keys',
            'why_bad': 'Anyone with access to source code can decrypt everything. '
                      'Keys found in: git repos, config files, environment vars.',
            'fix': 'Use key management services (AWS KMS, HashiCorp Vault).',
        },
        {
            'mistake': '3. Reusing IVs/Nonces',
            'why_bad': 'In CTR/GCM mode, reusing a nonce with the same key '
                      'completely breaks confidentiality.',
            'fix': 'Generate a random nonce for EVERY encryption operation.',
        },
        {
            'mistake': '4. Encrypt Without Authenticate',
            'why_bad': 'Without authentication, attackers can modify ciphertext '
                      'and the recipient won\'t know it was tampered with.',
            'fix': 'Use AES-GCM (built-in authentication) or encrypt-then-MAC.',
        },
        {
            'mistake': '5. Using MD5/SHA-1 for Passwords',
            'why_bad': 'These hash billions per second. '
                      'An attacker can crack passwords rapidly.',
            'fix': 'Use bcrypt, argon2, or scrypt for password hashing.',
        },
        {
            'mistake': '6. Rolling Your Own Crypto',
            'why_bad': 'Custom encryption algorithms almost always have flaws. '
                      'Even experts get it wrong.',
            'fix': 'Use well-tested libraries (cryptography, libsodium).',
        },
    ]
    
    for m in mistakes:
        print(f"  ❌ {m['mistake']}")
        print(f"     Why bad: {m['why_bad']}")
        print(f"     Fix: {m['fix']}\n")


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 60)
    print("MODULE 07 — LESSON 02: Encryption & Decryption")
    print("=" * 60)
    
    aes_encryption_demo()
    fernet_simple_encryption()
    rsa_encryption_demo()
    password_to_key()
    common_encryption_mistakes()
    
    print("\n" + "=" * 60)
    print("Lesson 02 Complete!")
    print("Key takeaways:")
    print("  - AES-GCM is the recommended symmetric encryption")
    print("  - RSA for key exchange, AES for bulk encryption")
    print("  - Never reuse IVs/nonces")
    print("  - Always use authenticated encryption")
    print("  - Use PBKDF2/scrypt to derive keys from passwords")
    print("=" * 60)


if __name__ == "__main__":
    main()
