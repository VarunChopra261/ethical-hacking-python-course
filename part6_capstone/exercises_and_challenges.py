# ============================================================
# PART 3 & 6 — COMPREHENSIVE EXERCISES
# ============================================================
# Practice exercises covering all library modules and capstone work.

"""
⚠️ IMPORTANT: Complete exercises ONLY on systems you own or have
   explicit written permission to test. Use local lab environments!

Recommended Lab Setup:
- Docker: run DVWA, Juice Shop, or WebGoat locally
- VirtualBox: set up Metasploitable2 or HackTheBox VMs
- Always use isolated networks
"""


# ============================================================
# MODULE 05 EXERCISES — Networking & Scanning
# ============================================================

EXERCISES_MODULE_05 = """
MODULE 05 EXERCISES — Networking & Scanning
============================================

EXERCISE 1: Custom Port Scanner Enhancement
--------------------------------------------
Modify the multi-threaded port scanner to:
a) Accept command-line arguments (target, ports, threads)
b) Add UDP scanning capability  
c) Save results to a JSON file with timestamps
d) Add a "stealth" mode that adds random delays between probes

Hint: Use argparse for CLI, socket.SOCK_DGRAM for UDP


EXERCISE 2: Network Mapper
---------------------------
Build a tool that:
a) Discovers all hosts on your local /24 network
b) For each alive host, scan the top 20 common ports
c) Grab banners from open ports
d) Display results in a table format

Hint: Use netifaces to find your network, then scan it


EXERCISE 3: DNS Enumeration Tool
---------------------------------
Create a subdomain enumerator that:
a) Reads a wordlist file (one word per line)
b) Resolves each subdomain asynchronously
c) Reports found subdomains with their IP addresses
d) Detects wildcard DNS (*.domain.com resolving to same IP)

Hint: Use asyncio with a semaphore for rate limiting


EXERCISE 4: Service Version Detector
-------------------------------------
Build a tool that:
a) Connects to a port and identifies the service
b) Extracts version information from banners
c) Compares versions against a "known vulnerable" database
d) Generates a risk report

Hint: Use regex patterns to extract version numbers
"""


# ============================================================
# MODULE 06 EXERCISES — Web Security
# ============================================================

EXERCISES_MODULE_06 = """
MODULE 06 EXERCISES — Web Security
===================================

EXERCISE 5: Security Header Auditor
-------------------------------------
Build a CLI tool that:
a) Takes a URL as input
b) Checks all important security headers
c) Grades the site (A-F) based on header completeness
d) Provides specific recommendations for each missing header
e) Supports checking multiple URLs from a file

Hint: Define a scoring system (each header worth points)


EXERCISE 6: Web Crawler for Security
--------------------------------------
Build a simple web crawler that:
a) Starts from a given URL
b) Follows all internal links (same domain only)
c) Collects all forms found on each page
d) Identifies all input parameters
e) Detects pages served over HTTP (not HTTPS)
f) Saves a "sitemap" of discovered URLs

Hint: Use BFS with a visited set, BeautifulSoup for parsing


EXERCISE 7: Login Brute Force Detector
---------------------------------------
Build a tool that:
a) Sends multiple login attempts to a target
b) Detects if rate limiting is in place
c) Detects if account lockout occurs
d) Reports the security posture of the login form

⚠️ Only test on YOUR applications (DVWA, etc.)!

Hint: Track response codes, times, and error messages
"""


# ============================================================
# MODULE 07 EXERCISES — Cryptography
# ============================================================

EXERCISES_MODULE_07 = """
MODULE 07 EXERCISES — Cryptography
===================================

EXERCISE 8: File Encryption Tool
---------------------------------
Build a tool that:
a) Encrypts files using AES-256-GCM 
b) Derives the key from a user password (PBKDF2)
c) Stores salt and nonce alongside the ciphertext
d) Can decrypt files with the correct password
e) Handles large files using chunked reading

Hint: Save format: [salt][nonce][ciphertext][tag]


EXERCISE 9: Password Audit Tool
---------------------------------
Build a tool that:
a) Reads a list of password hashes (SHA-256)
b) Attempts to crack them using a dictionary
c) Reports cracking success rate
d) Estimates time for brute force attack
e) Recommends if passwords need to be reset

Hint: Use hashlib for hashing, track timing stats


EXERCISE 10: Hash Verification System
---------------------------------------
Build a file integrity checker that:
a) Creates a database of file hashes for a directory
b) Later verifies if any files have been modified
c) Reports added, deleted, and modified files
d) Uses SHA-256 for hashing

Hint: Store hash database as JSON, compare on subsequent runs
"""


# ============================================================
# MODULE 08-09 EXERCISES — System & Exploit Dev
# ============================================================

EXERCISES_MODULE_08_09 = """
MODULES 08-09 EXERCISES — System & Exploit Dev
================================================

EXERCISE 11: System Monitor Dashboard
---------------------------------------
Build a real-time system monitor that:
a) Displays CPU, memory, disk usage
b) Lists top 10 processes by CPU/memory
c) Shows active network connections
d) Alerts on high resource usage (>90%)
e) Updates every 5 seconds

Hint: Use psutil with a simple text-based dashboard


EXERCISE 12: Network Connection Analyzer
-----------------------------------------
Build a tool that:
a) Logs all new network connections
b) Resolves remote IPs to hostnames
c) Flags connections to known malicious IP ranges
d) Creates a timeline of network activity
e) Saves log to a file

Hint: Use psutil.net_connections() with periodic polling


EXERCISE 13: Binary Analysis Practice
---------------------------------------
Using pure Python (no pwntools needed):
a) Write a function that converts between little/big endian
b) Create a "pattern generator" (like cyclic from pwntools)
c) Write a hex dump function that displays bytes like Wireshark
d) Parse an ELF header from a binary file

Hint: Use struct module for packing/unpacking
"""


# ============================================================
# CAPSTONE EXERCISES
# ============================================================

EXERCISES_CAPSTONE = """
CAPSTONE EXERCISES
==================

CAPSTONE CHALLENGE 1: Full Network Audit
-----------------------------------------
Using the NetworkAuditor from capstone_01:
a) Scan your local network (192.168.x.0/24)
b) Identify all open ports and services
c) Generate a professional report
d) Identify at least 3 findings to remediate
e) Present findings as if to a client

CAPSTONE CHALLENGE 2: Web App Penetration Test
-----------------------------------------------
Using the WebSecurityTester from capstone_02:
a) Set up DVWA in Docker (docker run -p 8080:80 vulnerables/web-dvwa)
b) Run the web tester against it
c) Manually verify at least 2 findings
d) Write a professional report with:
   - Executive summary
   - Detailed findings
   - Remediation recommendations

CAPSTONE CHALLENGE 3: Build Your Own Tool
------------------------------------------
Create a BRAND NEW security tool of your choice:

Ideas:
- Subdomain takeover detector
- SSL/TLS configuration analyzer 
- API security tester
- Wi-Fi security auditor
- Log analysis/anomaly detection tool
- Configuration compliance checker

Requirements:
- CLI interface (argparse)
- At least 3 check categories
- Professional logging
- JSON & text report output
- Error handling
- Documentation (README, docstrings)


FINAL PROJECT: Integrated Security Platform
--------------------------------------------
Combine all tools into a unified platform:
a) Menu-driven interface
b) Option to run network scan, web test, or both
c) Combined report from all modules
d) Configuration file for common settings
e) Plugin architecture for adding new checks

This is your portfolio piece. Make it GREAT!
"""


# ============================================================
# EXERCISE SOLUTIONS (Abbreviated)
# ============================================================

def exercise_8_file_encryptor():
    """
    SOLUTION — Exercise 8: File Encryption Tool
    
    This shows the core logic. Students should add:
    - CLI interface, error handling, file validation
    """
    print("=== Exercise 8 Solution: File Encryptor ===\n")
    print("""
    import os
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    
    def encrypt_file(filepath, password):
        # Generate random salt and nonce
        salt = os.urandom(16)
        nonce = os.urandom(12)
        
        # Derive key from password
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,      # AES-256
            salt=salt,
            iterations=480000,
        )
        key = kdf.derive(password.encode('utf-8'))
        
        # Read file
        with open(filepath, 'rb') as f:
            plaintext = f.read()
        
        # Encrypt with AES-GCM
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        tag = encryptor.tag
        
        # Save: salt + nonce + tag + ciphertext
        output_path = filepath + '.encrypted'
        with open(output_path, 'wb') as f:
            f.write(salt)       # 16 bytes
            f.write(nonce)      # 12 bytes
            f.write(tag)        # 16 bytes
            f.write(ciphertext) # variable
        
        return output_path
    
    def decrypt_file(filepath, password):
        with open(filepath, 'rb') as f:
            salt = f.read(16)
            nonce = f.read(12)
            tag = f.read(16)
            ciphertext = f.read()
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=480000,
        )
        key = kdf.derive(password.encode('utf-8'))
        
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        
        output_path = filepath.replace('.encrypted', '.decrypted')
        with open(output_path, 'wb') as f:
            f.write(plaintext)
        
        return output_path
    """)


def exercise_10_integrity_checker():
    """
    SOLUTION — Exercise 10: File Integrity Checker
    """
    print("\n=== Exercise 10 Solution: Integrity Checker ===\n")
    print("""
    import hashlib, json, os
    from pathlib import Path
    
    def create_baseline(directory, db_file='integrity_db.json'):
        database = {}
        for path in Path(directory).rglob('*'):
            if path.is_file():
                h = hashlib.sha256()
                with open(path, 'rb') as f:
                    while chunk := f.read(8192):
                        h.update(chunk)
                database[str(path)] = {
                    'hash': h.hexdigest(),
                    'size': path.stat().st_size,
                    'modified': path.stat().st_mtime,
                }
        
        with open(db_file, 'w') as f:
            json.dump(database, f, indent=2)
        print(f"Baseline: {len(database)} files recorded")
    
    def verify_integrity(directory, db_file='integrity_db.json'):
        with open(db_file) as f:
            baseline = json.load(f)
        
        current = set()
        modified = []
        added = []
        
        for path in Path(directory).rglob('*'):
            if path.is_file():
                str_path = str(path)
                current.add(str_path)
                
                h = hashlib.sha256()
                with open(path, 'rb') as f:
                    while chunk := f.read(8192):
                        h.update(chunk)
                
                if str_path in baseline:
                    if h.hexdigest() != baseline[str_path]['hash']:
                        modified.append(str_path)
                else:
                    added.append(str_path)
        
        deleted = set(baseline.keys()) - current
        
        print(f"Modified: {len(modified)}")
        print(f"Added:    {len(added)}")
        print(f"Deleted:  {len(deleted)}")
        
        for f in modified: print(f"  ⚠️ MODIFIED: {f}")
        for f in added:    print(f"  ➕ ADDED: {f}")
        for f in deleted:  print(f"  ❌ DELETED: {f}")
    """)


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 60)
    print("ETHICAL HACKING EXERCISES & CAPSTONE CHALLENGES")
    print("=" * 60)
    
    sections = [
        ("Module 05: Networking & Scanning", EXERCISES_MODULE_05),
        ("Module 06: Web Security", EXERCISES_MODULE_06),
        ("Module 07: Cryptography", EXERCISES_MODULE_07),
        ("Modules 08-09: System & Exploit Dev", EXERCISES_MODULE_08_09),
        ("Capstone Challenges", EXERCISES_CAPSTONE),
    ]
    
    for title, content in sections:
        print(f"\n{'─'*60}")
        print(f" {title}")
        print(f"{'─'*60}")
        print(content)
    
    print("\n" + "=" * 60)
    print("SAMPLE SOLUTIONS")
    print("=" * 60)
    
    exercise_8_file_encryptor()
    exercise_10_integrity_checker()
    
    print("\n" + "=" * 60)
    print("Good luck with the exercises!")
    print("Remember: ALWAYS practice ethically and legally.")
    print("=" * 60)


if __name__ == "__main__":
    main()
