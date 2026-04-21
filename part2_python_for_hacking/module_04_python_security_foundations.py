"""
============================================================
MODULE 04: Python Foundations for Security
============================================================
Part 2 of the Ethical Hacking with Python Tutorial

⚠️ ETHICS REMINDER: All code in this module is for educational
purposes only. Always obtain proper authorization before testing
any security-related code against real systems.

This module covers Python concepts specifically needed for
security tool development and ethical hacking:

1. Writing exploit-safe code
2. Handling binary data (bytes, struct, encoding)
3. Exception handling for security tools
4. Logging and reporting
5. Multithreading vs asyncio
6. Secure coding practices

PREREQUISITES: Basic Python knowledge (variables, functions,
               loops, classes, imports)
============================================================
"""

# ============================================================
# SECTION 1: Writing Exploit-Safe Code
# ============================================================
"""
When writing security tools, YOUR OWN CODE must be secure.
The irony of an insecure security tool is not lost on anyone.

Key principles:
1. Never trust user input (yes, even YOUR input)
2. Handle errors gracefully — crashes leak information
3. Validate everything
4. Don't hardcode credentials
5. Use parameterized queries always
"""

import os
import sys
import re
import struct
import logging
import hashlib
import secrets
import time
import json
from datetime import datetime
from pathlib import Path

# --- Input Validation ---

def validate_ip_address(ip_string: str) -> bool:
    """
    Validate an IP address before using it in network operations.
    
    WHY THIS MATTERS:
    - Unvalidated IPs could cause crashes
    - Malformed IPs in commands could lead to command injection
    - Always validate before using in os.system() or subprocess
    
    Example:
        >>> validate_ip_address("192.168.1.1")
        True
        >>> validate_ip_address("999.999.999.999")
        False
        >>> validate_ip_address("192.168.1.1; rm -rf /")  # Attack attempt!
        False
    """
    # Use regex for strict IPv4 validation
    pattern = r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$'
    match = re.match(pattern, ip_string)
    
    if not match:
        return False
    
    # Each octet must be 0-255
    for group in match.groups():
        if int(group) > 255:
            return False
    
    return True


def validate_port(port) -> bool:
    """
    Validate a port number.
    
    Valid ports: 1-65535
    Well-known ports: 1-1023 (may require root/admin)
    Registered ports: 1024-49151
    Dynamic ports: 49152-65535
    """
    try:
        port = int(port)
        return 1 <= port <= 65535
    except (ValueError, TypeError):
        return False


def sanitize_filename(filename: str) -> str:
    """
    Sanitize a filename to prevent path traversal attacks.
    
    WHY THIS MATTERS:
    An unsanitized filename like "../../etc/passwd" could let
    an attacker read files outside the intended directory.
    
    Example:
        >>> sanitize_filename("../../etc/passwd")
        'etcpasswd'
        >>> sanitize_filename("report_2024-01-15.txt")
        'report_2024-01-15.txt'
    """
    # Remove path separators and dangerous characters
    # Keep only alphanumeric, hyphens, underscores, dots
    sanitized = re.sub(r'[^\w\-.]', '', filename)
    
    # Remove leading dots (prevent hidden files)
    sanitized = sanitized.lstrip('.')
    
    # Ensure not empty
    if not sanitized:
        sanitized = "unnamed_file"
    
    return sanitized


# --- Safe Command Execution ---

def safe_command_example():
    """
    NEVER use os.system() or shell=True with user input!
    
    VULNERABLE (DO NOT DO THIS):
        ip = input("Enter IP: ")
        os.system(f"ping {ip}")
        # If user enters: 127.0.0.1; rm -rf /
        # This deletes your entire filesystem!
    
    SAFE (DO THIS):
        Use subprocess with shell=False and a list of arguments
    """
    import subprocess
    
    target_ip = "127.0.0.1"  # Example; in reality, validate first!
    
    if not validate_ip_address(target_ip):
        print("Invalid IP address!")
        return
    
    # SAFE: Arguments are passed as a list, NOT a string
    # The OS treats each list item as a single argument
    # So "127.0.0.1; rm -rf /" would be treated as one argument, causing an error
    try:
        result = subprocess.run(
            ["ping", "-n", "1", target_ip],  # Use -c on Linux
            capture_output=True,
            text=True,
            timeout=10  # Always set a timeout!
        )
        print(f"Output: {result.stdout}")
    except subprocess.TimeoutExpired:
        print("Command timed out!")
    except FileNotFoundError:
        print("ping command not found!")


# ============================================================
# SECTION 2: Handling Binary Data
# ============================================================
"""
Security tools frequently deal with binary data:
- Network packets (raw bytes)
- File headers (magic bytes)
- Exploit payloads
- Encryption/decryption
- Hashing

Python has excellent binary data support through:
- bytes: Immutable sequence of bytes
- bytearray: Mutable sequence of bytes
- struct: Pack/unpack C-style binary data
- memoryview: Memory-efficient slicing
"""

def binary_data_basics():
    """
    Understanding bytes vs strings in Python.
    
    In networking and security:
    - Data on the wire is ALWAYS bytes
    - Python 3 strictly separates str and bytes
    - You must encode/decode when converting
    """
    # --- Creating bytes ---
    
    # From a string (UTF-8 encoding)
    text = "Hello, Hacker!"
    text_bytes = text.encode('utf-8')
    print(f"String: {text}")
    print(f"Bytes:  {text_bytes}")           # b'Hello, Hacker!'
    print(f"Hex:    {text_bytes.hex()}")      # 48656c6c6f2c204861636b657221
    
    # From hex (common in exploit development)
    shellcode_hex = "4831c04889c748b9"
    shellcode_bytes = bytes.fromhex(shellcode_hex)
    print(f"\nShellcode hex: {shellcode_hex}")
    print(f"Shellcode bytes: {shellcode_bytes}")
    
    # From integers (building network packets)
    raw_bytes = bytes([0x48, 0x54, 0x54, 0x50])  # "HTTP"
    print(f"\nRaw bytes: {raw_bytes}")  # b'HTTP'
    
    # --- Byte manipulation ---
    
    # XOR operation (common in encryption/obfuscation)
    data = b"Secret"
    key = 0x42
    xored = bytes([b ^ key for b in data])
    print(f"\nOriginal:  {data}")
    print(f"XOR'd:     {xored}")
    
    # Reverse XOR to get original
    original = bytes([b ^ key for b in xored])
    print(f"Reversed:  {original}")
    assert original == data, "XOR should be reversible!"
    
    # --- Byte arrays (mutable) ---
    
    # Useful when you need to modify bytes in place (e.g., patching binaries)
    buf = bytearray(b"GET / HTTP/1.1\r\n")
    print(f"\nOriginal buffer: {buf}")
    
    # Modify in place
    buf[0:3] = b"PUT"
    print(f"Modified buffer: {buf}")
    
    # Append data
    buf.extend(b"Host: target.com\r\n")
    print(f"Extended buffer: {buf}")


def struct_packing_examples():
    """
    The struct module: Pack/unpack binary data in specific formats.
    
    CRITICAL for:
    - Crafting network packets
    - Parsing binary protocols
    - Reading file formats
    - Exploit development (memory layout)
    
    Format characters:
        !  = network byte order (big-endian)
        <  = little-endian
        >  = big-endian
        B  = unsigned char (1 byte)
        H  = unsigned short (2 bytes)
        I  = unsigned int (4 bytes)
        Q  = unsigned long long (8 bytes)
        s  = char[] (string)
    """
    # --- IP Header example ---
    # A simplified IP header is:
    # Version/IHL (1 byte) | TOS (1 byte) | Total Length (2 bytes)
    # Identification (2 bytes) | Flags/Fragment (2 bytes)
    # TTL (1 byte) | Protocol (1 byte) | Checksum (2 bytes)
    # Source IP (4 bytes) | Destination IP (4 bytes)
    
    import socket
    
    # Pack an IP header
    version_ihl = 0x45  # Version 4, Header Length 5 (5*4=20 bytes)
    tos = 0             # Type of Service
    total_length = 40   # Total packet length
    identification = 54321
    flags_fragment = 0x4000  # Don't Fragment flag
    ttl = 64
    protocol = 6        # TCP
    checksum = 0        # Will be calculated later
    src_ip = socket.inet_aton("192.168.1.100")  # String IP → 4 bytes
    dst_ip = socket.inet_aton("10.0.0.1")
    
    # Pack into bytes using network byte order (!)
    ip_header = struct.pack(
        '!BBHHHBBH4s4s',
        version_ihl,
        tos,
        total_length,
        identification,
        flags_fragment,
        ttl,
        protocol,
        checksum,
        src_ip,
        dst_ip
    )
    
    print(f"IP Header ({len(ip_header)} bytes): {ip_header.hex()}")
    
    # Unpack the header back
    unpacked = struct.unpack('!BBHHHBBH4s4s', ip_header)
    print(f"\nUnpacked:")
    print(f"  Version/IHL: 0x{unpacked[0]:02x}")
    print(f"  Total Length: {unpacked[2]}")
    print(f"  TTL: {unpacked[5]}")
    print(f"  Protocol: {unpacked[6]} ({'TCP' if unpacked[6] == 6 else 'Other'})")
    print(f"  Source IP: {socket.inet_ntoa(unpacked[8])}")
    print(f"  Dest IP:   {socket.inet_ntoa(unpacked[9])}")


def common_encodings():
    """
    Encodings you'll encounter in security:
    
    1. UTF-8: Standard text encoding
    2. ASCII: 7-bit encoding (subset of UTF-8)
    3. Base64: Binary-to-text encoding
    4. Hex: Byte-to-hex-character encoding
    5. URL encoding: Safe URLs (%20 for space)
    6. HTML encoding: Safe HTML (&lt; for <)
    """
    import base64
    from urllib.parse import quote, unquote
    
    data = "Hello <script>alert('XSS')</script>"
    
    print("=== Encoding Demonstrations ===\n")
    
    # UTF-8
    utf8_bytes = data.encode('utf-8')
    print(f"UTF-8:       {utf8_bytes}")
    
    # Base64 (used in: HTTP auth, data exfiltration, obfuscation)
    b64_encoded = base64.b64encode(utf8_bytes).decode()
    print(f"Base64:      {b64_encoded}")
    b64_decoded = base64.b64decode(b64_encoded).decode()
    print(f"B64 Decoded: {b64_decoded}")
    
    # Hex (used in: shellcode, packet analysis)
    hex_encoded = utf8_bytes.hex()
    print(f"Hex:         {hex_encoded}")
    hex_decoded = bytes.fromhex(hex_encoded).decode()
    print(f"Hex Decoded: {hex_decoded}")
    
    # URL encoding (used in: web attacks, XSS, SQLi)
    url_encoded = quote(data)
    print(f"URL:         {url_encoded}")
    url_decoded = unquote(url_encoded)
    print(f"URL Decoded: {url_decoded}")
    
    # Double URL encoding (used to bypass WAFs)
    double_encoded = quote(quote(data))
    print(f"Double URL:  {double_encoded}")


# ============================================================
# SECTION 3: Exception Handling for Security Tools
# ============================================================
"""
Security tools interact with unreliable, hostile environments.
Network targets may:
- Be offline
- Have firewalls that drop connections
- Respond with malformed data
- Deliberately try to crash your tool

YOUR TOOL MUST NOT CRASH. Handle every possible error.
"""

def robust_error_handling():
    """
    Demonstrates professional-grade error handling for security tools.
    """
    import socket
    
    def scan_port(host: str, port: int, timeout: float = 2.0) -> dict:
        """
        Scan a single port with comprehensive error handling.
        
        Returns a dict with the scan result, never crashes.
        """
        result = {
            "host": host,
            "port": port,
            "state": "unknown",
            "error": None,
            "banner": None
        }
        
        try:
            # Validate inputs first
            if not validate_ip_address(host):
                result["state"] = "error"
                result["error"] = "Invalid IP address"
                return result
            
            if not validate_port(port):
                result["state"] = "error"
                result["error"] = "Invalid port number"
                return result
            
            # Create socket with timeout
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            
            # Attempt connection
            connection_result = sock.connect_ex((host, port))
            
            if connection_result == 0:
                result["state"] = "open"
                
                # Try to grab banner
                try:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = sock.recv(1024)
                    result["banner"] = banner.decode('utf-8', errors='replace').strip()
                except (socket.timeout, ConnectionError):
                    # Banner grab failed — that's OK
                    result["banner"] = "No banner retrieved"
            else:
                result["state"] = "closed"
                
        except socket.timeout:
            result["state"] = "filtered"
            result["error"] = "Connection timed out (likely filtered by firewall)"
            
        except ConnectionRefusedError:
            result["state"] = "closed"
            
        except ConnectionResetError:
            result["state"] = "filtered"
            result["error"] = "Connection reset (possible firewall or IPS)"
            
        except socket.gaierror:
            result["state"] = "error"
            result["error"] = "DNS resolution failed"
            
        except PermissionError:
            result["state"] = "error"
            result["error"] = "Permission denied (need root/admin?)"
            
        except OSError as e:
            result["state"] = "error"
            result["error"] = f"OS error: {e}"
            
        except Exception as e:
            # Catch-all: NEVER let the tool crash
            result["state"] = "error"
            result["error"] = f"Unexpected error: {type(e).__name__}: {e}"
            
        finally:
            # ALWAYS clean up resources
            try:
                sock.close()
            except Exception:
                pass
        
        return result
    
    # Demo usage
    print("=== Port Scan Results ===\n")
    
    # These demonstrate how different errors are handled
    targets = [
        ("127.0.0.1", 80),
        ("127.0.0.1", 22),
        ("127.0.0.1", 65535),
    ]
    
    for host, port in targets:
        result = scan_port(host, port, timeout=1.0)
        print(f"  {host}:{port} - {result['state']}")
        if result['error']:
            print(f"    Error: {result['error']}")
        if result['banner']:
            print(f"    Banner: {result['banner'][:60]}...")


# ============================================================
# SECTION 4: Logging and Reporting
# ============================================================
"""
Professional security tools MUST have proper logging.

Why?
1. Evidence: Prove what you tested and when
2. Debugging: Know what went wrong
3. Compliance: Audit trails are required
4. Reporting: Logs feed into reports
5. Legal Protection: Prove you stayed in scope
"""

def setup_professional_logging():
    """
    Set up a logging system suitable for a security tool.
    
    Key requirements:
    - Log to both console AND file
    - Include timestamps, severity, and source
    - Separate info from errors
    - Structured format for later analysis
    """
    
    # Create logger
    logger = logging.getLogger('SecurityTool')
    logger.setLevel(logging.DEBUG)
    
    # Clear any existing handlers (important for re-runs)
    logger.handlers.clear()
    
    # Console handler — show INFO and above
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_format = logging.Formatter(
        '%(asctime)s [%(levelname)8s] %(message)s',
        datefmt='%H:%M:%S'
    )
    console_handler.setFormatter(console_format)
    
    # File handler — log EVERYTHING (DEBUG and above)
    log_dir = Path("logs")
    log_dir.mkdir(exist_ok=True)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = log_dir / f"scan_{timestamp}.log"
    
    file_handler = logging.FileHandler(log_file)
    file_handler.setLevel(logging.DEBUG)
    file_format = logging.Formatter(
        '%(asctime)s | %(levelname)8s | %(name)s | %(funcName)s:%(lineno)d | %(message)s'
    )
    file_handler.setFormatter(file_format)
    
    # Add handlers
    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    
    # Demo usage
    logger.info("Security scan initiated")
    logger.info("Target: 192.168.1.0/24")
    logger.debug("Using SYN scan technique")  # Only appears in file
    logger.warning("Port 445 (SMB) is open — potential risk")
    logger.error("Connection to 192.168.1.50 refused")
    logger.critical("Unexpected data exposure detected!")
    
    print(f"\nLog file created: {log_file}")
    
    return logger


def generate_scan_report(findings: list, output_file: str = "scan_report.json"):
    """
    Generate a structured JSON report from scan findings.
    
    Professional reports need:
    - Metadata (who, when, what)
    - Structured findings
    - Risk ratings
    - Remediation suggestions
    """
    report = {
        "metadata": {
            "tool": "EthicalHacker Security Scanner",
            "version": "1.0.0",
            "scan_date": datetime.now().isoformat(),
            "scanner": os.getlogin() if hasattr(os, 'getlogin') else "unknown",
        },
        "summary": {
            "total_targets": len(set(f.get("host") for f in findings)),
            "total_findings": len(findings),
            "critical": sum(1 for f in findings if f.get("severity") == "CRITICAL"),
            "high": sum(1 for f in findings if f.get("severity") == "HIGH"),
            "medium": sum(1 for f in findings if f.get("severity") == "MEDIUM"),
            "low": sum(1 for f in findings if f.get("severity") == "LOW"),
            "info": sum(1 for f in findings if f.get("severity") == "INFO"),
        },
        "findings": findings
    }
    
    # Write report
    output_path = Path(output_file)
    with open(output_path, 'w') as f:
        json.dump(report, f, indent=2, default=str)
    
    print(f"Report generated: {output_path}")
    print(f"  Total findings: {report['summary']['total_findings']}")
    print(f"  Critical: {report['summary']['critical']}")
    print(f"  High: {report['summary']['high']}")
    print(f"  Medium: {report['summary']['medium']}")
    
    return report


# ============================================================
# SECTION 5: Multithreading vs Asyncio
# ============================================================
"""
Security tools often need to do many things at once:
- Scan thousands of ports
- Test multiple hosts simultaneously
- Send requests while monitoring responses

Python offers two main approaches:
1. Threading (concurrent.futures) — Good for I/O-bound tasks
2. Asyncio — More efficient for many concurrent I/O operations

WHEN TO USE WHICH:
- Threading: Simple concurrent tasks, blocking I/O
- Asyncio: Many concurrent connections, high-performance scanning
"""

import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

def threaded_port_scanner():
    """
    Multi-threaded port scanner using ThreadPoolExecutor.
    
    Thread pool advantages:
    - Simple API
    - Manages thread lifecycle
    - Returns results via futures
    - Handles exceptions per-task
    """
    import socket
    
    def scan_single_port(host: str, port: int, timeout: float = 1.0) -> tuple:
        """Scan a single port. Returns (port, is_open)."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return (port, result == 0)
        except Exception:
            return (port, False)
    
    host = "127.0.0.1"
    ports = range(1, 101)  # Scan ports 1-100
    open_ports = []
    
    print(f"\n=== Threaded Port Scanner ===")
    print(f"Target: {host}")
    print(f"Ports: 1-100")
    print(f"Threads: 20\n")
    
    start_time = time.time()
    
    # Use ThreadPoolExecutor for managed threading
    with ThreadPoolExecutor(max_workers=20) as executor:
        # Submit all scan tasks
        future_to_port = {
            executor.submit(scan_single_port, host, port): port
            for port in ports
        }
        
        # Collect results as they complete
        for future in as_completed(future_to_port):
            port, is_open = future.result()
            if is_open:
                open_ports.append(port)
                print(f"  [OPEN] Port {port}")
    
    elapsed = time.time() - start_time
    print(f"\nScan completed in {elapsed:.2f} seconds")
    print(f"Open ports: {sorted(open_ports) if open_ports else 'None found'}")


async def async_port_scanner():
    """
    Async port scanner using asyncio.
    
    Asyncio advantages:
    - Single thread, many connections
    - Lower memory overhead than threads
    - Better for 10,000+ concurrent operations
    - No GIL issues
    """
    import asyncio
    
    async def scan_single_port(host: str, port: int, timeout: float = 1.0) -> tuple:
        """Async scan a single port."""
        try:
            # asyncio.open_connection handles the connection asynchronously
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout
            )
            writer.close()
            await writer.wait_closed()
            return (port, True)
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return (port, False)
    
    host = "127.0.0.1"
    ports = range(1, 101)
    
    print(f"\n=== Async Port Scanner ===")
    print(f"Target: {host}")
    print(f"Ports: 1-100\n")
    
    start_time = time.time()
    
    # Create tasks for all ports
    tasks = [scan_single_port(host, port) for port in ports]
    
    # Run all tasks concurrently
    results = await asyncio.gather(*tasks)
    
    open_ports = [port for port, is_open in results if is_open]
    
    elapsed = time.time() - start_time
    print(f"Scan completed in {elapsed:.2f} seconds")
    print(f"Open ports: {sorted(open_ports) if open_ports else 'None found'}")


def threading_vs_asyncio_comparison():
    """
    Quick comparison guide for choosing between threading and asyncio.
    """
    comparison = """
    ┌─────────────────┬───────────────────┬───────────────────┐
    │    Feature       │    Threading      │     Asyncio       │
    ├─────────────────┼───────────────────┼───────────────────┤
    │ Complexity       │ Simple            │ Moderate          │
    │ Memory Usage     │ Higher (1 thread  │ Lower (1 thread)  │
    │                  │ per task)         │                   │
    │ Max Concurrent   │ ~100-500 threads  │ 10,000+ ops       │
    │ Best For         │ Moderate I/O      │ High I/O count    │
    │ CPU-bound?       │ No (GIL)          │ No                │
    │ Learning Curve   │ Low               │ Medium            │
    │ Debugging        │ Harder (races)    │ Easier            │
    │ Library Support  │ Most libraries    │ Need async libs   │
    └─────────────────┴───────────────────┴───────────────────┘
    
    RULE OF THUMB:
    - Scanning <500 targets? Use threading
    - Scanning 500-10,000? Use asyncio
    - CPU-heavy work? Use multiprocessing (not covered here)
    """
    print(comparison)


# ============================================================
# SECTION 6: Secure Coding Practices
# ============================================================
"""
As a security professional, your code should be exemplary.
Here are patterns to follow and pitfalls to avoid.
"""

# --- Secrets Management ---

def secrets_management_example():
    """
    NEVER hardcode credentials. Ever.
    
    Bad:
        API_KEY = "sk-abc123secret456"
        PASSWORD = "admin123"
    
    Good:
        Load from environment variables or secure vaults
    """
    # ✅ GOOD: Load from environment variables
    api_key = os.environ.get("SECURITY_TOOL_API_KEY")
    
    if not api_key:
        print("WARNING: SECURITY_TOOL_API_KEY environment variable not set!")
        print("Set it with: export SECURITY_TOOL_API_KEY='your_key_here'")
        return
    
    # ✅ GOOD: Use a .env file (NEVER commit to git!)
    # Python-dotenv library can load .env files
    # pip install python-dotenv
    #
    # from dotenv import load_dotenv
    # load_dotenv()  # Loads variables from .env file


def secure_random_generation():
    """
    For security purposes, ALWAYS use secrets module, NOT random.
    
    random module: Uses Mersenne Twister (predictable!)
    secrets module: Uses OS-level CSPRNG (cryptographically secure)
    """
    import random  # For comparison only — DON'T use for security!
    
    print("=== Random vs Secrets ===\n")
    
    # ❌ BAD: random module (predictable!)
    # If an attacker knows the seed, they can predict ALL future values
    insecure_token = ''.join(str(random.randint(0, 9)) for _ in range(16))
    print(f"random module (INSECURE):  {insecure_token}")
    
    # ✅ GOOD: secrets module (cryptographically secure)
    secure_token = secrets.token_hex(16)  # 16 bytes = 32 hex chars
    print(f"secrets.token_hex:         {secure_token}")
    
    # Generate a secure URL-safe token
    url_token = secrets.token_urlsafe(16)
    print(f"secrets.token_urlsafe:     {url_token}")
    
    # Secure password generation
    import string
    alphabet = string.ascii_letters + string.digits + string.punctuation
    password = ''.join(secrets.choice(alphabet) for _ in range(20))
    print(f"Secure password:           {password}")
    
    # Secure comparison (timing-attack safe)
    token1 = "abc123"
    token2 = "abc123"
    
    # ❌ BAD: Regular comparison (vulnerable to timing attacks)
    # if token1 == token2:  # DON'T DO THIS for secrets!
    
    # ✅ GOOD: Constant-time comparison
    is_equal = secrets.compare_digest(token1, token2)
    print(f"\nConstant-time comparison:  {is_equal}")


def secure_file_operations():
    """
    File operations in security tools require extra care.
    """
    # ✅ Use pathlib for safe path construction
    base_dir = Path("reports")
    
    # This prevents path traversal
    user_input = "../../etc/passwd"
    safe_name = sanitize_filename(user_input)
    safe_path = base_dir / safe_name
    
    # Verify the resolved path is still within our base directory
    try:
        resolved = safe_path.resolve()
        base_resolved = base_dir.resolve()
        
        if not str(resolved).startswith(str(base_resolved)):
            print("⚠️ Path traversal attempt detected!")
            return
        
        print(f"Safe path: {resolved}")
    except (OSError, ValueError) as e:
        print(f"Path error: {e}")
    
    # ✅ Use context managers for files (always closes properly)
    report_path = Path("temp_report.txt")
    try:
        with open(report_path, 'w') as f:
            f.write("Security Scan Report\n")
            f.write(f"Date: {datetime.now().isoformat()}\n")
        print(f"Report written to: {report_path}")
    finally:
        # Clean up temp files
        if report_path.exists():
            report_path.unlink()
            print("Temp file cleaned up")


# ============================================================
# SECTION 7: Professional Tool Structure
# ============================================================
"""
A well-structured security tool follows these patterns:

    my_security_tool/
    ├── __init__.py
    ├── main.py          # Entry point with CLI
    ├── scanner.py       # Core scanning logic
    ├── reporter.py      # Report generation
    ├── utils.py         # Shared utilities
    ├── config.py        # Configuration management
    ├── requirements.txt # Dependencies
    └── tests/
        └── test_scanner.py

Key principles:
1. Separation of concerns (scanning ≠ reporting ≠ UI)
2. Configuration over hardcoding
3. Comprehensive logging
4. Clean CLI interface
5. Proper error handling at every level
"""

def cli_interface_example():
    """
    Using argparse for professional CLI interfaces.
    
    Every security tool needs a clean, documented CLI.
    """
    import argparse
    
    # Create parser
    parser = argparse.ArgumentParser(
        description="EthicalHack Port Scanner v1.0",
        epilog="Example: python scanner.py -t 192.168.1.1 -p 1-1000 -T 50",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    # Required arguments
    parser.add_argument(
        "-t", "--target",
        required=True,
        help="Target IP address or hostname"
    )
    
    # Optional arguments
    parser.add_argument(
        "-p", "--ports",
        default="1-1024",
        help="Port range to scan (default: 1-1024)"
    )
    
    parser.add_argument(
        "-T", "--threads",
        type=int,
        default=10,
        help="Number of threads (default: 10)"
    )
    
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Output file for results (JSON format)"
    )
    
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output"
    )
    
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Connection timeout in seconds (default: 1.0)"
    )
    
    # Parse arguments (using demo args since we're not running from CLI)
    # In real usage: args = parser.parse_args()
    # For demo:
    print("=== CLI Interface Example ===\n")
    parser.print_help()
    print("\n")
    
    # Example of parsed args
    print("Example parsed arguments:")
    print("  target:  192.168.1.1")
    print("  ports:   1-1024")
    print("  threads: 10")
    print("  output:  scan_results.json")
    print("  verbose: True")
    print("  timeout: 1.0")


# ============================================================
# MAIN EXECUTION
# ============================================================

def main():
    """
    Run all demonstrations in this module.
    
    Each section can be run independently by calling its functions.
    """
    print("=" * 60)
    print("MODULE 04: Python Foundations for Security")
    print("=" * 60)
    
    print("\n--- Section 1: Input Validation ---")
    print(f"IP '192.168.1.1' valid: {validate_ip_address('192.168.1.1')}")
    print(f"IP '999.1.1.1' valid: {validate_ip_address('999.1.1.1')}")
    print(f"IP '192.168.1.1; rm -rf /' valid: {validate_ip_address('192.168.1.1; rm -rf /')}")
    print(f"Port 80 valid: {validate_port(80)}")
    print(f"Port 99999 valid: {validate_port(99999)}")
    print(f"Sanitized '../../etc/passwd': '{sanitize_filename('../../etc/passwd')}'")
    
    print("\n--- Section 2: Binary Data ---")
    binary_data_basics()
    print()
    struct_packing_examples()
    print()
    common_encodings()
    
    print("\n--- Section 3: Error Handling ---")
    robust_error_handling()
    
    print("\n--- Section 4: Logging ---")
    logger = setup_professional_logging()
    
    # Demo report generation
    sample_findings = [
        {"host": "192.168.1.1", "port": 22, "service": "SSH",
         "severity": "MEDIUM", "description": "SSH service detected"},
        {"host": "192.168.1.1", "port": 445, "service": "SMB",
         "severity": "HIGH", "description": "SMB exposed on network"},
        {"host": "192.168.1.1", "port": 3306, "service": "MySQL",
         "severity": "CRITICAL", "description": "MySQL accessible without auth"},
    ]
    generate_scan_report(sample_findings)
    
    print("\n--- Section 5: Threading vs Asyncio ---")
    threading_vs_asyncio_comparison()
    
    print("\n--- Section 6: Secure Coding ---")
    secure_random_generation()
    
    print("\n--- Section 7: CLI Interface ---")
    cli_interface_example()
    
    print("\n" + "=" * 60)
    print("Module 04 Complete!")
    print("Next: Part 3 — Python Libraries Deep Dive")
    print("=" * 60)


if __name__ == "__main__":
    main()
