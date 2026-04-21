"""
============================================================
MODULE 06 — LESSON 04: Web Vulnerability Detection
============================================================

This lesson demonstrates how to DETECT common web vulnerabilities.
All demonstrations use safe, educational patterns.

COVERED VULNERABILITIES:
1. SQL Injection (SQLi)
2. Cross-Site Scripting (XSS) 
3. Insecure Direct Object References (IDOR)
4. Directory Traversal
5. Open Redirects

Mapped to OWASP Top 10 2021:
- A01: Broken Access Control (IDOR, path traversal)
- A03: Injection (SQLi, XSS)

⚠️ CRITICAL: Only test applications you have EXPLICIT
   WRITTEN PERMISSION to test! Use DVWA, WebGoat, or
   Juice Shop for practice.
============================================================
"""

import re
import time
from urllib.parse import quote, urlencode, urljoin, urlparse
from typing import List, Dict

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


# ============================================================
# 1. SQL INJECTION DETECTION
# ============================================================

class SQLiDetector:
    """
    SQL Injection detection tool.
    
    HOW SQL INJECTION WORKS:
    
    Normal query:
        SELECT * FROM users WHERE id = '5'
        → Returns user #5
    
    Injected query:
        SELECT * FROM users WHERE id = '5' OR '1'='1'
        → Returns ALL users (because '1'='1' is always true)
    
    DETECTION METHODS:
    1. Error-based: Look for database errors in response
    2. Boolean-based: Compare responses with true/false conditions
    3. Time-based: Use SLEEP() to detect blind SQLi
    
    ⚠️ ONLY test on authorized targets (DVWA, WebGoat, etc.)!
    """
    
    # Common SQL error patterns (indicates SQLi might work)
    SQL_ERROR_PATTERNS = [
        r"you have an error in your sql syntax",
        r"warning.*mysql",
        r"unclosed quotation mark",
        r"microsoft ole db provider",
        r"odbc.*driver",
        r"syntax error.*postgresql",
        r"oracle.*error",
        r"sqlite3\.OperationalError",
        r"pg_query\(\)",
        r"valid MySQL result",
        r"SQL syntax.*MySQL",
        r"com\.mysql\.jdbc",
        r"org\.postgresql\.util\.PSQLException",
    ]
    
    # Test payloads for detection
    DETECTION_PAYLOADS = [
        "'",                        # Single quote
        "\"",                       # Double quote
        "' OR '1'='1",             # Classic boolean test
        "' OR '1'='1'--",          # With comment
        "1' AND '1'='1",           # AND true
        "1' AND '1'='2",           # AND false (compare with above)
        "' UNION SELECT NULL--",    # UNION test
    ]
    
    def __init__(self, target_url: str, timeout: float = 10):
        self.target_url = target_url
        self.timeout = timeout
        self.findings = []
    
    def test_parameter(self, param_name: str, method: str = "GET"):
        """
        Test a single parameter for SQL injection.
        
        Strategy:
        1. Send normal request (baseline)
        2. Send SQLi payloads
        3. Compare responses for:
           - Error messages (error-based SQLi)
           - Content length changes (boolean-based SQLi)
           - Response time changes (time-based SQLi)
        """
        if not REQUESTS_AVAILABLE:
            print("  requests library not available")
            return
        
        print(f"\n  Testing parameter: {param_name}")
        
        # Get baseline response
        try:
            baseline_params = {param_name: "1"}
            if method == "GET":
                baseline = requests.get(
                    self.target_url, params=baseline_params, 
                    timeout=self.timeout
                )
            else:
                baseline = requests.post(
                    self.target_url, data=baseline_params,
                    timeout=self.timeout
                )
            
            baseline_length = len(baseline.text)
            baseline_status = baseline.status_code
            
            print(f"    Baseline: status={baseline_status}, length={baseline_length}")
            
        except Exception as e:
            print(f"    Error getting baseline: {e}")
            return
        
        # Test each payload
        for payload in self.DETECTION_PAYLOADS:
            try:
                test_params = {param_name: payload}
                
                if method == "GET":
                    response = requests.get(
                        self.target_url, params=test_params,
                        timeout=self.timeout
                    )
                else:
                    response = requests.post(
                        self.target_url, data=test_params,
                        timeout=self.timeout
                    )
                
                # Check for SQL errors
                for pattern in self.SQL_ERROR_PATTERNS:
                    if re.search(pattern, response.text, re.IGNORECASE):
                        finding = {
                            'type': 'SQL Injection (Error-Based)',
                            'parameter': param_name,
                            'payload': payload,
                            'evidence': pattern,
                            'severity': 'CRITICAL'
                        }
                        self.findings.append(finding)
                        print(f"    🚨 SQL Error detected with: {payload}")
                        break
                
                # Check for significant content change
                length_diff = abs(len(response.text) - baseline_length)
                if length_diff > 100:
                    print(f"    ⚠️ Content change with: {payload} "
                          f"(Δ{length_diff} chars)")
                
            except Exception as e:
                print(f"    Error with payload {payload[:20]}: {e}")
    
    def display_results(self):
        """Display all findings."""
        print(f"\n  {'='*40}")
        print(f"  SQLi Test Results: {len(self.findings)} potential findings")
        for f in self.findings:
            print(f"    [{f['severity']}] {f['type']}")
            print(f"      Parameter: {f['parameter']}")
            print(f"      Payload: {f['payload']}")


# ============================================================
# 2. XSS DETECTION
# ============================================================

class XSSDetector:
    """
    Cross-Site Scripting (XSS) detection tool.
    
    HOW XSS WORKS:
    
    Normal input:   "John Doe"
    Display:        <p>Hello, John Doe!</p>
    
    Malicious input: "<script>alert('XSS')</script>"
    Display:         <p>Hello, <script>alert('XSS')</script>!</p>
    
    The script EXECUTES in the victim's browser!
    
    TYPES OF XSS:
    1. Reflected: Payload in URL, reflected in response
    2. Stored: Payload saved and displayed to other users
    3. DOM-based: Payload manipulates client-side JavaScript
    
    DETECTION METHOD:
    - Inject test payloads
    - Check if payload appears UNENCODED in response
    - If payload appears as-is → VULNERABLE
    - If payload is encoded (&lt;script&gt;) → PROTECTED
    
    ⚠️ ONLY test on authorized targets!
    """
    
    # XSS test payloads (safe detection payloads)
    DETECTION_PAYLOADS = [
        '<script>alert("XSS")</script>',
        '"><script>alert("XSS")</script>',
        "'-alert('XSS')-'",
        '<img src=x onerror=alert("XSS")>',
        '"><img src=x onerror=alert(1)>',
        '<svg onload=alert("XSS")>',
        "javascript:alert('XSS')",
    ]
    
    # Unique marker for detection
    CANARY = "xss_test_c4n4ry_12345"
    
    def __init__(self, target_url: str, timeout: float = 10):
        self.target_url = target_url
        self.timeout = timeout
        self.findings = []

    def test_parameter(self, param_name: str, method: str = "GET"):
        """Test a parameter for reflected XSS."""
        if not REQUESTS_AVAILABLE:
            return
        
        print(f"\n  Testing parameter '{param_name}' for XSS:")
        
        for payload in self.DETECTION_PAYLOADS:
            try:
                params = {param_name: payload}
                
                if method == "GET":
                    r = requests.get(self.target_url, params=params,
                                    timeout=self.timeout)
                else:
                    r = requests.post(self.target_url, data=params,
                                     timeout=self.timeout)
                
                # Check if payload appears unencoded in response
                if payload in r.text:
                    finding = {
                        'type': 'Reflected XSS',
                        'parameter': param_name,
                        'payload': payload,
                        'severity': 'HIGH'
                    }
                    self.findings.append(finding)
                    print(f"    🚨 Payload reflected: {payload[:40]}...")
                else:
                    # Check if partially reflected (might be filtered)
                    stripped = payload.replace('<', '').replace('>', '')
                    if stripped in r.text:
                        print(f"    ⚠️ Partially filtered: {payload[:40]}...")
                
            except Exception as e:
                print(f"    Error: {e}")


# ============================================================
# 3. DIRECTORY TRAVERSAL DETECTION
# ============================================================

def directory_traversal_test(base_url: str, param_name: str = "file"):
    """
    Test for directory/path traversal vulnerabilities.
    
    HOW IT WORKS:
    Normal:   /view?file=report.pdf
    Attack:   /view?file=../../../etc/passwd
    
    If the application doesn't validate file paths,
    the attacker can read ANY file on the system!
    
    DETECTION:
    - Send traversal payloads
    - Check for known file contents
    - Look for error messages revealing paths
    """
    print(f"\n=== Directory Traversal Test ===")
    print(f"  Target: {base_url}")
    print(f"  Parameter: {param_name}\n")
    
    # Traversal payloads
    payloads = [
        ("../../../etc/passwd", "root:"),          # Linux
        ("..\\..\\..\\windows\\win.ini", "[fonts]"), # Windows
        ("....//....//....//etc/passwd", "root:"),  # Filter bypass
        ("..%2f..%2f..%2fetc%2fpasswd", "root:"),  # URL encoded
        ("%2e%2e%2f" * 3 + "etc/passwd", "root:"), # Double encoded
    ]
    
    if not REQUESTS_AVAILABLE:
        print("  (requests not installed — showing payloads)\n")
        for payload, indicator in payloads:
            print(f"  Payload: {param_name}={payload}")
            print(f"    Look for: '{indicator}' in response")
        return
    
    for payload, indicator in payloads:
        try:
            r = requests.get(
                base_url,
                params={param_name: payload},
                timeout=10
            )
            
            if indicator in r.text:
                print(f"  🚨 VULNERABLE: {payload}")
                print(f"     Evidence: Found '{indicator}' in response")
            else:
                print(f"  ✅ Not vulnerable: {payload[:40]}")
        except Exception as e:
            print(f"  Error: {e}")


# ============================================================
# 4. IDOR DETECTION
# ============================================================

def idor_test_demo():
    """
    Insecure Direct Object Reference (IDOR) testing concepts.
    
    HOW IDOR WORKS:
    Normal:   GET /api/users/123   (your user ID)
    Attack:   GET /api/users/124   (someone else's ID!)
    
    If the app doesn't check authorization,
    you can access OTHER users' data by changing the ID!
    
    This is one of the MOST COMMON vulnerabilities.
    """
    print(f"\n=== IDOR Testing Concepts ===\n")
    print("""
    # IDOR Testing Strategy:
    
    # 1. Identify endpoints with user-specific data:
    endpoints = [
        "/api/users/{id}",
        "/api/orders/{id}",
        "/api/documents/{id}",
        "/profile?user_id={id}",
        "/invoice?id={id}",
        "/download?file_id={id}",
    ]
    
    # 2. Get your own legitimate ID
    my_id = "123"
    
    # 3. Try accessing other IDs
    test_ids = ["1", "2", "124", "122", "0", "-1", "admin"]
    
    # 4. For each endpoint, compare:
    #    - Status code (200 = you can see it)
    #    - Response content (does it contain other user's data?)
    #    - Response size (different size = different data)
    
    def test_idor(base_url, my_id, other_id, session):
        '''
        Compare response for your ID vs another user's ID.
        If both return 200 with different data,
        IDOR vulnerability exists!
        '''
        my_response = session.get(f"{base_url}/{my_id}")
        other_response = session.get(f"{base_url}/{other_id}")
        
        if other_response.status_code == 200:
            if my_response.text != other_response.text:
                print(f"🚨 IDOR FOUND! Accessed user {other_id}'s data!")
                print(f"   Endpoint: {base_url}/{other_id}")
            
    # 5. Also test:
    #    - Horizontal IDOR: Accessing same-role user data
    #    - Vertical IDOR: Accessing higher-privilege data
    #    - UUID-based: Predictable UUIDs can be enumerated
    #    - API versioning: /api/v1/ might have weaker controls
    """)


# ============================================================
# 5. OPEN REDIRECT DETECTION
# ============================================================

def open_redirect_test_demo():
    """
    Open Redirect vulnerability testing.
    
    HOW IT WORKS:
    Normal:   /login?redirect=/dashboard
    Attack:   /login?redirect=https://evil.com
    
    After login, user is sent to the attacker's site!
    Used for: phishing, credential theft, malware delivery
    """
    print(f"\n=== Open Redirect Testing ===\n")
    
    redirect_payloads = [
        "https://evil.com",
        "//evil.com",
        "https://evil.com%23@target.com",
        "/\\evil.com",
        "https://target.com@evil.com",
        "///evil.com",
        "https://evil.com/target.com",
    ]
    
    print("  Common redirect parameter names:")
    print("    redirect, redirect_url, next, return, returnTo,")
    print("    redir, url, goto, destination, continue\n")
    
    print("  Test payloads:")
    for payload in redirect_payloads:
        print(f"    ?redirect={payload}")
    
    print("""
    # Detection code:
    def test_open_redirect(url, param, payloads):
        for payload in payloads:
            r = requests.get(
                url, 
                params={param: payload},
                allow_redirects=False  # Don't follow!
            )
            
            if r.status_code in (301, 302, 303, 307, 308):
                location = r.headers.get('Location', '')
                if 'evil.com' in location:
                    print(f"🚨 Open Redirect! → {location}")
    """)


# ============================================================
# PUTTING IT ALL TOGETHER
# ============================================================

def vulnerability_scan_demo():
    """
    Demonstrates a simple vulnerability scan workflow.
    
    In practice, this would be run against DVWA or similar lab.
    """
    print(f"\n{'='*55}")
    print(f" Web Vulnerability Scan Demo")
    print(f"{'='*55}")
    print(f" ⚠️ Demo only — use DVWA/WebGoat for real testing\n")
    
    # SQLi Detection
    print("--- SQL Injection Tests ---")
    sqli = SQLiDetector("http://example.com/search")
    print("  (Showing detection logic — connect to DVWA to test)")
    print("  Payloads available:", len(sqli.DETECTION_PAYLOADS))
    
    # XSS Detection
    print("\n--- XSS Tests ---")
    xss = XSSDetector("http://example.com/search")
    print("  (Showing detection logic — connect to DVWA to test)")
    print("  Payloads available:", len(xss.DETECTION_PAYLOADS))
    
    # IDOR
    idor_test_demo()
    
    # Open Redirect
    open_redirect_test_demo()
    
    print(f"\n{'='*55}")
    print(f" Recommended practice environments:")
    print(f"   DVWA:    github.com/digininja/DVWA")
    print(f"   WebGoat: github.com/WebGoat/WebGoat")
    print(f"   Juice Shop: github.com/juice-shop/juice-shop")
    print(f"{'='*55}")


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 60)
    print("MODULE 06 — LESSON 04: Web Vulnerability Detection")
    print("=" * 60)
    
    vulnerability_scan_demo()
    
    print("\n" + "=" * 60)
    print("Lesson 04 Complete!")
    print("Key takeaways:")
    print("  - SQLi: Look for error messages and content changes")
    print("  - XSS: Check if payloads appear unencoded")
    print("  - IDOR: Test accessing other users' resources")
    print("  - Always practice on LEGAL LAB ENVIRONMENTS")
    print("  - Map findings to OWASP Top 10")
    print("=" * 60)


if __name__ == "__main__":
    main()
