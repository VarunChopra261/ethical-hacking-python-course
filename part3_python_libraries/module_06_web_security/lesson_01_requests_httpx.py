"""
============================================================
MODULE 06 — LESSON 01: requests & httpx for Web Security
============================================================
Web Security & Attack Surface Analysis

WHAT THESE LIBRARIES DO:
- requests: The most popular HTTP library in Python
- httpx: Modern async-capable HTTP client with HTTP/2 support

WHEN TO USE WHICH:
- requests: Simple, synchronous HTTP operations
- httpx: Async scanning, HTTP/2, or when you need both sync/async

This lesson covers:
1. HTTP request fundamentals for security testing
2. Authentication testing
3. Cookie and session manipulation
4. Header analysis
5. Rate limiting detection
6. Parameter fuzzing basics

⚠️ Only test web applications you have authorization to test!
============================================================
"""

import json
import time
from datetime import datetime
from urllib.parse import urlencode, urlparse, parse_qs

try:
    import requests
    from requests.auth import HTTPBasicAuth
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    import httpx
    HTTPX_AVAILABLE = True
except ImportError:
    HTTPX_AVAILABLE = False


# ============================================================
# 1. HTTP REQUESTS FUNDAMENTALS
# ============================================================

def http_request_basics():
    """
    Making HTTP requests like a security tester.
    
    Key differences from normal development:
    - We analyze EVERY response header
    - We test unusual inputs
    - We look for information leakage
    - We rotate user agents
    - We handle errors as information
    """
    if not REQUESTS_AVAILABLE:
        print("=== HTTP Basics (requests not installed) ===\n")
        print("Install: pip install requests")
        return
    
    print("=== HTTP Request Basics ===\n")
    
    # --- Basic GET request with security analysis ---
    try:
        response = requests.get(
            "http://httpbin.org/get",
            timeout=10,
            headers={
                "User-Agent": "SecurityScanner/1.0 (Authorized Test)",
            },
            allow_redirects=True  # Follow redirects (watch for open redirect!)
        )
        
        print(f"Status Code: {response.status_code}")
        print(f"URL: {response.url}")
        print(f"Encoding: {response.encoding}")
        print(f"Time: {response.elapsed.total_seconds():.3f}s")
        
        # Analyze security-relevant headers
        print(f"\n--- Security Headers Analysis ---")
        security_headers = {
            'X-Frame-Options': 'Clickjacking protection',
            'X-Content-Type-Options': 'MIME sniffing protection',
            'X-XSS-Protection': 'XSS filter (legacy)',
            'Content-Security-Policy': 'XSS/injection protection',
            'Strict-Transport-Security': 'HTTPS enforcement',
            'X-Powered-By': '⚠️ Technology disclosure!',
            'Server': '⚠️ Server info disclosure!',
        }
        
        for header, description in security_headers.items():
            value = response.headers.get(header, 'NOT SET')
            status = '✅' if value != 'NOT SET' else '❌ MISSING'
            if header in ('X-Powered-By', 'Server') and value != 'NOT SET':
                status = '⚠️ EXPOSED'
            print(f"  {header}: {value[:50]} [{status}]")
    
    except requests.exceptions.ConnectionError:
        print("  Could not connect (no internet or target down)")
    except requests.exceptions.Timeout:
        print("  Request timed out")


def http_methods_testing():
    """
    Testing different HTTP methods against a target.
    
    WHY TEST HTTP METHODS?
    - PUT/DELETE might allow unauthorized modifications
    - OPTIONS reveals allowed methods
    - TRACE can enable XST (Cross-Site Tracing)
    - Unusual methods might bypass WAF rules
    """
    if not REQUESTS_AVAILABLE:
        print("=== HTTP Methods Testing (requests not installed) ===")
        return
    
    print("\n=== HTTP Methods Testing ===\n")
    
    target = "http://httpbin.org"
    methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD']
    
    print(f"Target: {target}")
    print(f"\n{'METHOD':<10} {'STATUS':<10} {'RESPONSE SIZE':<15} {'NOTES'}")
    print(f"{'-'*10} {'-'*10} {'-'*15} {'-'*20}")
    
    for method in methods:
        try:
            response = requests.request(
                method, 
                f"{target}/{method.lower()}" if method not in ('OPTIONS', 'HEAD') 
                    else target,
                timeout=5
            )
            
            size = len(response.content)
            notes = ""
            
            if method == 'OPTIONS':
                allowed = response.headers.get('Allow', 'N/A')
                notes = f"Allowed: {allowed}"
            elif method in ('PUT', 'DELETE'):
                if response.status_code < 400:
                    notes = "⚠️ Accepted! Check authorization"
            
            print(f"{method:<10} {response.status_code:<10} {size:<15} {notes}")
            
        except Exception as e:
            print(f"{method:<10} ERROR      {str(e)[:30]}")


# ============================================================
# 2. AUTHENTICATION TESTING
# ============================================================

def authentication_testing():
    """
    Testing authentication mechanisms.
    
    Common auth vulnerabilities:
    1. Default credentials
    2. Weak passwords
    3. Missing rate limiting
    4. Token leakage in URLs
    5. Session fixation
    6. Broken authentication flows
    """
    if not REQUESTS_AVAILABLE:
        return
    
    print("\n=== Authentication Testing ===\n")
    
    # --- Basic Auth Testing ---
    print("--- Basic Authentication ---")
    try:
        # Test with no credentials
        r = requests.get("http://httpbin.org/basic-auth/admin/secret", timeout=5)
        print(f"  No auth: {r.status_code} ({'Accessible!' if r.status_code == 200 else 'Blocked'})")
        
        # Test with wrong credentials
        r = requests.get(
            "http://httpbin.org/basic-auth/admin/secret",
            auth=HTTPBasicAuth('admin', 'wrong'),
            timeout=5
        )
        print(f"  Wrong password: {r.status_code}")
        
        # Test with correct credentials
        r = requests.get(
            "http://httpbin.org/basic-auth/admin/secret",
            auth=HTTPBasicAuth('admin', 'secret'),
            timeout=5
        )
        print(f"  Correct password: {r.status_code}")
    except Exception as e:
        print(f"  Error: {e}")
    
    # --- Session-based Auth ---
    print(f"\n--- Session Management ---")
    
    session = requests.Session()
    
    # Sessions persist cookies automatically
    try:
        # Set a cookie
        session.get("http://httpbin.org/cookies/set/session_id/abc123", 
                     timeout=5, allow_redirects=False)
        
        # Check cookies
        print(f"  Cookies in session:")
        for name, value in session.cookies.items():
            print(f"    {name} = {value}")
        
        # Analyze cookie security
        print(f"\n  Cookie Security Analysis:")
        print(f"    HttpOnly flag:  Check in Set-Cookie header")
        print(f"    Secure flag:    Requires HTTPS")
        print(f"    SameSite:       CSRF protection")
        print(f"    Expiration:     Session vs persistent")
    except Exception as e:
        print(f"  Error: {e}")


# ============================================================
# 3. HEADER & RESPONSE ANALYSIS
# ============================================================

def security_header_scanner(url: str):
    """
    Comprehensive security header analysis.
    
    Missing security headers are COMMON findings in pentests.
    This is often the "easy win" section of a security report.
    """
    if not REQUESTS_AVAILABLE:
        return
    
    print(f"\n=== Security Header Scanner ===")
    print(f"  Target: {url}\n")
    
    try:
        response = requests.get(url, timeout=10, allow_redirects=True)
        
        # Define expected security headers with recommendations
        checks = [
            {
                'header': 'Strict-Transport-Security',
                'severity': 'HIGH',
                'recommendation': 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains'
            },
            {
                'header': 'Content-Security-Policy',
                'severity': 'HIGH',
                'recommendation': 'Add CSP to prevent XSS and injection attacks'
            },
            {
                'header': 'X-Content-Type-Options',
                'severity': 'MEDIUM',
                'recommendation': 'Add: X-Content-Type-Options: nosniff'
            },
            {
                'header': 'X-Frame-Options',
                'severity': 'MEDIUM',
                'recommendation': 'Add: X-Frame-Options: DENY (or SAMEORIGIN)'
            },
            {
                'header': 'Referrer-Policy',
                'severity': 'LOW',
                'recommendation': 'Add: Referrer-Policy: strict-origin-when-cross-origin'
            },
            {
                'header': 'Permissions-Policy',
                'severity': 'LOW',
                'recommendation': 'Add Permissions-Policy to control browser features'
            },
        ]
        
        # Info disclosure headers (should NOT be present)
        disclosure_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
        
        print(f"  {'Header':<35} {'Status':<10} {'Severity'}")
        print(f"  {'-'*35} {'-'*10} {'-'*10}")
        
        findings = []
        for check in checks:
            value = response.headers.get(check['header'])
            if value:
                print(f"  {check['header']:<35} {'✅ SET':<10}")
            else:
                print(f"  {check['header']:<35} {'❌ MISSING':<10} {check['severity']}")
                findings.append(check)
        
        print(f"\n  --- Information Disclosure ---")
        for header in disclosure_headers:
            value = response.headers.get(header)
            if value:
                print(f"  ⚠️ {header}: {value} (consider removing)")
        
        # Summary
        print(f"\n  Score: {len(checks) - len(findings)}/{len(checks)} headers present")
        if findings:
            print(f"  Missing {len(findings)} security headers")
    
    except Exception as e:
        print(f"  Error: {e}")


# ============================================================
# 4. PARAMETER DISCOVERY & FUZZING
# ============================================================

def parameter_fuzzing_demo():
    """
    Basic parameter fuzzing — testing how the application
    handles unexpected inputs.
    
    This is a SIMPLIFIED demo. Real fuzzing tools use:
    - Large wordlists (SecLists, FuzzDB)
    - Mutation-based fuzzing
    - Coverage-guided fuzzing
    - Intelligent payload generation
    
    ⚠️ Only fuzz applications you have authorization to test!
    """
    if not REQUESTS_AVAILABLE:
        return
    
    print("\n=== Parameter Fuzzing Demo ===\n")
    
    # Common SQLi test strings (for detection, NOT exploitation)
    sqli_payloads = [
        "'",                    # Single quote (classic SQLi test)
        "' OR '1'='1",         # Always-true condition
        "' OR 1=1--",          # Comment-based bypass
        "1; DROP TABLE users", # Destructive (educational only)
        "' UNION SELECT 1--",  # Union-based detection
    ]
    
    # Common XSS test strings
    xss_payloads = [
        "<script>alert(1)</script>",
        '"><img src=x onerror=alert(1)>',
        "javascript:alert(1)",
        "<svg onload=alert(1)>",
    ]
    
    print("  Common SQLi Detection Payloads:")
    for i, payload in enumerate(sqli_payloads, 1):
        print(f"    {i}. {payload}")
    
    print(f"\n  Common XSS Detection Payloads:")
    for i, payload in enumerate(xss_payloads, 1):
        print(f"    {i}. {payload}")
    
    # Demo fuzzing against a safe endpoint
    print(f"\n  --- Testing against httpbin.org (safe) ---\n")
    
    test_payloads = ["normal_input", "' OR 1=1", "<script>", "../../etc/passwd"]
    
    for payload in test_payloads:
        try:
            r = requests.get(
                "http://httpbin.org/get",
                params={"search": payload},
                timeout=5
            )
            
            # Check if payload is reflected (potential XSS)
            reflected = payload in r.text
            
            print(f"  Input: {payload[:30]:<35} "
                  f"Status: {r.status_code}  "
                  f"Reflected: {'⚠️ YES' if reflected else 'No'}")
        except Exception as e:
            print(f"  Input: {payload[:30]:<35} Error: {e}")


# ============================================================
# 5. HTTPX — Modern Async HTTP Client
# ============================================================

def httpx_features():
    """
    httpx advantages over requests for security testing:
    
    1. Async support — concurrent testing
    2. HTTP/2 support — test modern servers
    3. Connection pooling — efficient scanning
    4. Streaming — handle large responses
    5. Timeout configuration — fine-grained control
    """
    if not HTTPX_AVAILABLE:
        print("\n=== httpx Features (not installed) ===")
        print("Install: pip install httpx")
        print("""
    import httpx
    
    # Synchronous (like requests):
    r = httpx.get("https://example.com", timeout=10)
    
    # Async:
    async with httpx.AsyncClient() as client:
        r = await client.get("https://example.com")
    
    # HTTP/2:
    async with httpx.AsyncClient(http2=True) as client:
        r = await client.get("https://example.com")
        print(r.http_version)  # HTTP/2
    
    # Concurrent requests:
    async with httpx.AsyncClient() as client:
        tasks = [client.get(url) for url in urls]
        responses = await asyncio.gather(*tasks)
        """)
        return
    
    print("\n=== httpx Features ===\n")
    
    # Sync usage
    try:
        r = httpx.get("http://httpbin.org/get", timeout=10)
        print(f"  Sync request: {r.status_code}")
        print(f"  HTTP version: {r.http_version}")
    except Exception as e:
        print(f"  Error: {e}")


async def httpx_async_scanner(urls: list):
    """
    Async web scanner using httpx.
    
    This is how professional web scanners work:
    - Send multiple requests concurrently
    - Analyze responses for vulnerabilities
    - Rate limit to avoid detection/DoS
    """
    if not HTTPX_AVAILABLE:
        print("httpx not available for async demo")
        return
    
    import asyncio
    
    print(f"\n=== Async Web Scanner ({len(urls)} URLs) ===\n")
    
    results = []
    
    async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
        tasks = []
        for url in urls:
            tasks.append(analyze_url(client, url))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
    
    for result in results:
        if isinstance(result, dict):
            print(f"  {result['url'][:40]:<42} "
                  f"{result['status']:<6} "
                  f"{result.get('server', 'N/A')}")
    
    return results


async def analyze_url(client, url):
    """Analyze a single URL for security issues."""
    try:
        r = await client.get(url)
        return {
            'url': url,
            'status': r.status_code,
            'server': r.headers.get('server', 'N/A'),
            'content_type': r.headers.get('content-type', 'N/A'),
            'size': len(r.content),
        }
    except Exception as e:
        return {'url': url, 'status': 'ERROR', 'error': str(e)}


# ============================================================
# 6. RATE LIMITING DETECTION
# ============================================================

def detect_rate_limiting(url: str, num_requests: int = 20):
    """
    Detect if a web application has rate limiting.
    
    WHY THIS MATTERS:
    - No rate limiting → brute force attacks possible
    - Rate limiting → need to adjust testing approach
    - Understanding limits helps plan scanning speed
    """
    if not REQUESTS_AVAILABLE:
        return
    
    print(f"\n=== Rate Limiting Detection ===")
    print(f"  Target: {url}")
    print(f"  Requests: {num_requests}\n")
    
    status_codes = []
    response_times = []
    
    for i in range(num_requests):
        try:
            start = time.time()
            r = requests.get(url, timeout=10)
            elapsed = time.time() - start
            
            status_codes.append(r.status_code)
            response_times.append(elapsed)
            
            # Common rate limit indicators
            if r.status_code == 429:
                retry_after = r.headers.get('Retry-After', 'N/A')
                print(f"  Request #{i+1}: 429 Too Many Requests "
                      f"(Retry-After: {retry_after})")
                break
            elif r.status_code == 403:
                print(f"  Request #{i+1}: 403 Forbidden (possibly rate limited)")
        except Exception as e:
            print(f"  Request #{i+1}: Error — {e}")
            break
    
    # Analysis
    unique_codes = set(status_codes)
    avg_time = sum(response_times) / len(response_times) if response_times else 0
    
    print(f"\n  Results:")
    print(f"    Total requests:    {len(status_codes)}")
    print(f"    Status codes seen: {unique_codes}")
    print(f"    Avg response time: {avg_time:.3f}s")
    
    if 429 in unique_codes:
        print(f"    Rate limiting:     ✅ DETECTED")
    else:
        print(f"    Rate limiting:     ❌ NOT DETECTED (may be absent!)")


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 60)
    print("MODULE 06 — LESSON 01: requests & httpx")
    print("=" * 60)
    
    http_request_basics()
    http_methods_testing()
    authentication_testing()
    security_header_scanner("http://httpbin.org")
    parameter_fuzzing_demo()
    httpx_features()
    detect_rate_limiting("http://httpbin.org/get", num_requests=5)
    
    print("\n" + "=" * 60)
    print("Lesson 01 Complete!")
    print("Key takeaways:")
    print("  - Analyze EVERY response header for security info")
    print("  - Test all HTTP methods (not just GET/POST)")
    print("  - Check for missing security headers")
    print("  - Detect rate limiting before heavy testing")
    print("  - httpx enables high-performance async scanning")
    print("=" * 60)


if __name__ == "__main__":
    main()
