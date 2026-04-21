"""
============================================================
PART 6 — Capstone Project 2: Web Application Security Tester
============================================================

Build a web application security testing tool that automates
the OWASP Top 10 vulnerability checks.

FEATURES:
1. Technology fingerprinting
2. Security header analysis 
3. Form discovery and testing
4. SQLi detection
5. XSS detection
6. Directory/file enumeration
7. SSL/TLS analysis
8. Professional HTML/JSON report

⚠️ ONLY USE ON AUTHORIZED TARGETS!
   Recommended: Test against DVWA, Juice Shop, or WebGoat
============================================================
"""

import socket
import json
import time
import re
import sys
import argparse
import logging
from datetime import datetime
from urllib.parse import urljoin, urlparse
from typing import List, Dict, Optional

try:
    import requests
    from requests.exceptions import RequestException
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False
    print("⚠️ Install requests: pip install requests")

try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%H:%M:%S'
)
logger = logging.getLogger("WebTester")


# ============================================================
# WEB APPLICATION SECURITY TESTER
# ============================================================

class WebSecurityTester:
    """
    Automated web application security tester.
    
    Implements checks aligned with OWASP Top 10 2021.
    """
    
    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url.rstrip('/')
        self.timeout = timeout
        self.session = requests.Session() if HAS_REQUESTS else None
        
        if self.session:
            self.session.headers.update({
                'User-Agent': 'WebSecTester/1.0 (Authorized Security Test)',
            })
        
        self.findings: List[Dict] = []
        self.info: Dict = {}
    
    def add_finding(self, title: str, severity: str, category: str,
                    description: str, evidence: str = "", 
                    remediation: str = ""):
        """Record a security finding."""
        self.findings.append({
            "id": f"WEB-{len(self.findings)+1:03d}",
            "title": title,
            "severity": severity,
            "category": category,
            "description": description,
            "evidence": evidence[:500],
            "remediation": remediation,
        })
        icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "ℹ️")
        logger.info(f"  {icon} [{severity}] {title}")
    
    # --- Check 1: Technology Fingerprinting ---
    
    def fingerprint(self):
        """Identify technologies used by the web application."""
        logger.info("Check 1: Technology Fingerprinting")
        
        if not self.session:
            return
        
        try:
            r = self.session.get(self.target_url, timeout=self.timeout, verify=False)
            
            self.info = {
                "url": self.target_url,
                "status_code": r.status_code,
                "server": r.headers.get('Server', 'Unknown'),
                "powered_by": r.headers.get('X-Powered-By', 'Unknown'),
                "content_type": r.headers.get('Content-Type', ''),
            }
            
            # Check meta tags
            if HAS_BS4:
                soup = BeautifulSoup(r.text, 'html.parser')
                generator = soup.find('meta', attrs={'name': 'generator'})
                if generator:
                    self.info['generator'] = generator.get('content', '')
                    self.add_finding(
                        "Technology Disclosure via Meta Tag",
                        "LOW", "Information Disclosure",
                        f"Generator meta tag reveals: {self.info['generator']}",
                        evidence=f'<meta name="generator" content="{self.info["generator"]}">',
                        remediation="Remove the generator meta tag from HTML.",
                    )
            
            # Server header disclosure
            if self.info['server'] != 'Unknown':
                self.add_finding(
                    "Server Version Disclosure",
                    "LOW", "Information Disclosure",
                    f"Server header reveals: {self.info['server']}",
                    evidence=f"Server: {self.info['server']}",
                    remediation="Configure web server to suppress version information.",
                )
            
            logger.info(f"    Server: {self.info['server']}")
            logger.info(f"    Powered-By: {self.info['powered_by']}")
            
        except Exception as e:
            logger.error(f"    Fingerprint error: {e}")
    
    # --- Check 2: Security Headers ---
    
    def check_security_headers(self):
        """Analyze HTTP security headers."""
        logger.info("Check 2: Security Headers")
        
        if not self.session:
            return
        
        try:
            r = self.session.get(self.target_url, timeout=self.timeout, verify=False)
            
            header_checks = [
                ("Strict-Transport-Security", "HIGH", 
                 "Add HSTS header: Strict-Transport-Security: max-age=31536000"),
                ("Content-Security-Policy", "HIGH",
                 "Implement CSP to prevent XSS and data injection attacks"),
                ("X-Content-Type-Options", "MEDIUM",
                 "Add: X-Content-Type-Options: nosniff"),
                ("X-Frame-Options", "MEDIUM",
                 "Add: X-Frame-Options: DENY or SAMEORIGIN"),
                ("Referrer-Policy", "LOW",
                 "Add: Referrer-Policy: strict-origin-when-cross-origin"),
                ("Permissions-Policy", "LOW",
                 "Add Permissions-Policy header"),
            ]
            
            for header, severity, remediation in header_checks:
                if header not in r.headers:
                    self.add_finding(
                        f"Missing {header} Header",
                        severity, "Missing Security Header",
                        f"The {header} header is not set.",
                        remediation=remediation,
                    )
        except Exception as e:
            logger.error(f"    Header check error: {e}")
    
    # --- Check 3: Sensitive Files ---
    
    def check_sensitive_files(self):
        """Check for exposed sensitive files and directories."""
        logger.info("Check 3: Sensitive File Enumeration")
        
        if not self.session:
            return
        
        paths = [
            ('/.git/config', 'HIGH', 'Git config exposure'),
            ('/.env', 'CRITICAL', 'Environment file exposure'),
            ('/robots.txt', 'LOW', 'Robots file (recon info)'),
            ('/sitemap.xml', 'LOW', 'Sitemap (URL discovery)'),
            ('/admin/', 'MEDIUM', 'Admin panel accessible'),
            ('/wp-admin/', 'MEDIUM', 'WordPress admin'),
            ('/phpinfo.php', 'HIGH', 'PHP info disclosure'),
            ('/server-status', 'MEDIUM', 'Server status page'),
            ('/.htaccess', 'HIGH', 'htaccess file exposed'),
            ('/backup/', 'HIGH', 'Backup directory'),
            ('/api/', 'LOW', 'API endpoint discovered'),
            ('/.svn/entries', 'HIGH', 'SVN repository exposed'),
            ('/crossdomain.xml', 'MEDIUM', 'Flash cross-domain policy'),
            ('/wp-config.php.bak', 'CRITICAL', 'WordPress config backup'),
        ]
        
        for path, severity, desc in paths:
            try:
                url = f"{self.target_url}{path}"
                r = self.session.get(
                    url, timeout=self.timeout, verify=False,
                    allow_redirects=False
                )
                
                if r.status_code == 200:
                    self.add_finding(
                        f"Sensitive File Found: {path}",
                        severity, "Information Disclosure",
                        f"{desc} — accessible at {url}",
                        evidence=f"HTTP {r.status_code} — {len(r.content)} bytes",
                        remediation=f"Block access to {path} in web server config.",
                    )
            except Exception:
                continue
    
    # --- Check 4: Form Analysis ---
    
    def analyze_forms(self):
        """Discover and analyze forms for security issues."""
        logger.info("Check 4: Form Analysis")
        
        if not (self.session and HAS_BS4):
            return
        
        try:
            r = self.session.get(self.target_url, timeout=self.timeout, verify=False)
            soup = BeautifulSoup(r.text, 'html.parser')
            forms = soup.find_all('form')
            
            logger.info(f"    Found {len(forms)} forms")
            
            for form in forms:
                action = form.get('action', '')
                method = form.get('method', 'GET').upper()
                
                # Check for CSRF token
                hidden_inputs = form.find_all('input', type='hidden')
                has_csrf = any(
                    'csrf' in (inp.get('name', '') + inp.get('id', '')).lower()
                    for inp in hidden_inputs
                )
                
                if not has_csrf and method == 'POST':
                    self.add_finding(
                        f"Missing CSRF Token on Form ({action or '/'})",
                        "HIGH", "CSRF",
                        f"POST form at {action} lacks CSRF protection.",
                        remediation="Add CSRF tokens to all state-changing forms.",
                    )
                
                # Check for password fields over HTTP
                has_password = form.find('input', type='password')
                if has_password and not self.target_url.startswith('https'):
                    self.add_finding(
                        "Password Transmitted Over HTTP",
                        "CRITICAL", "Sensitive Data Exposure",
                        f"Login form at {action} sends passwords over unencrypted HTTP.",
                        remediation="Use HTTPS for all pages containing password fields.",
                    )
        except Exception as e:
            logger.error(f"    Form analysis error: {e}")
    
    # --- Check 5: SQL Injection Detection ---
    
    def test_sqli(self):
        """Test for basic SQL injection vulnerabilities."""
        logger.info("Check 5: SQL Injection Testing")
        
        if not (self.session and HAS_BS4):
            return
        
        error_patterns = [
            r"you have an error in your sql syntax",
            r"warning.*mysql", r"unclosed quotation mark",
            r"sqlite3\.OperationalError", r"pg_query\(\)",
            r"microsoft ole db provider",
        ]
        
        sqli_payloads = ["'", "' OR '1'='1", "1 OR 1=1--"]
        
        # Find forms with input fields
        try:
            r = self.session.get(self.target_url, timeout=self.timeout, verify=False)
            soup = BeautifulSoup(r.text, 'html.parser')
            
            for form in soup.find_all('form'):
                action = urljoin(self.target_url, form.get('action', ''))
                method = form.get('method', 'GET').upper()
                inputs = form.find_all('input')
                
                for inp in inputs:
                    inp_name = inp.get('name', '')
                    inp_type = inp.get('type', 'text')
                    
                    if not inp_name or inp_type in ('hidden', 'submit', 'button'):
                        continue
                    
                    for payload in sqli_payloads:
                        try:
                            data = {inp_name: payload}
                            
                            if method == "GET":
                                resp = self.session.get(
                                    action, params=data, timeout=self.timeout, verify=False
                                )
                            else:
                                resp = self.session.post(
                                    action, data=data, timeout=self.timeout, verify=False
                                )
                            
                            for pattern in error_patterns:
                                if re.search(pattern, resp.text, re.IGNORECASE):
                                    self.add_finding(
                                        f"Potential SQL Injection ({inp_name})",
                                        "CRITICAL", "SQL Injection",
                                        f"SQL error triggered with payload: {payload}",
                                        evidence=f"Pattern matched: {pattern}",
                                        remediation="Use parameterized queries.",
                                    )
                                    break
                        except Exception:
                            continue
        except Exception as e:
            logger.error(f"    SQLi test error: {e}")
    
    # --- Check 6: XSS Detection ---
    
    def test_xss(self):
        """Test for reflected XSS vulnerabilities."""
        logger.info("Check 6: XSS Testing")
        
        if not (self.session and HAS_BS4):
            return
        
        xss_payloads = [
            '<script>alert("XSS")</script>',
            '"><img src=x onerror=alert(1)>',
        ]
        
        try:
            r = self.session.get(self.target_url, timeout=self.timeout, verify=False)
            soup = BeautifulSoup(r.text, 'html.parser')
            
            for form in soup.find_all('form'):
                action = urljoin(self.target_url, form.get('action', ''))
                method = form.get('method', 'GET').upper()
                
                for inp in form.find_all('input'):
                    inp_name = inp.get('name', '')
                    if not inp_name or inp.get('type') in ('hidden', 'submit'):
                        continue
                    
                    for payload in xss_payloads:
                        try:
                            data = {inp_name: payload}
                            
                            if method == "GET":
                                resp = self.session.get(
                                    action, params=data, timeout=self.timeout, verify=False
                                )
                            else:
                                resp = self.session.post(
                                    action, data=data, timeout=self.timeout, verify=False
                                )
                            
                            if payload in resp.text:
                                self.add_finding(
                                    f"Reflected XSS ({inp_name})",
                                    "HIGH", "Cross-Site Scripting",
                                    f"Payload reflected unencoded in response.",
                                    evidence=f"Payload: {payload}",
                                    remediation="Encode all user input before rendering.",
                                )
                                break
                        except Exception:
                            continue
        except Exception as e:
            logger.error(f"    XSS test error: {e}")
    
    # --- Run Full Scan ---
    
    def run_full_scan(self) -> Dict:
        """Execute all security checks."""
        print(f"\n{'='*55}")
        print(f" Web Security Tester v1.0")
        print(f"{'='*55}")
        print(f" Target: {self.target_url}")
        print(f" Started: {datetime.now().strftime('%H:%M:%S')}")
        print(f"{'='*55}\n")
        
        start = time.time()
        
        self.fingerprint()
        self.check_security_headers()
        self.check_sensitive_files()
        self.analyze_forms()
        self.test_sqli()
        self.test_xss()
        
        elapsed = time.time() - start
        
        # Summary
        c = sum(1 for f in self.findings if f['severity'] == 'CRITICAL')
        h = sum(1 for f in self.findings if f['severity'] == 'HIGH')
        m = sum(1 for f in self.findings if f['severity'] == 'MEDIUM')
        l = sum(1 for f in self.findings if f['severity'] == 'LOW')
        
        print(f"\n{'='*55}")
        print(f" RESULTS: {len(self.findings)} findings")
        print(f" 🔴 Critical: {c}  🟠 High: {h}  🟡 Medium: {m}  🟢 Low: {l}")
        print(f" Time: {elapsed:.1f}s")
        print(f"{'='*55}")
        
        return {
            "target": self.target_url,
            "timestamp": datetime.now().isoformat(),
            "duration": round(elapsed, 2),
            "info": self.info,
            "findings": self.findings,
            "summary": {"critical": c, "high": h, "medium": m, "low": l},
        }
    
    def save_report(self, filepath: str):
        """Save findings as JSON report."""
        report = {
            "target": self.target_url,
            "timestamp": datetime.now().isoformat(),
            "findings": self.findings,
        }
        with open(filepath, 'w') as f:
            json.dump(report, f, indent=2)
        logger.info(f"Report saved: {filepath}")


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="Web Application Security Tester — Capstone 2"
    )
    parser.add_argument("url", nargs="?", default=None, help="Target URL")
    parser.add_argument("-o", "--output", help="Output JSON file")
    parser.add_argument("--timeout", type=int, default=10)
    
    args = parser.parse_args()
    
    if not args.url:
        print("=" * 60)
        print(" Web Application Security Tester — Capstone 2")
        print("=" * 60)
        print("\n  Usage: python capstone_02_web_tester.py <URL>")
        print("  Example: python capstone_02_web_tester.py http://localhost:8080")
        print("\n  Recommended test targets:")
        print("    DVWA:       http://localhost:8080 (docker)")
        print("    Juice Shop: http://localhost:3000 (docker)")
        print("    WebGoat:    http://localhost:8888/WebGoat")
        print("\n  ⚠️ Only test AUTHORIZED targets!")
        print("=" * 60)
        return
    
    tester = WebSecurityTester(args.url, timeout=args.timeout)
    tester.run_full_scan()
    
    if args.output:
        tester.save_report(args.output)


if __name__ == "__main__":
    main()
