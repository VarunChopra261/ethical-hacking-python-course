"""
============================================================
PART 5 — MODULE 11: Professional Security Practice
============================================================

This module covers the professional aspects of ethical hacking:
1. Report writing standards
2. Bug bounty hunting methodology
3. Responsible disclosure
4. Career development
5. Tools of the trade

These "soft skills" are what separate a professional
penetration tester from someone who just runs tools.

"A vulnerability without a proper report is just a bug
 you found and told no one about." — Security Proverb
============================================================
"""

import json
from datetime import datetime
from typing import List, Dict


# ============================================================
# 1. PROFESSIONAL REPORT WRITING
# ============================================================

class PentestReport:
    """
    Professional penetration testing report generator.
    
    A good report:
    1. Is understandable by non-technical executives
    2. Provides actionable remediation steps
    3. Prioritizes findings by business impact
    4. Includes proof-of-concept evidence
    5. Follows a standard format (e.g., OWASP, PTES)
    
    REPORT STRUCTURE:
    ┌────────────────────────────────────┐
    │ 1. Executive Summary              │ ← For C-suite
    │ 2. Scope & Methodology            │ ← What was tested
    │ 3. Findings Summary (Risk Matrix) │ ← Visual overview
    │ 4. Detailed Findings              │ ← Technical details
    │ 5. Remediation Recommendations    │ ← How to fix
    │ 6. Appendices                     │ ← Raw data, tools used
    └────────────────────────────────────┘
    """
    
    def __init__(self, client: str, tester: str, scope: List[str]):
        self.client = client
        self.tester = tester
        self.scope = scope
        self.findings: List[Dict] = []
        self.start_date = datetime.now()
        self.end_date = None
    
    def add_finding(self, title: str, severity: str, 
                     description: str, impact: str,
                     steps_to_reproduce: List[str],
                     evidence: str,
                     remediation: str,
                     cvss_score: float = 0.0,
                     cwe_id: str = "",
                     affected_url: str = ""):
        """
        Add a vulnerability finding to the report.
        
        SEVERITY RATINGS:
        - CRITICAL (CVSS 9.0-10.0): Immediate exploitation possible,
          complete system compromise
        - HIGH (CVSS 7.0-8.9): Significant impact, exploitation
          requires some conditions
        - MEDIUM (CVSS 4.0-6.9): Limited impact or requires
          significant user interaction
        - LOW (CVSS 0.1-3.9): Minimal impact, informational
        - INFO (CVSS 0.0): Best practice recommendation
        """
        finding = {
            "id": f"FIND-{len(self.findings) + 1:03d}",
            "title": title,
            "severity": severity.upper(),
            "cvss_score": cvss_score,
            "cwe_id": cwe_id,
            "description": description,
            "impact": impact,
            "affected_url": affected_url,
            "steps_to_reproduce": steps_to_reproduce,
            "evidence": evidence,
            "remediation": remediation,
            "status": "Open",
        }
        self.findings.append(finding)
        return finding["id"]
    
    def generate_executive_summary(self) -> str:
        """
        Generate executive summary (for C-suite/management).
        
        Key principles:
        - NO technical jargon
        - Focus on BUSINESS IMPACT
        - Use risk language they understand
        - Include risk rating visual
        """
        critical = sum(1 for f in self.findings if f['severity'] == 'CRITICAL')
        high = sum(1 for f in self.findings if f['severity'] == 'HIGH')
        medium = sum(1 for f in self.findings if f['severity'] == 'MEDIUM')
        low = sum(1 for f in self.findings if f['severity'] == 'LOW')
        
        risk_level = "CRITICAL" if critical > 0 else \
                     "HIGH" if high > 0 else \
                     "MEDIUM" if medium > 0 else "LOW"
        
        summary = f"""
EXECUTIVE SUMMARY
{'='*50}

Assessment Overview:
  Client:       {self.client}
  Tester:       {self.tester}
  Date:         {self.start_date.strftime('%B %d, %Y')}
  Overall Risk: {risk_level}

A security assessment was conducted on the systems
defined in the agreed scope. The assessment identified
{len(self.findings)} security issues:

  🔴 Critical: {critical}
  🟠 High:     {high}
  🟡 Medium:   {medium}
  🟢 Low:      {low}

{'⚠️ IMMEDIATE ACTION REQUIRED' if critical > 0 else ''}
{f'{critical} critical vulnerabilities were identified that could lead to complete system compromise.' if critical > 0 else ''}

Top Recommendations:
"""
        
        # Add top 3 recommendations
        priority_findings = sorted(
            self.findings,
            key=lambda f: {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}.get(f['severity'], 4)
        )[:3]
        
        for i, f in enumerate(priority_findings, 1):
            summary += f"  {i}. [{f['severity']}] {f['title']}\n"
        
        return summary
    
    def generate_detailed_findings(self) -> str:
        """Generate detailed technical findings section."""
        output = "\nDETAILED FINDINGS\n" + "=" * 50 + "\n"
        
        for f in sorted(self.findings,
                       key=lambda x: {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}.get(x['severity'], 4)):
            output += f"""
┌─{'─'*48}┐
│ {f['id']}: {f['title']:<47}│
├─{'─'*48}┤
│ Severity: {f['severity']:<10} CVSS: {f['cvss_score']:<5} CWE: {f['cwe_id']:<10} │
└─{'─'*48}┘

Description:
  {f['description']}

Business Impact:
  {f['impact']}

Affected: {f['affected_url']}

Steps to Reproduce:
"""
            for i, step in enumerate(f['steps_to_reproduce'], 1):
                output += f"  {i}. {step}\n"
            
            output += f"""
Evidence:
  {f['evidence']}

Remediation:
  {f['remediation']}

Status: {f['status']}
{'─'*50}
"""
        return output
    
    def generate_full_report(self) -> str:
        """Generate complete pentest report."""
        self.end_date = datetime.now()
        
        report = f"""
{'#'*60}
  PENETRATION TESTING REPORT
  {self.client}
{'#'*60}

  Classification: CONFIDENTIAL
  Prepared by:    {self.tester}
  Date:           {self.start_date.strftime('%B %d, %Y')}

{'#'*60}

SCOPE
{'='*50}
The following systems were authorized for testing:
"""
        for s in self.scope:
            report += f"  • {s}\n"
        
        report += self.generate_executive_summary()
        report += self.generate_detailed_findings()
        
        report += f"""
METHODOLOGY
{'='*50}
Testing followed the OWASP Testing Guide v4.2 and
PTES (Penetration Testing Execution Standard).

Phases:
  1. Reconnaissance & Information Gathering
  2. Vulnerability Analysis
  3. Exploitation (with approval)
  4. Post-Exploitation Assessment
  5. Reporting & Remediation Guidance

TOOLS USED
{'='*50}
  • Custom Python scanner (Module 10)
  • Nmap 7.94 (Port scanning & service detection)
  • Burp Suite Professional (Web application testing)
  • Scapy (Packet crafting & analysis)
  • Custom scripts (Developed for this engagement)

{'#'*60}
  END OF REPORT
{'#'*60}
"""
        return report


# ============================================================
# 2. BUG BOUNTY METHODOLOGY
# ============================================================

def bug_bounty_methodology():
    """
    Professional bug bounty hunting approach.
    
    PLATFORMS:
    - HackerOne (hackerone.com)
    - Bugcrowd (bugcrowd.com)
    - Intigriti (intigriti.com)
    - Open Bug Bounty
    - Also: Google VRP, Microsoft MSRC, Apple Security Research
    """
    print(f"\n=== Bug Bounty Methodology ===\n")
    
    methodology = {
        "Phase 1 — Target Selection": [
            "Choose a program that matches your skills",
            "Read the ENTIRE scope document carefully",
            "Check for exclusions (production vs staging)",
            "Start with programs that have wide scope",
            "Look at the program's response stats",
        ],
        "Phase 2 — Reconnaissance": [
            "Subdomain enumeration (amass, subfinder)",
            "Technology fingerprinting (Wappalyzer, WhatWeb)",
            "Wayback Machine for old endpoints",
            "GitHub/GitLab dorking for leaked credentials",
            "Content discovery (ffuf, dirsearch)",
            "API endpoint discovery",
            "JavaScript analysis (LinkFinder, JSParser)",
        ],
        "Phase 3 — Vulnerability Hunting": [
            "Test authentication (weak passwords, session mgmt)",
            "Test authorization (IDOR, privilege escalation)",
            "Test injection points (SQLi, XSS, SSRF, SSTI)",
            "Test file uploads (unrestricted, path traversal)",
            "Test business logic (race conditions, price manipulation)",
            "Test API security (broken function-level auth)",
            "Check for info disclosure (error messages, headers)",
        ],
        "Phase 4 — Writing the Report": [
            "Clear, concise title (e.g., 'Stored XSS in profile bio')",
            "Step-by-step reproduction steps",
            "Screenshots/videos as proof",
            "Describe the IMPACT (not just the bug)",
            "Suggest remediation",
            "Be professional and respectful",
        ],
    }
    
    for phase, steps in methodology.items():
        print(f"  {phase}:")
        for step in steps:
            print(f"    • {step}")
        print()
    
    # Earnings expectations
    print("  💰 Typical Bug Bounty Payouts:")
    print("    Low/Info:    $50-500")
    print("    Medium:      $500-2,000")
    print("    High:        $2,000-10,000")
    print("    Critical:    $10,000-50,000+")
    print("    (Varies significantly by program)")


# ============================================================
# 3. RESPONSIBLE DISCLOSURE
# ============================================================

def responsible_disclosure():
    """
    Guidelines for disclosing vulnerabilities ethically.
    """
    print(f"\n=== Responsible Disclosure ===\n")
    
    steps = [
        ("1. FIND", "Discover the vulnerability through authorized testing."),
        ("2. DOCUMENT", "Thoroughly document the issue with proof-of-concept."),
        ("3. REPORT", "Send the report to the vendor's security team."),
        ("4. WAIT", "Give the vendor 90 days to fix (industry standard)."),
        ("5. COORDINATE", "Work with the vendor if they need clarification."),
        ("6. DISCLOSE", "Public disclosure after fix (or 90-day deadline)."),
    ]
    
    for step, desc in steps:
        print(f"  {step}")
        print(f"    {desc}\n")
    
    print("  Finding Security Contacts:")
    print("    1. /.well-known/security.txt  (RFC 9116)")
    print("    2. security@[domain]")
    print("    3. Bug bounty program page")
    print("    4. CERT/CC as intermediary")
    print()
    print("  ⚠️ NEVER:")
    print("    • Publicly disclose before reporting to vendor")
    print("    • Demand payment in exchange for not disclosing")
    print("    • Access more data than necessary for PoC")
    print("    • Test on production without authorization")


# ============================================================
# 4. DEMO — GENERATING A SAMPLE REPORT
# ============================================================

def generate_sample_report():
    """Generate a sample pentest report for demonstration."""
    print(f"\n{'='*60}")
    print(f" Generating Sample Pentest Report")
    print(f"{'='*60}\n")
    
    report = PentestReport(
        client="ACME Corporation",
        tester="Security Analyst (Your Name)",
        scope=["192.168.1.0/24", "*.acme-corp.com", "api.acme-corp.com"]
    )
    
    # Add sample findings
    report.add_finding(
        title="SQL Injection in Login Form",
        severity="CRITICAL",
        cvss_score=9.8,
        cwe_id="CWE-89",
        description="The login form at /login is vulnerable to SQL injection "
                   "through the 'username' parameter.",
        impact="An attacker could bypass authentication, extract all user "
              "credentials, and potentially gain full database access.",
        affected_url="https://acme-corp.com/login",
        steps_to_reproduce=[
            "Navigate to https://acme-corp.com/login",
            "Enter ' OR 1=1-- in the username field",
            "Enter any value in the password field",
            "Click 'Sign In'",
            "Observe: Login is successful without valid credentials",
        ],
        evidence="Screenshot attached: login_bypass_evidence.png",
        remediation="Use parameterized queries (prepared statements). "
                   "Never concatenate user input into SQL queries.",
    )
    
    report.add_finding(
        title="Missing Security Headers",
        severity="MEDIUM",
        cvss_score=5.3,
        cwe_id="CWE-693",
        description="Multiple security headers are missing from HTTP responses.",
        impact="Increased risk of XSS, clickjacking, and MIME sniffing attacks.",
        affected_url="https://acme-corp.com",
        steps_to_reproduce=[
            "Send a GET request to https://acme-corp.com",
            "Inspect the response headers",
            "Note the absence of CSP, X-Frame-Options, HSTS headers",
        ],
        evidence="curl -I https://acme-corp.com (output attached)",
        remediation="Add Content-Security-Policy, X-Frame-Options: DENY, "
                   "Strict-Transport-Security, and X-Content-Type-Options headers.",
    )
    
    report.add_finding(
        title="Exposed .git Directory",
        severity="HIGH",
        cvss_score=7.5,
        cwe_id="CWE-538",
        description="The .git directory is accessible via the web server.",
        impact="Source code disclosure, potential credential exposure, "
              "and intellectual property theft.",
        affected_url="https://acme-corp.com/.git/config",
        steps_to_reproduce=[
            "Navigate to https://acme-corp.com/.git/config",
            "Observe: Git configuration file is returned",
            "Use git-dumper to download full repository",
        ],
        evidence="Repository successfully cloned. Contains hardcoded API keys.",
        remediation="Block access to .git directories in web server config. "
                   "Rotate all exposed credentials immediately.",
    )
    
    # Generate the report
    full_report = report.generate_full_report()
    print(full_report[:2000])
    print("\n  ... (report continues) ...\n")
    
    return report


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 60)
    print("PART 5 — Professional Security Practice")
    print("=" * 60)
    
    generate_sample_report()
    bug_bounty_methodology()
    responsible_disclosure()
    
    print("\n" + "=" * 60)
    print("Module 11 Complete!")
    print("Key takeaways:")
    print("  - Reports are as important as finding bugs")
    print("  - Always follow responsible disclosure")
    print("  - Build a methodology and follow it consistently")
    print("  - Professional reputation is everything")
    print("=" * 60)


if __name__ == "__main__":
    main()
