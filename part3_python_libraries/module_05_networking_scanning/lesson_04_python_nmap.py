"""
============================================================
MODULE 05 — LESSON 04: Python-Nmap — Professional Scanning
============================================================

WHAT IS PYTHON-NMAP?
- Python wrapper around the Nmap network scanner
- Provides programmatic access to Nmap's scanning engine
- Allows integration of Nmap into Python security tools

HOW IT WORKS INTERNALLY:
- Calls the Nmap binary as a subprocess
- Parses Nmap's XML output into Python objects
- Provides methods for common scan types
- Handles argument construction and result parsing

WHEN TO USE IT:
- When you need Nmap's powerful detection capabilities
- Service version detection
- OS fingerprinting
- Script scanning (NSE scripts)
- Integrating Nmap into automated workflows

STRENGTHS:
- Leverages Nmap's extensive protocol detection
- Professional-grade service identification
- OS fingerprinting capabilities
- Access to thousands of NSE scripts
- Industry-standard scanning tool

LIMITATIONS:
- Requires Nmap to be installed separately
- Slower than custom scanners for simple port scans
- May require root/admin for some scan types
- External dependency (not pure Python)

PREREQUISITES:
- Install Nmap: https://nmap.org/download.html
- Install python-nmap: pip install python-nmap

⚠️ Only scan systems you have authorization to test!
============================================================
"""

try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False
    print("⚠️ python-nmap not installed. Install with: pip install python-nmap")
    print("   Also install Nmap: https://nmap.org/download.html\n")

import json
from datetime import datetime


# ============================================================
# 1. NMAP SCANNER BASICS
# ============================================================

def nmap_basic_scan(target: str = "127.0.0.1", ports: str = "1-100"):
    """
    Basic Nmap scan with python-nmap.
    
    SCAN TYPES EXPLAINED:
    
    -sT  TCP Connect Scan (default, no root needed)
         → Completes full TCP handshake
         → More detectable but works without privileges
    
    -sS  SYN Scan (requires root/admin)
         → Half-open scan (sends SYN, checks response, sends RST)
         → Faster and stealthier than connect scan
    
    -sU  UDP Scan (requires root/admin)
         → Sends UDP packets
         → Slow and unreliable but necessary for UDP services
    
    -sV  Version Detection
         → Connects and sends probes to identify service versions
         → Essential for vulnerability research
    
    -O   OS Detection (requires root/admin)
         → Analyzes TCP/IP stack behavior to guess OS
    
    -A   Aggressive Scan
         → -sV + -O + script scanning + traceroute
         → Very noisy but very informative
    """
    if not NMAP_AVAILABLE:
        print("=== Nmap Basic Scan (showing code structure) ===\n")
        print("""
    import nmap
    
    # Create scanner instance
    scanner = nmap.PortScanner()
    
    # Run a basic scan
    scanner.scan(hosts='192.168.1.1', ports='1-1024', arguments='-sT')
    
    # Access results
    for host in scanner.all_hosts():
        print(f"Host: {host} ({scanner[host].hostname()})")
        print(f"State: {scanner[host].state()}")
        
        for proto in scanner[host].all_protocols():
            ports = scanner[host][proto].keys()
            for port in sorted(ports):
                state = scanner[host][proto][port]['state']
                service = scanner[host][proto][port]['name']
                print(f"  {port}/{proto}  {state}  {service}")
        """)
        return
    
    print(f"\n=== Nmap Basic Scan ===")
    print(f"  Target: {target}")
    print(f"  Ports:  {ports}\n")
    
    # Create scanner
    scanner = nmap.PortScanner()
    
    try:
        # Run TCP connect scan (doesn't need root)
        scanner.scan(hosts=target, ports=ports, arguments='-sT -T4')
        
        print(f"  Nmap version: {scanner.nmap_version()}")
        print(f"  Command: {scanner.command_line()}\n")
        
        for host in scanner.all_hosts():
            print(f"  Host: {host} ({scanner[host].hostname()})")
            print(f"  State: {scanner[host].state()}")
            
            for proto in scanner[host].all_protocols():
                print(f"\n  Protocol: {proto}")
                print(f"  {'PORT':<10} {'STATE':<12} {'SERVICE':<15}")
                print(f"  {'-'*10} {'-'*12} {'-'*15}")
                
                ports_list = scanner[host][proto].keys()
                for port in sorted(ports_list):
                    info = scanner[host][proto][port]
                    state = info['state']
                    service = info['name']
                    
                    if state == 'open':
                        print(f"  {port:<10} {state:<12} {service:<15}")
        
    except nmap.PortScannerError as e:
        print(f"  Error: {e}")
        print("  Is Nmap installed? Download from: https://nmap.org/download.html")
    except Exception as e:
        print(f"  Unexpected error: {e}")


# ============================================================
# 2. SERVICE VERSION DETECTION
# ============================================================

def nmap_service_detection(target: str = "127.0.0.1", ports: str = "22,80,443"):
    """
    Detect service versions running on open ports.
    
    WHY VERSION DETECTION MATTERS:
    - Knowing "Apache 2.4.18" → search for specific CVEs
    - Knowing "OpenSSH 7.2" → known vulnerabilities exist
    - Knowing "MySQL 5.7" → check for default credentials
    
    Version detection works by:
    1. Connecting to the port
    2. Waiting for a banner (some services announce themselves)
    3. Sending specific probes
    4. Matching responses against Nmap's database of 11,000+ signatures
    """
    if not NMAP_AVAILABLE:
        print("=== Service Version Detection (showing code) ===\n")
        print("""
    scanner = nmap.PortScanner()
    
    # -sV enables version detection
    # --version-intensity 5 controls how aggressive the probing is (0-9)
    scanner.scan(hosts=target, ports='22,80,443,3306', arguments='-sV')
    
    for host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            for port in sorted(scanner[host][proto].keys()):
                info = scanner[host][proto][port]
                print(f"Port {port}:")
                print(f"  Service: {info['name']}")
                print(f"  Product: {info.get('product', 'unknown')}")
                print(f"  Version: {info.get('version', 'unknown')}")
                print(f"  Extra:   {info.get('extrainfo', '')}")
        """)
        return
    
    print(f"\n=== Service Version Detection ===")
    print(f"  Target: {target}")
    print(f"  Ports:  {ports}\n")
    
    scanner = nmap.PortScanner()
    
    try:
        # -sV enables version detection
        scanner.scan(hosts=target, ports=ports, arguments='-sV -T4')
        
        for host in scanner.all_hosts():
            for proto in scanner[host].all_protocols():
                for port in sorted(scanner[host][proto].keys()):
                    info = scanner[host][proto][port]
                    if info['state'] == 'open':
                        print(f"  Port {port}/{proto}:")
                        print(f"    Service: {info['name']}")
                        print(f"    Product: {info.get('product', 'N/A')}")
                        print(f"    Version: {info.get('version', 'N/A')}")
                        print(f"    Extra:   {info.get('extrainfo', 'N/A')}")
                        print()
    except Exception as e:
        print(f"  Error: {e}")


# ============================================================
# 3. OS DETECTION
# ============================================================

def nmap_os_detection(target: str = "127.0.0.1"):
    """
    Detect the operating system of a target.
    
    HOW OS DETECTION WORKS (simplified):
    1. Nmap sends packets with unusual flag combinations
    2. Different OS TCP/IP stacks respond differently to:
       - Initial window size
       - TTL values
       - TCP options order
       - Response to invalid packets
    3. Responses are matched against Nmap's OS fingerprint database
    
    ⚠️ Requires root/admin privileges!
    ⚠️ Only scan authorized targets!
    """
    if not NMAP_AVAILABLE:
        print("=== OS Detection (showing code) ===\n")
        print("""
    scanner = nmap.PortScanner()
    
    # -O enables OS detection (requires root/admin)
    scanner.scan(hosts=target, arguments='-O')
    
    for host in scanner.all_hosts():
        if 'osmatch' in scanner[host]:
            for os_match in scanner[host]['osmatch']:
                print(f"OS: {os_match['name']}")
                print(f"Accuracy: {os_match['accuracy']}%")
                for os_class in os_match.get('osclass', []):
                    print(f"  Family: {os_class.get('osfamily', 'N/A')}")
                    print(f"  Gen:    {os_class.get('osgen', 'N/A')}")
                    print(f"  Type:   {os_class.get('type', 'N/A')}")
        """)
        return
    
    print(f"\n=== OS Detection: {target} ===")
    print(f"  ⚠️ Requires admin/root privileges!\n")
    
    scanner = nmap.PortScanner()
    
    try:
        scanner.scan(hosts=target, arguments='-O -T4')
        
        for host in scanner.all_hosts():
            if 'osmatch' in scanner[host]:
                print(f"  OS Matches:")
                for os_match in scanner[host]['osmatch'][:3]:  # Top 3
                    print(f"    {os_match['name']} "
                          f"(accuracy: {os_match['accuracy']}%)")
            else:
                print("  OS detection inconclusive")
    except Exception as e:
        print(f"  Error: {e}")


# ============================================================
# 4. NSE SCRIPT SCANNING
# ============================================================

def nmap_script_scan(target: str = "127.0.0.1", ports: str = "80"):
    """
    Nmap Scripting Engine (NSE) — Automated Vulnerability Detection.
    
    NSE has 600+ scripts organized by category:
    
    CATEGORIES:
    - auth:      Authentication bypass tests
    - broadcast:  Network discovery scripts
    - brute:     Brute-force attacks
    - default:   Safe, useful scripts
    - discovery: Service discovery
    - dos:       Denial of service (dangerous!)
    - exploit:   Exploit scripts (use carefully!)
    - external:  Contact external services
    - fuzzer:    Fuzzing scripts
    - intrusive: May crash services
    - malware:   Malware detection
    - safe:      Won't crash anything
    - version:   Enhanced version detection
    - vuln:      Vulnerability detection
    
    COMMON USEFUL SCRIPTS:
    - http-title: Get webpage titles
    - ssl-cert: SSL certificate info
    - http-headers: Server headers
    - vulners: CVE vulnerability lookup
    - smb-vuln-ms17-010: EternalBlue check
    """
    if not NMAP_AVAILABLE:
        print("=== NSE Script Scanning (showing code) ===\n")
        print("""
    scanner = nmap.PortScanner()
    
    # Run safe default scripts:
    scanner.scan(hosts=target, ports='80,443', arguments='-sC')
    
    # Run specific scripts:
    scanner.scan(hosts=target, ports='80', 
                 arguments='--script=http-title,http-headers')
    
    # Run vulnerability scripts:
    scanner.scan(hosts=target, ports='445',
                 arguments='--script=vuln')
    
    # Run scripts by category:
    scanner.scan(hosts=target, ports='1-1000',
                 arguments='--script=safe,discovery')
    
    # Access script output:
    for host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            for port in scanner[host][proto].keys():
                info = scanner[host][proto][port]
                if 'script' in info:
                    for script_name, output in info['script'].items():
                        print(f"Script: {script_name}")
                        print(f"Output: {output}")
        """)
        return
    
    print(f"\n=== NSE Script Scan ===")
    print(f"  Target: {target}:{ports}\n")
    
    scanner = nmap.PortScanner()
    
    try:
        # Run safe default scripts
        scanner.scan(hosts=target, ports=ports, arguments='-sV -sC -T4')
        
        for host in scanner.all_hosts():
            for proto in scanner[host].all_protocols():
                for port in sorted(scanner[host][proto].keys()):
                    info = scanner[host][proto][port]
                    if info['state'] == 'open':
                        print(f"  Port {port}/{proto} ({info['name']}):")
                        if 'script' in info:
                            for script_name, output in info['script'].items():
                                # Truncate long output
                                output_preview = str(output)[:200]
                                print(f"    [{script_name}]: {output_preview}")
                        print()
    except Exception as e:
        print(f"  Error: {e}")


# ============================================================
# 5. AUTOMATED SCAN WITH REPORTING
# ============================================================

def comprehensive_scan(target: str = "127.0.0.1"):
    """
    Comprehensive scan that combines multiple techniques.
    
    This is what a professional scanner looks like:
    1. Host discovery
    2. Port scanning
    3. Service detection
    4. Vulnerability assessment
    5. Report generation
    """
    if not NMAP_AVAILABLE:
        print("=== Comprehensive Scan (showing code) ===\n")
        print("""
    def comprehensive_scan(target):
        scanner = nmap.PortScanner()
        report = {"target": target, "timestamp": datetime.now().isoformat()}
        
        # Phase 1: Quick scan for open ports
        print("[*] Phase 1: Port Discovery...")
        scanner.scan(hosts=target, ports='1-1024', arguments='-sT -T4')
        
        open_ports = []
        for host in scanner.all_hosts():
            for proto in scanner[host].all_protocols():
                for port in scanner[host][proto]:
                    if scanner[host][proto][port]['state'] == 'open':
                        open_ports.append(port)
        
        # Phase 2: Deep scan on open ports only
        if open_ports:
            ports_str = ','.join(map(str, open_ports))
            print(f"[*] Phase 2: Service Detection on {ports_str}...")
            scanner.scan(hosts=target, ports=ports_str, arguments='-sV -sC')
            
            # Store results
            for host in scanner.all_hosts():
                for proto in scanner[host].all_protocols():
                    for port in scanner[host][proto]:
                        info = scanner[host][proto][port]
                        report[f"port_{port}"] = {
                            "service": info['name'],
                            "product": info.get('product', ''),
                            "version": info.get('version', ''),
                            "scripts": info.get('script', {})
                        }
        
        # Generate JSON report
        with open(f"scan_report_{target}.json", 'w') as f:
            json.dump(report, f, indent=2)
        
        return report
        """)
        return
    
    print(f"\n{'='*55}")
    print(f" Comprehensive Nmap Scan")
    print(f"{'='*55}")
    print(f" Target: {target}")
    print(f" Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}\n")
    
    scanner = nmap.PortScanner()
    report = {
        "target": target,
        "timestamp": datetime.now().isoformat(),
        "phases": {}
    }
    
    try:
        # Phase 1: Quick port discovery
        print("[*] Phase 1: Port Discovery (top 100 ports)...")
        scanner.scan(hosts=target, ports='1-100', arguments='-sT -T4')
        
        open_ports = []
        for host in scanner.all_hosts():
            for proto in scanner[host].all_protocols():
                for port in sorted(scanner[host][proto].keys()):
                    if scanner[host][proto][port]['state'] == 'open':
                        service = scanner[host][proto][port]['name']
                        open_ports.append(port)
                        print(f"    [OPEN] {port}/{proto} — {service}")
        
        report["phases"]["discovery"] = {
            "open_ports": open_ports,
            "total_scanned": 100
        }
        
        # Phase 2: Version detection on open ports
        if open_ports:
            ports_str = ','.join(map(str, open_ports))
            print(f"\n[*] Phase 2: Service Version Detection on {ports_str}...")
            scanner.scan(hosts=target, ports=ports_str, arguments='-sV -T4')
            
            services = []
            for host in scanner.all_hosts():
                for proto in scanner[host].all_protocols():
                    for port in sorted(scanner[host][proto].keys()):
                        info = scanner[host][proto][port]
                        service_info = {
                            "port": port,
                            "service": info['name'],
                            "product": info.get('product', ''),
                            "version": info.get('version', ''),
                        }
                        services.append(service_info)
                        product = info.get('product', 'N/A')
                        version = info.get('version', '')
                        print(f"    Port {port}: {product} {version}")
            
            report["phases"]["version_detection"] = services
        
        print(f"\n{'='*55}")
        print(f" Scan Complete!")
        print(f" Open ports: {len(open_ports)}")
        print(f"{'='*55}")
        
    except Exception as e:
        print(f"  Error: {e}")
    
    return report


# ============================================================
# MAIN
# ============================================================

def main():
    """Run all Nmap demonstrations."""
    print("=" * 60)
    print("MODULE 05 — LESSON 04: Python-Nmap")
    print("=" * 60)
    print(f"\npython-nmap available: {NMAP_AVAILABLE}")
    if not NMAP_AVAILABLE:
        print("Running in display-only mode (showing code structures)\n")
    
    # 1. Basic scan
    nmap_basic_scan("127.0.0.1", "1-100")
    
    # 2. Service detection
    nmap_service_detection("127.0.0.1", "22,80,443")
    
    # 3. OS detection
    nmap_os_detection("127.0.0.1")
    
    # 4. Script scanning
    nmap_script_scan("127.0.0.1", "80")
    
    # 5. Comprehensive scan
    comprehensive_scan("127.0.0.1")
    
    print("\n" + "=" * 60)
    print("Lesson 04 Complete!")
    print("Key takeaways:")
    print("  - python-nmap wraps Nmap for automation")
    print("  - Version detection identifies specific software")
    print("  - OS detection fingerprints target systems")
    print("  - NSE scripts automate vulnerability checks")
    print("  - Always combine techniques for thorough assessment")
    print("=" * 60)


if __name__ == "__main__":
    main()
