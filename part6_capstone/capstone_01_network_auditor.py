"""
============================================================
PART 6 — Capstone Project: Network Security Auditor
============================================================

CAPSTONE PROJECT 1: Build a comprehensive network security
auditing tool that combines EVERYTHING you've learned.

This is YOUR tool — extend it, customize it, make it yours!

FEATURES:
1. Network discovery (ARP + TCP probes)
2. Multi-threaded port scanning with banner grabbing
3. Service version detection
4. Web security header analysis
5. Basic vulnerability matching
6. Professional JSON/text reports
7. CLI interface with argparse

ARCHITECTURE:
┌─────────────────────────────────────────────────┐
│                CLI (argparse)                    │
├────────┬────────┬─────────┬──────────┬──────────┤
│ Recon  │ Scan   │ Analyze │ Report   │ Utils    │
│ Module │ Module │ Module  │ Module   │ Module   │
├────────┴────────┴─────────┴──────────┴──────────┤
│              Core Engine                         │
└─────────────────────────────────────────────────┘

⚠️ ONLY USE ON AUTHORIZED TARGETS!
============================================================
"""

import argparse
import socket
import json
import time
import hashlib
import re
import logging
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional, Tuple

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

# ============================================================
# LOGGING SETUP
# ============================================================

def setup_logging(verbose: bool = False) -> logging.Logger:
    """Configure logging with colored output."""
    level = logging.DEBUG if verbose else logging.INFO
    
    logger = logging.getLogger("NetAuditor")
    logger.setLevel(level)
    
    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(level)
    
    formatter = logging.Formatter(
        '%(asctime)s [%(levelname)-8s] %(message)s',
        datefmt='%H:%M:%S'
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    
    return logger


# ============================================================
# CORE SCANNER ENGINE
# ============================================================

class NetworkAuditor:
    """
    Network Security Auditing Tool — Capstone Project.
    
    This tool demonstrates professional-grade security scanning
    by combining all techniques learned in the course.
    
    Example Usage:
        auditor = NetworkAuditor("192.168.1.1")
        auditor.discover()
        auditor.scan(ports="1-1024")
        auditor.analyze()
        auditor.report("audit_results")
    """
    
    def __init__(self, targets: List[str], logger: logging.Logger = None):
        self.targets = targets
        self.logger = logger or logging.getLogger("NetAuditor")
        
        self.scan_id = hashlib.md5(
            f"{'|'.join(targets)}:{time.time()}".encode()
        ).hexdigest()[:10]
        
        self.results: Dict = {
            "metadata": {
                "scan_id": self.scan_id,
                "targets": targets,
                "start_time": None,
                "end_time": None,
            },
            "hosts": {},
            "summary": {},
        }
    
    # --- Utility Methods ---
    
    def _resolve_target(self, target: str) -> str:
        """Resolve hostname to IP address."""
        try:
            return socket.gethostbyname(target)
        except socket.gaierror:
            self.logger.warning(f"Cannot resolve: {target}")
            return target
    
    def _scan_single_port(self, ip: str, port: int, 
                          timeout: float = 1.0) -> Optional[Dict]:
        """Scan a single TCP port and grab banner."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            
            if result == 0:
                # Try banner grab
                banner = ""
                try:
                    if port in (80, 8080, 443, 8443):
                        req = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\n\r\n"
                        sock.send(req.encode())
                    data = sock.recv(1024)
                    banner = data.decode('utf-8', errors='replace').strip()
                except Exception:
                    pass
                
                sock.close()
                
                try:
                    service_name = socket.getservbyport(port, 'tcp')
                except OSError:
                    service_name = "unknown"
                
                return {
                    "port": port,
                    "state": "open",
                    "service": service_name,
                    "banner": banner[:200],
                    "version": self._extract_version(banner),
                }
            
            sock.close()
        except Exception:
            pass
        return None
    
    @staticmethod
    def _extract_version(banner: str) -> str:
        """Extract version info from banner."""
        patterns = [
            r'(Apache/[\d.]+)', r'(nginx/[\d.]+)',
            r'(OpenSSH[\w_.]+)', r'(PHP/[\d.]+)',
            r'(Server:\s*\S+)',
        ]
        for p in patterns:
            m = re.search(p, banner, re.IGNORECASE)
            if m:
                return m.group(1)
        return ""
    
    @staticmethod
    def _parse_port_range(ports_str: str) -> List[int]:
        """Parse port specification string."""
        ports = []
        for part in ports_str.split(','):
            part = part.strip()
            if '-' in part:
                start, end = map(int, part.split('-'))
                ports.extend(range(start, end + 1))
            else:
                ports.append(int(part))
        return sorted(set(ports))
    
    # --- Phase 1: Host Discovery ---
    
    def discover(self, timeout: float = 1.0) -> List[str]:
        """
        Phase 1: Discover which target hosts are alive.
        Uses TCP probes to common ports.
        """
        self.results["metadata"]["start_time"] = datetime.now().isoformat()
        self.logger.info(f"Phase 1: Host Discovery ({len(self.targets)} targets)")
        
        alive_hosts = []
        probe_ports = [80, 443, 22, 445, 21, 25, 3389]
        
        for target in self.targets:
            ip = self._resolve_target(target)
            is_alive = False
            
            for port in probe_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(timeout)
                    result = sock.connect_ex((ip, port))
                    sock.close()
                    
                    if result == 0:
                        is_alive = True
                        break
                except Exception:
                    continue
            
            if is_alive:
                alive_hosts.append(ip)
                self.results["hosts"][ip] = {
                    "hostname": target if target != ip else "",
                    "state": "up",
                    "ports": [],
                    "vulnerabilities": [],
                    "web_findings": [],
                }
                self.logger.info(f"  [UP] {ip} ({target})")
            else:
                self.logger.info(f"  [DOWN] {ip}")
        
        self.logger.info(f"  Alive hosts: {len(alive_hosts)}/{len(self.targets)}")
        return alive_hosts
    
    # --- Phase 2: Port Scanning ---
    
    def scan(self, ports: str = "1-1024", threads: int = 100,
             timeout: float = 1.0):
        """Phase 2: Scan ports on alive hosts."""
        port_list = self._parse_port_range(ports)
        self.logger.info(
            f"Phase 2: Port Scanning ({len(port_list)} ports, "
            f"{threads} threads)"
        )
        
        for ip, host_data in self.results["hosts"].items():
            if host_data["state"] != "up":
                continue
            
            self.logger.info(f"  Scanning {ip}...")
            
            with ThreadPoolExecutor(max_workers=threads) as executor:
                futures = {
                    executor.submit(
                        self._scan_single_port, ip, port, timeout
                    ): port
                    for port in port_list
                }
                
                for future in as_completed(futures):
                    result = future.result()
                    if result:
                        host_data["ports"].append(result)
                        self.logger.info(
                            f"    [OPEN] {result['port']}/tcp — "
                            f"{result['service']} "
                            f"{result.get('version', '')}"
                        )
            
            host_data["ports"].sort(key=lambda x: x["port"])
            self.logger.info(
                f"  {ip}: {len(host_data['ports'])} open ports"
            )
    
    # --- Phase 3: Security Analysis ---
    
    def analyze(self):
        """Phase 3: Analyze findings for security issues."""
        self.logger.info("Phase 3: Security Analysis")
        
        for ip, host_data in self.results["hosts"].items():
            # Check web services
            web_ports = [
                p for p in host_data["ports"]
                if p["port"] in (80, 443, 8080, 8443)
            ]
            
            for port_info in web_ports:
                self._analyze_web_service(ip, port_info)
            
            # Check for known vulnerable versions
            for port_info in host_data["ports"]:
                self._check_known_vulns(ip, port_info)
    
    def _analyze_web_service(self, ip: str, port_info: Dict):
        """Analyze a web service for common issues."""
        if not HAS_REQUESTS:
            return
        
        port = port_info["port"]
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{ip}:{port}"
        
        try:
            r = requests.get(url, timeout=5, verify=False)
            
            # Security header check
            required = [
                'Strict-Transport-Security',
                'Content-Security-Policy',
                'X-Content-Type-Options',
                'X-Frame-Options',
            ]
            
            missing = [h for h in required if h not in r.headers]
            
            if missing:
                self.results["hosts"][ip]["web_findings"].append({
                    "type": "Missing Security Headers",
                    "url": url,
                    "severity": "MEDIUM",
                    "details": f"Missing: {', '.join(missing)}",
                })
            
            # Info disclosure
            server = r.headers.get('Server')
            if server:
                self.results["hosts"][ip]["web_findings"].append({
                    "type": "Server Info Disclosure",
                    "url": url,
                    "severity": "LOW",
                    "details": f"Server: {server}",
                })
            
        except Exception as e:
            self.logger.debug(f"Web analysis error for {url}: {e}")
    
    def _check_known_vulns(self, ip: str, port_info: Dict):
        """Check service version against known vulnerabilities."""
        version = port_info.get("version", "")
        if not version:
            return
        
        # Simplified vuln database
        vuln_db = {
            "Apache/2.4.49": ("CVE-2021-41773", "CRITICAL", "Path traversal & RCE"),
            "Apache/2.4.50": ("CVE-2021-42013", "CRITICAL", "Path traversal"),
            "OpenSSH_7.2": ("CVE-2016-6515", "HIGH", "DoS via long passwords"),
        }
        
        for product, (cve, severity, desc) in vuln_db.items():
            if product.lower() in version.lower():
                self.results["hosts"][ip]["vulnerabilities"].append({
                    "port": port_info["port"],
                    "version": version,
                    "cve": cve,
                    "severity": severity,
                    "description": desc,
                })
                self.logger.warning(
                    f"  🚨 [{severity}] {cve}: {desc} on {ip}:{port_info['port']}"
                )
    
    # --- Phase 4: Reporting ---
    
    def report(self, filename: str = None) -> str:
        """Generate audit report."""
        self.results["metadata"]["end_time"] = datetime.now().isoformat()
        
        # Calculate summary
        total_ports = sum(
            len(h["ports"]) for h in self.results["hosts"].values()
        )
        total_vulns = sum(
            len(h["vulnerabilities"]) for h in self.results["hosts"].values()
        )
        total_web = sum(
            len(h["web_findings"]) for h in self.results["hosts"].values()
        )
        
        self.results["summary"] = {
            "hosts_scanned": len(self.results["hosts"]),
            "hosts_up": sum(1 for h in self.results["hosts"].values() if h["state"] == "up"),
            "open_ports": total_ports,
            "vulnerabilities": total_vulns,
            "web_findings": total_web,
        }
        
        # Print summary
        s = self.results["summary"]
        print(f"\n{'='*55}")
        print(f" AUDIT SUMMARY — Scan {self.scan_id}")
        print(f"{'='*55}")
        print(f" Hosts scanned:  {s['hosts_scanned']}")
        print(f" Hosts up:       {s['hosts_up']}")
        print(f" Open ports:     {s['open_ports']}")
        print(f" Vulnerabilities: {s['vulnerabilities']}")
        print(f" Web findings:   {s['web_findings']}")
        print(f"{'='*55}")
        
        # Save reports
        if filename:
            json_path = f"{filename}.json"
            with open(json_path, 'w') as f:
                json.dump(self.results, f, indent=2, default=str)
            self.logger.info(f"JSON report: {json_path}")
        
        return json.dumps(self.results, indent=2, default=str)


# ============================================================
# CLI INTERFACE
# ============================================================

def create_cli():
    """Create professional command-line interface."""
    parser = argparse.ArgumentParser(
        description="Network Security Auditor — Capstone Project",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 127.0.0.1                    Scan localhost
  %(prog)s 192.168.1.1 -p 1-1000       Scan custom port range
  %(prog)s 10.0.0.1 10.0.0.2 -v        Scan multiple hosts (verbose)
  %(prog)s 192.168.1.0/24 -o report    Scan network, save report

⚠️ ONLY scan targets you have WRITTEN AUTHORIZATION to test!
    """
    )
    
    parser.add_argument(
        "targets", nargs="+",
        help="Target IP addresses or hostnames"
    )
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help="Port range(s) to scan (default: 1-1024)"
    )
    parser.add_argument(
        "-t", "--threads", type=int, default=100,
        help="Number of concurrent threads (default: 100)"
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="Connection timeout in seconds (default: 1.0)"
    )
    parser.add_argument(
        "-o", "--output", default=None,
        help="Output filename (without extension)"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Enable verbose output"
    )
    
    return parser


def main():
    """Main entry point."""
    parser = create_cli()
    
    # If run without arguments, do a demo scan
    if len(sys.argv) == 1:
        print("=" * 60)
        print(" Network Security Auditor — Capstone Project")
        print("=" * 60)
        print("\nRunning demo scan on localhost...\n")
        print("Usage: python capstone_network_auditor.py <target> [options]")
        print("Run with --help for full usage information.\n")
        
        logger = setup_logging(verbose=False)
        
        auditor = NetworkAuditor(["127.0.0.1"], logger)
        auditor.discover()
        auditor.scan(ports="1-100", threads=50, timeout=0.5)
        auditor.analyze()
        auditor.report()
        
        print("\n" + "=" * 60)
        print(" Capstone 1 Complete!")
        print(" This tool demonstrates professional scanning techniques.")
        print(" Extend it with more checks, better reporting, and")
        print(" integration with vulnerability databases.")
        print("=" * 60)
        return
    
    args = parser.parse_args()
    logger = setup_logging(args.verbose)
    
    print(f"\n{'='*55}")
    print(f" Network Security Auditor v1.0")
    print(f"{'='*55}")
    print(f" ⚠️ Authorized testing only!")
    print(f"{'='*55}\n")
    
    auditor = NetworkAuditor(args.targets, logger)
    auditor.discover(timeout=args.timeout)
    auditor.scan(
        ports=args.ports,
        threads=args.threads,
        timeout=args.timeout
    )
    auditor.analyze()
    auditor.report(filename=args.output)


if __name__ == "__main__":
    main()
