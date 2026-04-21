"""
============================================================
MODULE 05 — LESSON 01: Socket Programming for Ethical Hacking
============================================================
Part 3: Python Libraries Deep Dive

⚠️ ETHICS REMINDER: Only use these techniques on systems you
own or have explicit written permission to test.

WHAT IS THE SOCKET MODULE?
- Python's low-level networking interface
- Direct access to BSD sockets (the foundation of ALL networking)
- Every higher-level library (requests, scapy, etc.) uses sockets underneath

HOW IT WORKS INTERNALLY:
- Wraps the operating system's socket API (C library)
- Creates file descriptors for network communication
- Supports TCP (reliable, ordered) and UDP (fast, unreliable)

WHEN TO USE IT:
- Custom protocol implementation
- Low-level network scanning
- Banner grabbing
- Learning how networking works
- When higher-level libraries are too abstracted

STRENGTHS:
- No dependencies (built into Python)
- Full control over network communication
- Works with any protocol
- Very fast for simple operations

LIMITATIONS:
- Low-level (lots of boilerplate code)
- No built-in protocol parsing
- Manual error handling required
- Single-socket operations (need threading for concurrency)

SECURITY IMPLICATIONS:
- Raw sockets can craft malicious packets
- Improper socket handling can leak connections
- Timeout mismanagement can cause hangs/DoS
============================================================
"""

import socket
import struct
import time
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# ============================================================
# 1. SOCKET FUNDAMENTALS
# ============================================================

def socket_basics():
    """
    Understanding socket types and address families.
    
    Socket = Endpoint for network communication
    
    Think of it like a phone:
    - socket()      = Pick up the phone
    - bind()        = Assign your phone number
    - listen()      = Wait for incoming calls
    - connect()     = Dial someone's number
    - send()/recv() = Talk and listen
    - close()       = Hang up
    """
    print("=== Socket Types ===\n")
    
    # TCP Socket (SOCK_STREAM) — Reliable, ordered, connection-based
    # Used for: HTTP, SSH, FTP, most applications
    tcp_socket = socket.socket(
        socket.AF_INET,    # IPv4
        socket.SOCK_STREAM  # TCP
    )
    print(f"TCP Socket created: {tcp_socket}")
    tcp_socket.close()
    
    # UDP Socket (SOCK_DGRAM) — Fast, unreliable, connectionless
    # Used for: DNS, DHCP, streaming, game servers
    udp_socket = socket.socket(
        socket.AF_INET,    # IPv4
        socket.SOCK_DGRAM   # UDP
    )
    print(f"UDP Socket created: {udp_socket}")
    udp_socket.close()
    
    # Raw Socket (SOCK_RAW) — Full packet control
    # Used for: Packet crafting, custom protocols
    # ⚠️ Requires root/admin privileges!
    print("\nRaw sockets require admin privileges (not created in demo)")
    
    print("\n=== DNS Resolution ===\n")
    
    # Resolve hostname to IP (DNS lookup)
    try:
        ip = socket.gethostbyname("www.google.com")
        print(f"google.com resolves to: {ip}")
    except socket.gaierror:
        print("DNS resolution failed (no internet?)")
    
    # Reverse DNS lookup
    try:
        hostname = socket.gethostbyaddr("8.8.8.8")
        print(f"8.8.8.8 resolves to: {hostname[0]}")
    except socket.herror:
        print("Reverse DNS failed")
    
    # Get all IPs for a hostname
    try:
        results = socket.getaddrinfo("www.google.com", 443)
        print(f"\nAll addresses for google.com:443:")
        for res in results[:3]:
            family, socktype, proto, canonname, sockaddr = res
            print(f"  {sockaddr[0]} (family={family})")
    except socket.gaierror:
        print("DNS resolution failed")


# ============================================================
# 2. TCP PORT SCANNER — The Most Essential Hacking Tool
# ============================================================

def simple_tcp_scanner(target: str, port: int, timeout: float = 1.0) -> bool:
    """
    Scan a single TCP port using connect().
    
    HOW IT WORKS:
    1. Create a TCP socket
    2. Set a timeout (don't wait forever)
    3. Try to connect to the target:port
    4. If connection succeeds → port is OPEN
    5. If connection refused → port is CLOSED
    6. If timeout → port is FILTERED (firewall dropping packets)
    
    Args:
        target: IP address or hostname
        port: Port number (1-65535)
        timeout: Connection timeout in seconds
    
    Returns:
        True if port is open, False otherwise
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        
        # connect_ex returns 0 on success, error code on failure
        # This is better than connect() because it doesn't raise exceptions
        result = sock.connect_ex((target, port))
        
        sock.close()
        return result == 0
        
    except socket.timeout:
        return False
    except socket.error:
        return False


def multi_threaded_port_scanner(target: str, start_port: int = 1, 
                                 end_port: int = 1024, threads: int = 100,
                                 timeout: float = 1.0):
    """
    Professional multi-threaded port scanner.
    
    ⚠️ ONLY use on systems you have permission to test!
    
    This scanner:
    - Scans multiple ports simultaneously
    - Reports open ports with service names
    - Handles errors gracefully
    - Shows progress and timing
    
    Args:
        target: Target IP or hostname
        start_port: First port to scan
        end_port: Last port to scan
        threads: Number of concurrent threads
        timeout: Per-connection timeout
    """
    print(f"\n{'='*50}")
    print(f" TCP Port Scanner")
    print(f"{'='*50}")
    print(f" Target:    {target}")
    print(f" Ports:     {start_port}-{end_port}")
    print(f" Threads:   {threads}")
    print(f" Timeout:   {timeout}s")
    print(f" Started:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*50}\n")
    
    open_ports = []
    scanned = 0
    total = end_port - start_port + 1
    
    start_time = time.time()
    
    def scan_port(port):
        """Worker function for thread pool."""
        is_open = simple_tcp_scanner(target, port, timeout)
        return (port, is_open)
    
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(scan_port, port): port 
            for port in range(start_port, end_port + 1)
        }
        
        for future in as_completed(futures):
            port, is_open = future.result()
            scanned += 1
            
            if is_open:
                # Try to get service name
                try:
                    service = socket.getservbyport(port, 'tcp')
                except OSError:
                    service = "unknown"
                
                open_ports.append((port, service))
                print(f"  [OPEN] {port}/tcp  — {service}")
    
    elapsed = time.time() - start_time
    
    print(f"\n{'='*50}")
    print(f" Scan Complete!")
    print(f" Duration:     {elapsed:.2f} seconds")
    print(f" Ports scanned: {total}")
    print(f" Open ports:    {len(open_ports)}")
    print(f"{'='*50}")
    
    if open_ports:
        print(f"\n{'PORT':<10} {'SERVICE':<20}")
        print(f"{'-'*10} {'-'*20}")
        for port, service in sorted(open_ports):
            print(f"{port:<10} {service:<20}")
    
    return open_ports


# ============================================================
# 3. BANNER GRABBING — Identify Services
# ============================================================

def banner_grab(target: str, port: int, timeout: float = 3.0) -> str:
    """
    Grab the banner/version string from a service.
    
    WHAT IS BANNER GRABBING?
    Many services announce their version when you connect:
    - SSH: "SSH-2.0-OpenSSH_8.9"
    - FTP: "220 ProFTPD 1.3.5"  
    - SMTP: "220 mail.example.com ESMTP Postfix"
    - HTTP: Response headers reveal server info
    
    WHY HACKERS CARE:
    - Version info → search for known CVEs
    - Service identification → choose attack strategy
    - Sometimes reveals OS, hostname, config details
    
    ⚠️ Only use on authorized targets!
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))
        
        # Some services send a banner immediately upon connection
        # (SSH, FTP, SMTP, etc.)
        # For HTTP, we need to send a request first
        
        if port in (80, 8080, 8443, 443):
            # HTTP — send a HEAD request
            request = f"HEAD / HTTP/1.1\r\nHost: {target}\r\n\r\n"
            sock.send(request.encode())
        
        # Receive the response
        banner = sock.recv(4096)
        sock.close()
        
        return banner.decode('utf-8', errors='replace').strip()
        
    except socket.timeout:
        return "No banner (timeout)"
    except ConnectionRefusedError:
        return "Connection refused"
    except Exception as e:
        return f"Error: {e}"


def banner_scanner(target: str, ports: list):
    """
    Scan multiple ports and grab banners.
    
    Example output:
        Port 22:  SSH-2.0-OpenSSH_8.9p1 Ubuntu-3
        Port 80:  HTTP/1.1 200 OK  Server: Apache/2.4.52
        Port 3306: 5.7.38-MySQL Community Server
    """
    print(f"\n=== Banner Grabbing: {target} ===\n")
    
    for port in ports:
        if simple_tcp_scanner(target, port, timeout=1.0):
            banner = banner_grab(target, port)
            # Show first line of banner (often most informative)
            first_line = banner.split('\n')[0][:80]
            print(f"  Port {port:>5}: {first_line}")
        else:
            print(f"  Port {port:>5}: [CLOSED/FILTERED]")


# ============================================================
# 4. TCP CLIENT — Custom Protocol Communication
# ============================================================

def tcp_client(target: str, port: int, message: str):
    """
    A simple TCP client for communicating with services.
    
    Used for:
    - Testing custom protocols
    - Interacting with services manually
    - Sending crafted payloads (in labs!)
    - Understanding how protocols work
    """
    try:
        # Create socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        
        # Connect
        print(f"Connecting to {target}:{port}...")
        sock.connect((target, port))
        print("Connected!")
        
        # Send data
        print(f"Sending: {message}")
        sock.send(message.encode())
        
        # Receive response
        response = sock.recv(4096)
        print(f"Received: {response.decode('utf-8', errors='replace')}")
        
        sock.close()
        
    except Exception as e:
        print(f"Error: {e}")


# ============================================================
# 5. TCP SERVER — For Testing & Honeypots
# ============================================================

def simple_tcp_server(host: str = "127.0.0.1", port: int = 9999):
    """
    Simple TCP server for testing.
    
    USE CASES IN SECURITY:
    1. Test your scanner against known open ports
    2. Build a honeypot (fake service to detect attackers)
    3. Create a reverse shell listener (CTF/labs only!)
    4. Test payload delivery
    
    ⚠️ Never deploy a vulnerable server on a public network!
    """
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
    # Allow port reuse (important during development)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server.bind((host, port))
        server.listen(5)  # Max 5 pending connections
        
        print(f"[*] Server listening on {host}:{port}")
        print(f"[*] Press Ctrl+C to stop\n")
        
        while True:
            # Accept connection
            client_socket, client_address = server.accept()
            print(f"[+] Connection from {client_address[0]}:{client_address[1]}")
            
            # Send banner (like a real service)
            banner = "220 FakeService v1.0 — Honeypot Ready\r\n"
            client_socket.send(banner.encode())
            
            # Receive data
            try:
                data = client_socket.recv(4096)
                if data:
                    print(f"[*] Received: {data.decode('utf-8', errors='replace').strip()}")
                    
                    # Log the interaction (important for honeypots!)
                    log_entry = {
                        "timestamp": datetime.now().isoformat(),
                        "source_ip": client_address[0],
                        "source_port": client_address[1],
                        "data": data.decode('utf-8', errors='replace').strip()
                    }
                    print(f"[*] Logged: {log_entry}")
            except socket.timeout:
                pass
            
            client_socket.close()
            print(f"[-] Connection closed\n")
            
    except KeyboardInterrupt:
        print("\n[!] Server shutting down...")
    finally:
        server.close()


# ============================================================
# 6. UDP SCANNING & COMMUNICATION
# ============================================================

def udp_scanner(target: str, ports: list, timeout: float = 2.0):
    """
    UDP port scanner.
    
    UDP SCANNING IS HARDER THAN TCP:
    - No handshake (connectionless protocol)
    - Open ports might not respond at all
    - Closed ports send ICMP "port unreachable"
    - Firewalls often DROP UDP packets (no response)
    - Much slower than TCP scanning
    
    Results interpretation:
    - No response → Open or Filtered (can't tell!)
    - ICMP unreachable → Closed
    - Response data → Open (and service identified)
    """
    print(f"\n=== UDP Scanner: {target} ===")
    print(f"Note: UDP scanning is inherently unreliable\n")
    
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            
            # Send empty UDP packet (or protocol-specific probe)
            sock.sendto(b"\x00", (target, port))
            
            try:
                data, addr = sock.recvfrom(1024)
                print(f"  Port {port}: OPEN (received response)")
            except socket.timeout:
                print(f"  Port {port}: OPEN|FILTERED (no response)")
                
        except Exception as e:
            print(f"  Port {port}: Error — {e}")
        finally:
            sock.close()


# ============================================================
# 7. NETWORK INFORMATION GATHERING
# ============================================================

def gather_network_info():
    """
    Gather local network information using sockets.
    
    Useful for:
    - Understanding your attack surface
    - Finding your IP address
    - Identifying network interfaces
    """
    print("\n=== Local Network Information ===\n")
    
    # Get hostname
    hostname = socket.gethostname()
    print(f"Hostname: {hostname}")
    
    # Get local IP
    try:
        local_ip = socket.gethostbyname(hostname)
        print(f"Local IP: {local_ip}")
    except socket.gaierror:
        print("Could not resolve local IP")
    
    # Get all local IPs (if multiple interfaces)
    try:
        ips = socket.getaddrinfo(hostname, None)
        unique_ips = set()
        for ip_info in ips:
            ip = ip_info[4][0]
            if ip not in unique_ips:
                unique_ips.add(ip)
                family = "IPv4" if ip_info[0] == socket.AF_INET else "IPv6"
                print(f"  {family}: {ip}")
    except socket.gaierror:
        pass
    
    # Common service port names
    print("\n=== Common Port/Service Mappings ===\n")
    common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3306, 3389]
    for port in common_ports:
        try:
            service = socket.getservbyport(port, 'tcp')
            print(f"  {port:>5}/tcp → {service}")
        except OSError:
            print(f"  {port:>5}/tcp → unknown")


# ============================================================
# MAIN — Run demonstrations
# ============================================================

def main():
    """Run all socket programming demonstrations."""
    print("=" * 60)
    print("MODULE 05 — LESSON 01: Socket Programming")
    print("=" * 60)
    
    # 1. Socket basics and DNS
    socket_basics()
    
    # 2. Port scanning (localhost only — safe!)
    print("\n" + "=" * 50)
    print("Port Scanning Demo (localhost)")
    print("=" * 50)
    multi_threaded_port_scanner("127.0.0.1", 1, 100, threads=50, timeout=0.5)
    
    # 3. Network information
    gather_network_info()
    
    print("\n" + "=" * 60)
    print("Lesson 01 Complete!")
    print("Key takeaways:")
    print("  - socket is the foundation of ALL network operations")
    print("  - TCP scanning uses the three-way handshake")
    print("  - UDP scanning is unreliable but necessary")
    print("  - Banner grabbing reveals service versions")
    print("  - ALWAYS validate inputs and handle errors")
    print("=" * 60)


if __name__ == "__main__":
    main()
