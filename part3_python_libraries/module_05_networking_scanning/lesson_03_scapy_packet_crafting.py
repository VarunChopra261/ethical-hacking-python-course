"""
============================================================
MODULE 05 — LESSON 03: Scapy — Packet Crafting & Analysis
============================================================

WHAT IS SCAPY?
- The most powerful packet manipulation library in Python
- Can craft, send, receive, and analyze ANY network packet
- Used by professional penetration testers worldwide

HOW IT WORKS INTERNALLY:
- Uses raw sockets to send/receive packets at Layer 2 and 3
- Has a complete protocol stack implementation
- Can decode packets from pcap files
- Supports custom protocol definitions

WHEN TO USE IT:
- Custom packet crafting and injection
- Network traffic analysis
- Implementing network attacks (ARP spoof, etc.)
- Protocol fuzzing
- Network forensics
- When nmap isn't flexible enough

STRENGTHS:
- Complete control over every bit of a packet
- Supports hundreds of protocols
- Interactive mode for experimentation
- Can read/write pcap files
- Extremely flexible and extensible

LIMITATIONS:
- Requires admin/root privileges for raw sockets
- Slower than C-based tools for high-volume operations
- Steep learning curve
- Can be detected by IDS/IPS

SECURITY IMPLICATIONS:
- Can forge ANY packet (ARP, DNS, ICMP, TCP, etc.)
- Can perform MITM attacks on local networks
- Can crash poorly implemented network stacks
- Must be used responsibly!

⚠️ CRITICAL: Scapy operations can affect REAL NETWORKS.
   Only use on YOUR networks or in isolated lab environments!
============================================================
"""

# ⚠️ Scapy requires admin/root privileges for most operations
# Install: pip install scapy

try:
    from scapy.all import (
        IP, TCP, UDP, ICMP, ARP, Ether, DNS, DNSQR, Raw,
        sr, sr1, srp, send, sendp,
        sniff, wrpcap, rdpcap,
        conf, get_if_list, get_if_hwaddr,
        RandShort, RandIP
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("⚠️ Scapy is not installed. Install with: pip install scapy")
    print("   Some examples will show code structure without execution.\n")

import time
from datetime import datetime

# ============================================================
# 1. SCAPY FUNDAMENTALS — Building Packets
# ============================================================

def packet_crafting_basics():
    """
    Understanding how Scapy builds packets layer by layer.
    
    NETWORK PACKET STRUCTURE:
    ┌───────────────────┐
    │   Ethernet (L2)   │  ← Who to send to on local network
    ├───────────────────┤
    │      IP (L3)      │  ← Source and destination IP
    ├───────────────────┤  
    │    TCP/UDP (L4)   │  ← Port numbers, flags, etc.
    ├───────────────────┤
    │    Payload (L7)   │  ← Actual data (HTTP, DNS, etc.)
    └───────────────────┘
    
    Scapy uses the '/' operator to stack layers:
        packet = Ether() / IP() / TCP() / Raw(b"data")
    """
    if not SCAPY_AVAILABLE:
        print("=== Packet Crafting (Scapy not installed — showing structure) ===\n")
        print("""
    # Creating packets with Scapy:
    
    # Simple ICMP ping packet:
    packet = IP(dst="192.168.1.1") / ICMP()
    
    # TCP SYN packet (port scan):
    packet = IP(dst="192.168.1.1") / TCP(dport=80, flags="S")
    
    # DNS query:
    packet = IP(dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    
    # Full HTTP request:
    packet = IP(dst="example.com") / TCP(dport=80, flags="S") / Raw(b"GET / HTTP/1.1\\r\\n\\r\\n")
    
    # Send and receive response:
    response = sr1(packet, timeout=2)
    
    # Inspect packet layers:
    packet.show()      # Pretty print all fields
    packet.summary()   # One-line summary
    hexdump(packet)    # Hex dump
        """)
        return
    
    print("=== Packet Crafting Basics ===\n")
    
    # --- Layer by layer construction ---
    
    # Layer 3: IP packet
    ip_layer = IP(dst="192.168.1.1", ttl=64)
    print(f"IP Layer:")
    print(f"  Source: {ip_layer.src} (auto-detected)")
    print(f"  Dest:   {ip_layer.dst}")
    print(f"  TTL:    {ip_layer.ttl}")
    
    # Layer 4: TCP segment
    tcp_layer = TCP(dport=80, sport=RandShort(), flags="S")
    print(f"\nTCP Layer:")
    print(f"  Dest Port: {tcp_layer.dport}")
    print(f"  Flags:     {tcp_layer.flags} (SYN)")
    
    # Layer 7: Payload
    payload = Raw(b"GET / HTTP/1.1\r\nHost: target.com\r\n\r\n")
    
    # Stack them together
    packet = ip_layer / tcp_layer / payload
    
    print(f"\nComplete Packet:")
    print(f"  Size: {len(packet)} bytes")
    print(f"  Summary: {packet.summary()}")
    
    # Show all packet details
    print(f"\n  Detailed view:")
    packet.show2()


# ============================================================
# 2. SCAPY PORT SCANNER — SYN Scan (Stealth Scan)
# ============================================================

def scapy_syn_scan(target: str, ports: list, timeout: float = 2.0):
    """
    SYN Scan (Half-Open Scan) using Scapy.
    
    HOW IT WORKS:
    1. Send TCP SYN to target port
    2. If SYN-ACK received → Port is OPEN
    3. If RST received → Port is CLOSED
    4. If no response → Port is FILTERED
    5. Send RST to close (never complete handshake)
    
    WHY IT'S "STEALTHY":
    - Never completes TCP handshake
    - Many old systems don't log half-open connections
    - Faster than connect() scan (no full handshake)
    
    REALITY CHECK:
    - Modern IDS/IPS DOES detect SYN scans
    - It's "stealth" compared to connect scan, not invisible
    - Professional pentesters still use it as the default
    
    ⚠️ Requires admin/root privileges!
    ⚠️ Only scan authorized targets!
    """
    if not SCAPY_AVAILABLE:
        print("=== SYN Scan (Scapy not installed — showing code) ===\n")
        print("""
    def syn_scan(target, ports):
        for port in ports:
            # Craft SYN packet
            pkt = IP(dst=target) / TCP(dport=port, flags="S")
            
            # Send and wait for response
            resp = sr1(pkt, timeout=2, verbose=0)
            
            if resp is None:
                print(f"Port {port}: FILTERED")
            elif resp.haslayer(TCP):
                if resp[TCP].flags == 0x12:  # SYN-ACK
                    print(f"Port {port}: OPEN")
                    # Send RST to close
                    sr1(IP(dst=target) / TCP(dport=port, flags="R"), 
                        timeout=1, verbose=0)
                elif resp[TCP].flags == 0x14:  # RST-ACK
                    print(f"Port {port}: CLOSED")
        """)
        return {}
    
    print(f"\n=== SYN Scan: {target} ===")
    print(f"  Ports: {ports}\n")
    print(f"  ⚠️ This requires admin/root privileges!\n")
    
    results = {"open": [], "closed": [], "filtered": []}
    
    for port in ports:
        # Craft SYN packet
        pkt = IP(dst=target) / TCP(dport=port, flags="S", sport=RandShort())
        
        # Send and receive (sr1 = send/receive 1 packet)
        resp = sr1(pkt, timeout=timeout, verbose=0)
        
        if resp is None:
            results["filtered"].append(port)
            print(f"  {port}/tcp  FILTERED")
        elif resp.haslayer(TCP):
            if resp[TCP].flags == 0x12:  # SYN-ACK (0x12 = SYN + ACK)
                results["open"].append(port)
                print(f"  {port}/tcp  OPEN")
                # Send RST to cleanly close the half-open connection
                send(IP(dst=target) / TCP(dport=port, flags="R", 
                     sport=resp[TCP].dport), verbose=0)
            elif resp[TCP].flags == 0x14:  # RST-ACK
                results["closed"].append(port)
                # Not printing closed ports (too noisy)
    
    print(f"\n  Results: {len(results['open'])} open, "
          f"{len(results['closed'])} closed, "
          f"{len(results['filtered'])} filtered")
    
    return results


# ============================================================
# 3. ARP SCANNING — Discover Hosts on Local Network
# ============================================================

def arp_scan(network: str = "192.168.1.0/24", timeout: float = 2.0):
    """
    ARP scan to discover all hosts on the local network.
    
    HOW ARP WORKS:
    1. Broadcast: "Who has IP 192.168.1.X? Tell me!"
    2. Target responds: "I have that IP! My MAC is XX:XX:XX:XX:XX:XX"
    3. This ONLY works on the local network (Layer 2)
    
    WHY ARP SCANNING IS POWERFUL:
    - Works even when ICMP (ping) is blocked
    - Can't be blocked by host firewalls (it's Layer 2)
    - Reveals MAC addresses (manufacturer identification)
    - Finds ALL devices on the network
    
    SECURITY IMPLICATIONS:
    - Reveals hidden/stealth devices
    - MAC address → manufacturer (OUI lookup)
    - Foundation for ARP spoofing attacks
    
    ⚠️ Only use on YOUR network!
    """
    if not SCAPY_AVAILABLE:
        print("=== ARP Scan (showing code structure) ===\n")
        print("""
    # ARP scan the local network:
    from scapy.all import ARP, Ether, srp
    
    # Create ARP request inside Ethernet frame
    # Ether(dst="ff:ff:ff:ff:ff:ff") = broadcast to everyone
    # ARP(pdst="192.168.1.0/24") = "Who has these IPs?"
    arp_request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst="192.168.1.0/24")
    
    # Send and receive responses
    answered, unanswered = srp(arp_request, timeout=2, verbose=0)
    
    for sent, received in answered:
        print(f"IP: {received.psrc}  MAC: {received.hwsrc}")
        """)
        return []
    
    print(f"\n=== ARP Scan: {network} ===\n")
    
    # Craft ARP request
    # Ether: Ethernet frame, dst=broadcast
    # ARP: ARP request for the network range
    arp_request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
    
    # srp = send/receive at Layer 2 (Ethernet)
    answered, unanswered = srp(arp_request, timeout=timeout, verbose=0)
    
    hosts = []
    print(f"  {'IP Address':<18} {'MAC Address':<20} {'Manufacturer'}")
    print(f"  {'-'*18} {'-'*20} {'-'*20}")
    
    for sent, received in answered:
        ip = received.psrc
        mac = received.hwsrc
        # First 3 octets of MAC = manufacturer (OUI)
        manufacturer = mac[:8].upper()  # Simplified; real tools use OUI database
        hosts.append({"ip": ip, "mac": mac})
        print(f"  {ip:<18} {mac:<20} {manufacturer}")
    
    print(f"\n  Discovered {len(hosts)} hosts")
    return hosts


# ============================================================
# 4. ICMP OPERATIONS — Ping, Traceroute, and More
# ============================================================

def scapy_ping(target: str, count: int = 4, timeout: float = 2.0):
    """
    ICMP Ping using Scapy.
    
    Unlike the system 'ping' command, Scapy gives us full control
    over every field in the ICMP packet.
    
    ⚠️ Requires admin/root privileges!
    """
    if not SCAPY_AVAILABLE:
        print("=== Scapy ICMP Ping (showing code) ===\n")
        print("""
    # Custom ping with Scapy:
    for i in range(4):
        pkt = IP(dst="target") / ICMP(id=1234, seq=i)
        reply = sr1(pkt, timeout=2, verbose=0)
        if reply:
            rtt = (reply.time - pkt.sent_time) * 1000
            print(f"Reply from {reply.src}: time={rtt:.1f}ms ttl={reply.ttl}")
        """)
        return
    
    print(f"\n=== Ping: {target} ===\n")
    
    for i in range(count):
        # Craft ICMP Echo Request
        pkt = IP(dst=target) / ICMP(id=1234, seq=i)
        
        start_time = time.time()
        reply = sr1(pkt, timeout=timeout, verbose=0)
        rtt = (time.time() - start_time) * 1000
        
        if reply:
            print(f"  Reply from {reply.src}: "
                  f"bytes={len(reply)} time={rtt:.1f}ms ttl={reply.ttl}")
        else:
            print(f"  Request timed out")
        
        time.sleep(0.5)


def scapy_traceroute(target: str, max_hops: int = 30, timeout: float = 2.0):
    """
    Traceroute implementation using Scapy.
    
    HOW TRACEROUTE WORKS:
    1. Send packet with TTL=1 → First router sends back "TTL exceeded"
    2. Send packet with TTL=2 → Second router sends back "TTL exceeded"
    3. Continue incrementing TTL until reaching destination
    4. Each "TTL exceeded" response reveals a router's IP
    
    This maps the entire network path to the target!
    
    ⚠️ Requires admin/root privileges!
    """
    if not SCAPY_AVAILABLE:
        print("=== Traceroute (showing code) ===\n")
        print("""
    # Traceroute with Scapy:
    for ttl in range(1, 31):
        pkt = IP(dst=target, ttl=ttl) / ICMP()
        reply = sr1(pkt, timeout=2, verbose=0)
        
        if reply is None:
            print(f"{ttl:>3}  *  (no response)")
        elif reply.type == 11:  # TTL exceeded
            print(f"{ttl:>3}  {reply.src}")
        elif reply.type == 0:   # Echo reply (destination reached)
            print(f"{ttl:>3}  {reply.src}  ← DESTINATION")
            break
        """)
        return
    
    print(f"\n=== Traceroute: {target} ===\n")
    
    for ttl in range(1, max_hops + 1):
        pkt = IP(dst=target, ttl=ttl) / ICMP()
        
        start_time = time.time()
        reply = sr1(pkt, timeout=timeout, verbose=0)
        rtt = (time.time() - start_time) * 1000
        
        if reply is None:
            print(f"  {ttl:>3}  *  (no response)")
        elif reply.type == 11:  # TTL exceeded (from intermediate router)
            try:
                import socket
                hostname = socket.gethostbyaddr(reply.src)[0]
            except Exception:
                hostname = ""
            print(f"  {ttl:>3}  {reply.src:<16}  {rtt:.1f}ms  {hostname}")
        elif reply.type == 0:  # Echo reply (reached destination)
            print(f"  {ttl:>3}  {reply.src:<16}  {rtt:.1f}ms  ← DESTINATION")
            break


# ============================================================
# 5. PACKET SNIFFING — Traffic Analysis
# ============================================================

def packet_sniffer(interface: str = None, count: int = 10, 
                   filter_str: str = None):
    """
    Network packet sniffer using Scapy.
    
    WHAT IS PACKET SNIFFING?
    Capturing and analyzing network traffic in real-time.
    
    USES IN ETHICAL HACKING:
    1. Detect cleartext credentials being sent
    2. Analyze malware communication patterns
    3. Identify suspicious network activity
    4. Verify encryption is working correctly
    5. Understand how protocols work
    
    BPF FILTERS (Berkeley Packet Filter):
    - "tcp port 80" → Only HTTP traffic
    - "icmp" → Only ping/ICMP
    - "host 192.168.1.1" → Only traffic to/from this IP  
    - "tcp port 80 and host 192.168.1.1" → Combine filters
    
    ⚠️ Packet sniffing on networks you don't own is ILLEGAL!
    ⚠️ Requires admin/root privileges!
    """
    if not SCAPY_AVAILABLE:
        print("=== Packet Sniffer (showing code) ===\n")
        print("""
    from scapy.all import sniff
    
    def analyze_packet(packet):
        '''Callback for each captured packet.'''
        if packet.haslayer(IP):
            src = packet[IP].src
            dst = packet[IP].dst
            proto = packet[IP].proto
            
            if packet.haslayer(TCP):
                sport = packet[TCP].sport
                dport = packet[TCP].dport
                print(f"TCP: {src}:{sport} → {dst}:{dport}")
                
                # Check for HTTP (cleartext!)
                if packet.haslayer(Raw):
                    payload = packet[Raw].load.decode('utf-8', errors='ignore')
                    if 'HTTP' in payload:
                        print(f"  ⚠️ HTTP traffic detected (unencrypted!)")
                    if 'password' in payload.lower():
                        print(f"  🚨 Possible password in cleartext!")
            
            elif packet.haslayer(UDP):
                if packet.haslayer(DNS):
                    if packet[DNS].qr == 0:  # Query
                        qname = packet[DNS].qd.qname.decode()
                        print(f"DNS Query: {qname}")
    
    # Start sniffing
    sniff(count=10, prn=analyze_packet, filter="tcp or udp")
        """)
        return
    
    print(f"\n=== Packet Sniffer ===")
    print(f"  Capturing {count} packets...")
    if filter_str:
        print(f"  Filter: {filter_str}")
    print()
    
    def analyze_packet(packet):
        """Analyze each captured packet."""
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        
        if packet.haslayer(IP):
            src = packet[IP].src
            dst = packet[IP].dst
            
            if packet.haslayer(TCP):
                sport = packet[TCP].sport
                dport = packet[TCP].dport
                flags = packet[TCP].flags
                print(f"  [{timestamp}] TCP {src}:{sport} → {dst}:{dport} "
                      f"[{flags}]")
                
            elif packet.haslayer(UDP):
                sport = packet[UDP].sport
                dport = packet[UDP].dport
                print(f"  [{timestamp}] UDP {src}:{sport} → {dst}:{dport}")
                
                if packet.haslayer(DNS):
                    dns = packet[DNS]
                    if dns.qr == 0 and dns.qd:  # Query
                        qname = dns.qd.qname.decode()
                        print(f"              DNS Query: {qname}")
            
            elif packet.haslayer(ICMP):
                icmp_type = packet[ICMP].type
                type_names = {0: "Echo Reply", 8: "Echo Request", 
                             11: "TTL Exceeded"}
                type_name = type_names.get(icmp_type, f"Type {icmp_type}")
                print(f"  [{timestamp}] ICMP {src} → {dst} [{type_name}]")
    
    try:
        packets = sniff(
            iface=interface,
            count=count,
            prn=analyze_packet,
            filter=filter_str,
            store=True
        )
        
        print(f"\n  Captured {len(packets)} packets")
        return packets
        
    except PermissionError:
        print("  ⚠️ Permission denied — run as admin/root!")
    except Exception as e:
        print(f"  Error: {e}")


# ============================================================
# 6. DNS OPERATIONS WITH SCAPY
# ============================================================

def scapy_dns_query(domain: str, dns_server: str = "8.8.8.8"):
    """
    Perform DNS queries using Scapy.
    
    Unlike socket.gethostbyname(), Scapy gives full control:
    - Choose DNS server
    - See the raw DNS response
    - Try DNS zone transfers
    - Detect DNS poisoning
    """
    if not SCAPY_AVAILABLE:
        print("=== DNS Query with Scapy (showing code) ===\n")
        print("""
    # DNS query for A record:
    dns_req = IP(dst="8.8.8.8") / UDP(dport=53) / \\
              DNS(rd=1, qd=DNSQR(qname="example.com", qtype="A"))
    
    response = sr1(dns_req, timeout=2, verbose=0)
    
    if response and response.haslayer(DNS):
        dns = response[DNS]
        print(f"Query: {domain}")
        print(f"Answers: {dns.ancount}")
        for i in range(dns.ancount):
            print(f"  {dns.an[i].rdata}")
        """)
        return
    
    print(f"\n=== DNS Query: {domain} ===")
    print(f"  Server: {dns_server}\n")
    
    # Craft DNS query
    dns_request = IP(dst=dns_server) / UDP(dport=53) / \
                  DNS(rd=1, qd=DNSQR(qname=domain, qtype="A"))
    
    response = sr1(dns_request, timeout=2, verbose=0)
    
    if response and response.haslayer(DNS):
        dns_resp = response[DNS]
        print(f"  Response code: {dns_resp.rcode}")
        print(f"  Answers: {dns_resp.ancount}")
        
        for i in range(dns_resp.ancount):
            answer = dns_resp.an[i]
            print(f"    {answer.rrname.decode()} → {answer.rdata} "
                  f"(TTL: {answer.ttl})")
    else:
        print("  No DNS response received")


# ============================================================
# 7. SAVING AND LOADING PACKET CAPTURES
# ============================================================

def pcap_operations():
    """
    Working with PCAP files (packet capture files).
    
    PCAP files contain recorded network traffic.
    Tools like Wireshark use this format.
    
    Uses in security:
    - Analyze captured traffic offline
    - Share evidence of attacks
    - Replay network conversations
    - Train IDS systems
    """
    if not SCAPY_AVAILABLE:
        print("=== PCAP Operations (showing code) ===\n")
        print("""
    from scapy.all import wrpcap, rdpcap, sniff
    
    # Capture and save to file:
    packets = sniff(count=100, filter="tcp port 80")
    wrpcap("capture.pcap", packets)
    
    # Read from file:
    saved_packets = rdpcap("capture.pcap")
    print(f"Loaded {len(saved_packets)} packets")
    
    # Analyze saved packets:
    for pkt in saved_packets:
        if pkt.haslayer(TCP):
            print(f"{pkt[IP].src}:{pkt[TCP].sport} → "
                  f"{pkt[IP].dst}:{pkt[TCP].dport}")
    
    # Filter loaded packets:
    http_packets = [p for p in saved_packets 
                    if p.haslayer(TCP) and 
                    (p[TCP].dport == 80 or p[TCP].sport == 80)]
        """)
        return
    
    print("\n=== PCAP Operations ===\n")
    print("  (Skipping live capture demo — requires admin privileges)")
    print("  See code comments for usage examples")


# ============================================================
# MAIN
# ============================================================

def main():
    """Run all Scapy demonstrations."""
    print("=" * 60)
    print("MODULE 05 — LESSON 03: Scapy Packet Crafting")
    print("=" * 60)
    print(f"\nScapy available: {SCAPY_AVAILABLE}")
    if not SCAPY_AVAILABLE:
        print("Running in display-only mode (showing code structures)\n")
    
    # 1. Packet crafting basics
    packet_crafting_basics()
    
    # 2. SYN Scan
    scapy_syn_scan("127.0.0.1", [22, 80, 443, 8080])
    
    # 3. ARP Scan
    arp_scan("192.168.1.0/24")
    
    # 4. ICMP operations
    scapy_ping("127.0.0.1", count=2)
    scapy_traceroute("8.8.8.8", max_hops=5)
    
    # 5. DNS
    scapy_dns_query("example.com")
    
    # 6. PCAP
    pcap_operations()
    
    print("\n" + "=" * 60)
    print("Lesson 03 Complete!")
    print("Key takeaways:")
    print("  - Scapy gives FULL control over network packets")
    print("  - SYN scans are the standard for port scanning")
    print("  - ARP scanning finds ALL hosts on local network")
    print("  - Packet sniffing reveals network activity")
    print("  - PCAP files preserve network evidence")
    print("  - ⚠️ Always use responsibly with authorization!")
    print("=" * 60)


if __name__ == "__main__":
    main()
