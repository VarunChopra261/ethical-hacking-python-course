"""
============================================================
MODULE 05 — LESSON 05: netaddr & netifaces
============================================================

NETADDR:
- IP address manipulation and calculation library
- CIDR notation, subnets, ranges, network math
- Essential for defining scan targets and scope

NETIFACES:
- Cross-platform network interface information
- Get IP addresses, netmasks, gateways
- Discover local network configuration

WHEN TO USE:
- Parsing and validating network ranges
- Calculating subnets for scanning scope
- Discovering local network configuration
- Building CIDR-aware tools

Install: pip install netaddr netifaces2
============================================================
"""

try:
    import netaddr
    from netaddr import IPAddress, IPNetwork, IPRange, IPSet
    NETADDR_AVAILABLE = True
except ImportError:
    NETADDR_AVAILABLE = False

try:
    import netifaces
    NETIFACES_AVAILABLE = True
except ImportError:
    NETIFACES_AVAILABLE = False

import socket


# ============================================================
# 1. NETADDR — IP Address Operations
# ============================================================

def ip_address_operations():
    """Working with IP addresses for scanning and scope management."""
    if not NETADDR_AVAILABLE:
        print("=== netaddr (not installed — pip install netaddr) ===\n")
        print("""
    from netaddr import IPAddress, IPNetwork
    
    ip = IPAddress('192.168.1.1')
    print(ip.version)      # 4
    print(ip.is_private())  # True
    print(ip.is_loopback()) # False
    print(int(ip))          # 3232235777 (integer representation)
    
    # Network operations
    network = IPNetwork('192.168.1.0/24')
    print(network.network)    # 192.168.1.0
    print(network.broadcast)  # 192.168.1.255
    print(network.netmask)    # 255.255.255.0
    print(network.size)       # 256
    print(list(network)[:5])  # First 5 IPs
        """)
        return
    
    print("=== IP Address Operations ===\n")
    
    # --- Basic IP operations ---
    ip = IPAddress('192.168.1.100')
    print(f"IP: {ip}")
    print(f"  Version:    IPv{ip.version}")
    print(f"  Is Private: {ip.is_private()}")
    print(f"  Is Loopback:{ip.is_loopback()}")
    print(f"  Integer:    {int(ip)}")
    print(f"  Binary:     {ip.bits()}")
    print(f"  Hex:        {hex(int(ip))}")
    
    # --- Network/CIDR operations ---
    print(f"\n--- CIDR Operations ---")
    network = IPNetwork('192.168.1.0/24')
    print(f"\nNetwork: {network}")
    print(f"  Network addr: {network.network}")
    print(f"  Broadcast:    {network.broadcast}")
    print(f"  Netmask:      {network.netmask}")
    print(f"  Hostmask:     {network.hostmask}")
    print(f"  Size:         {network.size} addresses")
    print(f"  First host:   {network.network + 1}")
    print(f"  Last host:    {network.broadcast - 1}")
    print(f"  Usable hosts: {network.size - 2}")
    
    # Check if IP is in network (scope validation!)
    target = IPAddress('192.168.1.50')
    in_scope = target in network
    print(f"\n  Is {target} in {network}? {in_scope}")
    
    out_of_scope = IPAddress('10.0.0.1')
    print(f"  Is {out_of_scope} in {network}? {out_of_scope in network}")
    
    # --- Subnet operations (for planning scans) ---
    print(f"\n--- Subnet Division ---")
    big_network = IPNetwork('10.0.0.0/16')
    print(f"\nDividing {big_network} into /24 subnets:")
    subnets = list(big_network.subnet(24))
    print(f"  Total /24 subnets: {len(subnets)}")
    print(f"  First 3: {subnets[:3]}")
    print(f"  Last 3:  {subnets[-3:]}")
    
    # --- IP Classification (recon) ---
    print(f"\n--- IP Classification ---")
    test_ips = [
        '192.168.1.1', '10.0.0.1', '172.16.0.1',    # Private
        '8.8.8.8', '1.1.1.1',                         # Public
        '127.0.0.1',                                    # Loopback
        '169.254.1.1',                                  # Link-local
        '224.0.0.1',                                    # Multicast
    ]
    
    for ip_str in test_ips:
        ip = IPAddress(ip_str)
        props = []
        if ip.is_private(): props.append("private")
        if ip.is_loopback(): props.append("loopback")
        if ip.is_link_local(): props.append("link-local")
        if ip.is_multicast(): props.append("multicast")
        if not props: props.append("public")
        print(f"  {ip_str:<18} → {', '.join(props)}")


def scope_management():
    """
    Using netaddr for penetration test scope management.
    
    Real-world scenario: Client gives you a scope document with
    network ranges. You need to validate that your tools only
    touch in-scope targets.
    """
    if not NETADDR_AVAILABLE:
        print("=== Scope Management (netaddr not installed) ===")
        return
    
    print("\n=== Scope Management ===\n")
    
    # Define scope (from client's scope document)
    in_scope = IPSet([
        IPNetwork('192.168.1.0/24'),
        IPNetwork('10.10.10.0/24'),
        IPNetwork('172.16.50.0/28'),
    ])
    
    out_of_scope = IPSet([
        IPNetwork('192.168.1.100/32'),  # Production DB – DO NOT TOUCH
        IPNetwork('192.168.1.200/32'),  # DNS server – fragile
    ])
    
    # Effective scope = in_scope minus exclusions
    effective_scope = in_scope - out_of_scope
    
    print(f"In-scope ranges: {len(in_scope)}")
    print(f"Exclusions:      {len(out_of_scope)}")
    print(f"Effective IPs:   {len(effective_scope)}")
    
    # Validate targets before scanning
    targets_to_check = [
        '192.168.1.50',   # Should be in scope
        '192.168.1.100',  # Should be EXCLUDED (production DB)
        '10.10.10.5',     # Should be in scope
        '8.8.8.8',        # Should be OUT of scope (Google DNS!)
    ]
    
    print(f"\n  {'Target':<20} {'Status'}")
    print(f"  {'-'*20} {'-'*20}")
    for target in targets_to_check:
        ip = IPAddress(target)
        if ip in effective_scope:
            print(f"  {target:<20} ✅ IN SCOPE")
        elif ip in out_of_scope:
            print(f"  {target:<20} ❌ EXCLUDED")
        else:
            print(f"  {target:<20} ❌ OUT OF SCOPE")


# ============================================================
# 2. NETIFACES — Local Network Discovery
# ============================================================

def discover_local_network():
    """
    Discover local network configuration using netifaces.
    
    This is the first step in ANY internal assessment:
    "What network am I on? What can I reach?"
    """
    if not NETIFACES_AVAILABLE:
        print("\n=== Local Network Discovery (netifaces not installed) ===\n")
        print("""
    import netifaces
    
    # List all network interfaces
    interfaces = netifaces.interfaces()
    print(f"Interfaces: {interfaces}")
    
    # Get details for each interface
    for iface in interfaces:
        addrs = netifaces.ifaddresses(iface)
        
        # AF_INET = IPv4
        if netifaces.AF_INET in addrs:
            for addr in addrs[netifaces.AF_INET]:
                print(f"Interface: {iface}")
                print(f"  IP:      {addr['addr']}")
                print(f"  Netmask: {addr['netmask']}")
    
    # Get default gateway
    gateways = netifaces.gateways()
    default_gw = gateways.get('default', {})
    if netifaces.AF_INET in default_gw:
        gw_ip, gw_iface = default_gw[netifaces.AF_INET][:2]
        print(f"Default Gateway: {gw_ip} (via {gw_iface})")
        """)
        return
    
    print("\n=== Local Network Discovery ===\n")
    
    # List all interfaces
    interfaces = netifaces.interfaces()
    print(f"Network Interfaces ({len(interfaces)}):\n")
    
    for iface in interfaces:
        addrs = netifaces.ifaddresses(iface)
        
        # Get IPv4 addresses
        if netifaces.AF_INET in addrs:
            for addr_info in addrs[netifaces.AF_INET]:
                ip = addr_info.get('addr', 'N/A')
                netmask = addr_info.get('netmask', 'N/A')
                broadcast = addr_info.get('broadcast', 'N/A')
                
                print(f"  {iface}:")
                print(f"    IPv4:      {ip}")
                print(f"    Netmask:   {netmask}")
                print(f"    Broadcast: {broadcast}")
                
                # Calculate network range
                if NETADDR_AVAILABLE and ip != 'N/A' and netmask != 'N/A':
                    try:
                        net = IPNetwork(f"{ip}/{netmask}")
                        print(f"    Network:   {net.network}/{net.prefixlen}")
                        print(f"    Hosts:     {net.size - 2}")
                    except Exception:
                        pass
                print()
    
    # Default gateway
    gateways = netifaces.gateways()
    default_gw = gateways.get('default', {})
    if netifaces.AF_INET in default_gw:
        gw_info = default_gw[netifaces.AF_INET]
        print(f"Default Gateway: {gw_info[0]} (via {gw_info[1]})")


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 60)
    print("MODULE 05 — LESSON 05: netaddr & netifaces")
    print("=" * 60)
    
    ip_address_operations()
    scope_management()
    discover_local_network()
    
    print("\n" + "=" * 60)
    print("Lesson 05 Complete!")
    print("Key takeaways:")
    print("  - netaddr handles all IP/CIDR calculations")
    print("  - Use IPSet for scope management (critical!)")
    print("  - netifaces discovers local network config")
    print("  - Always validate targets are in scope before scanning")
    print("=" * 60)


if __name__ == "__main__":
    main()
