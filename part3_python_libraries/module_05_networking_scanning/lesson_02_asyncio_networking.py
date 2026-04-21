"""
============================================================
MODULE 05 — LESSON 02: Asyncio Networking for Ethical Hacking
============================================================

WHAT IS ASYNCIO?
- Python's built-in asynchronous I/O framework
- Allows thousands of concurrent network operations in a SINGLE thread
- Event loop manages all operations cooperatively

HOW IT WORKS INTERNALLY:
- Uses an event loop that monitors file descriptors
- When a socket is waiting for data, other tasks run
- Non-blocking I/O — no thread context switching overhead
- Coroutines (async/await) pause and resume execution

WHEN TO USE IT:
- Scanning thousands of ports/hosts simultaneously
- High-volume web requests
- When threading is too heavy (10,000+ concurrent tasks)
- Real-time network monitoring

STRENGTHS:
- Extremely lightweight (no thread overhead)
- Can handle 100,000+ concurrent connections
- No GIL issues (single thread)
- Built into Python standard library

LIMITATIONS:
- Steeper learning curve than threading
- Libraries must be async-compatible
- Debugging can be tricky
- Not faster for CPU-bound tasks

SECURITY IMPLICATIONS:
- Massive scanning capability (be careful with scope!)
- Can overwhelm target networks (rate limiting is crucial)
- Async DNS resolution can reveal network topology quickly
============================================================
"""

import asyncio
import socket
import time
import sys
from datetime import datetime

# ============================================================
# 1. ASYNCIO FUNDAMENTALS FOR SECURITY
# ============================================================

async def asyncio_basics():
    """
    Understanding async/await in the context of security tools.
    
    ANALOGY:
    Threading = Having multiple people making phone calls
    Asyncio   = One person making calls, but while waiting 
                on hold for one call, starting another call
    
    In security scanning:
    - We spend 99% of time WAITING for network responses
    - asyncio lets us send thousands of probes while waiting
    """
    print("=== Asyncio Basics ===\n")
    
    # Simple coroutine demonstration
    async def probe_target(target_id: int, delay: float):
        """Simulate a network probe with variable response time."""
        print(f"  [→] Starting probe #{target_id}")
        await asyncio.sleep(delay)  # Simulates network wait
        print(f"  [←] Probe #{target_id} completed ({delay}s)")
        return f"Target {target_id}: responded"
    
    # Run probes SEQUENTIALLY (slow!)
    print("Sequential execution:")
    start = time.time()
    for i in range(5):
        await probe_target(i, 0.5)
    seq_time = time.time() - start
    print(f"  Total time: {seq_time:.2f}s\n")
    
    # Run probes CONCURRENTLY (fast!)
    print("Concurrent execution:")
    start = time.time()
    tasks = [probe_target(i, 0.5) for i in range(5)]
    results = await asyncio.gather(*tasks)
    conc_time = time.time() - start
    print(f"  Total time: {conc_time:.2f}s")
    print(f"  Speedup: {seq_time/conc_time:.1f}x faster!")


# ============================================================
# 2. HIGH-PERFORMANCE ASYNC PORT SCANNER
# ============================================================

async def async_scan_port(host: str, port: int, 
                          timeout: float = 1.0,
                          semaphore: asyncio.Semaphore = None) -> dict:
    """
    Scan a single port asynchronously.
    
    Uses asyncio.open_connection() which is the async equivalent
    of socket.connect(). The event loop handles the waiting.
    
    The semaphore limits concurrent connections to prevent
    overwhelming the target or running out of file descriptors.
    """
    result = {"port": port, "state": "closed", "service": ""}
    
    # Use semaphore to limit concurrent connections
    if semaphore:
        async with semaphore:
            return await _do_scan(host, port, timeout, result)
    else:
        return await _do_scan(host, port, timeout, result)


async def _do_scan(host, port, timeout, result):
    """Internal scan function."""
    try:
        # asyncio.open_connection is the async version of socket.connect
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout
        )
        
        result["state"] = "open"
        
        # Try to get service name
        try:
            result["service"] = socket.getservbyport(port, 'tcp')
        except OSError:
            result["service"] = "unknown"
        
        # Try banner grab
        try:
            # Some services send banner on connect
            banner_data = await asyncio.wait_for(
                reader.read(1024),
                timeout=1.0
            )
            if banner_data:
                result["banner"] = banner_data.decode('utf-8', errors='replace').strip()[:100]
        except asyncio.TimeoutError:
            pass
        
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        
    except asyncio.TimeoutError:
        result["state"] = "filtered"
    except ConnectionRefusedError:
        result["state"] = "closed"
    except OSError:
        result["state"] = "error"
    
    return result


async def async_port_scanner(target: str, start_port: int = 1,
                              end_port: int = 1024,
                              max_concurrent: int = 500,
                              timeout: float = 1.0):
    """
    High-performance async port scanner.
    
    Can scan 65,535 ports in under 30 seconds with proper settings!
    
    KEY CONCEPT — Semaphore:
    Without limiting concurrent connections, we'd try to open
    65,535 sockets simultaneously, which would:
    1. Crash our machine (file descriptor limit)
    2. Overwhelm the target (looks like DoS attack)
    3. Get us blocked by IDS/IPS
    
    The semaphore acts as a "traffic light" — only N connections
    proceed at once, the rest wait.
    
    ⚠️ ONLY scan authorized targets!
    """
    print(f"\n{'='*55}")
    print(f" Async Port Scanner")
    print(f"{'='*55}")
    print(f" Target:      {target}")
    print(f" Ports:       {start_port}-{end_port}")
    print(f" Concurrent:  {max_concurrent}")
    print(f" Timeout:     {timeout}s")
    print(f" Started:     {datetime.now().strftime('%H:%M:%S')}")
    print(f"{'='*55}\n")
    
    # Semaphore limits concurrent connections
    semaphore = asyncio.Semaphore(max_concurrent)
    
    start_time = time.time()
    
    # Create ALL scan tasks
    tasks = [
        async_scan_port(target, port, timeout, semaphore)
        for port in range(start_port, end_port + 1)
    ]
    
    # Run all tasks concurrently (semaphore limits actual concurrency)
    results = await asyncio.gather(*tasks, return_exceptions=True)
    
    elapsed = time.time() - start_time
    
    # Filter results
    open_ports = [r for r in results if isinstance(r, dict) and r["state"] == "open"]
    filtered_ports = [r for r in results if isinstance(r, dict) and r["state"] == "filtered"]
    
    # Display results
    if open_ports:
        print(f"{'PORT':<10} {'STATE':<12} {'SERVICE':<15} {'BANNER'}")
        print(f"{'-'*10} {'-'*12} {'-'*15} {'-'*30}")
        for p in sorted(open_ports, key=lambda x: x["port"]):
            banner = p.get("banner", "")[:30] if p.get("banner") else ""
            print(f"{p['port']:<10} {p['state']:<12} {p['service']:<15} {banner}")
    
    print(f"\n{'='*55}")
    print(f" Scan Complete!")
    print(f" Duration:    {elapsed:.2f} seconds")
    print(f" Rate:        {(end_port-start_port+1)/elapsed:.0f} ports/second")
    print(f" Open:        {len(open_ports)}")
    print(f" Filtered:    {len(filtered_ports)}")
    print(f" Closed:      {end_port-start_port+1-len(open_ports)-len(filtered_ports)}")
    print(f"{'='*55}")
    
    return open_ports


# ============================================================
# 3. ASYNC HOST DISCOVERY (PING SWEEP)
# ============================================================

async def async_host_discovery(network_prefix: str, 
                                start: int = 1, end: int = 254,
                                timeout: float = 1.0):
    """
    Discover alive hosts on a network using async TCP probes.
    
    WHY TCP INSTEAD OF ICMP PING?
    - ICMP requires raw sockets (needs admin/root)
    - Many firewalls block ICMP
    - TCP probes to common ports are more reliable
    - We can do it purely in Python without special privileges
    
    Common probe ports:
    - 80 (HTTP) — almost always open on servers
    - 443 (HTTPS) — same
    - 22 (SSH) — common on Linux
    - 445 (SMB) — common on Windows
    
    ⚠️ Only use on YOUR network or authorized targets!
    """
    print(f"\n=== Host Discovery: {network_prefix}.{start}-{end} ===\n")
    
    probe_ports = [80, 443, 22, 445]  # Common ports to probe
    alive_hosts = []
    semaphore = asyncio.Semaphore(100)
    
    async def check_host(ip: str):
        """Check if a host is alive by probing common ports."""
        async with semaphore:
            for port in probe_ports:
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, port),
                        timeout=timeout
                    )
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                    return (ip, True, port)
                except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                    continue
            return (ip, False, None)
    
    # Create tasks for all IPs
    tasks = [
        check_host(f"{network_prefix}.{i}")
        for i in range(start, end + 1)
    ]
    
    start_time = time.time()
    results = await asyncio.gather(*tasks)
    elapsed = time.time() - start_time
    
    for ip, is_alive, port in results:
        if is_alive:
            alive_hosts.append((ip, port))
            print(f"  [ALIVE] {ip} (responded on port {port})")
    
    print(f"\n  Scan completed in {elapsed:.2f}s")
    print(f"  Hosts alive: {len(alive_hosts)}/{end-start+1}")
    
    return alive_hosts


# ============================================================
# 4. ASYNC DNS RESOLVER (SUBDOMAIN ENUMERATION)
# ============================================================

async def async_dns_resolver(domain: str, wordlist: list = None):
    """
    Asynchronous subdomain enumeration via DNS resolution.
    
    HOW SUBDOMAIN ENUMERATION WORKS:
    1. Take a list of common subdomain names (wordlist)
    2. Prepend each to the target domain
    3. Try DNS resolution
    4. If it resolves → subdomain exists!
    
    WHY ASYNC:
    - A wordlist might have 100,000+ entries
    - Each DNS query takes ~0.1-1 second
    - Sequential: 100,000 × 0.5s = ~14 hours
    - Async (500 concurrent): ~100 seconds!
    
    ⚠️ Only enumerate domains you're authorized to test!
    """
    if wordlist is None:
        # Common subdomain prefixes (real tools use 100k+ wordlists)
        wordlist = [
            "www", "mail", "ftp", "admin", "blog", "dev", "staging",
            "api", "app", "test", "portal", "vpn", "remote", "cdn",
            "static", "media", "images", "docs", "wiki", "git",
            "jenkins", "ci", "monitor", "grafana", "elastic",
            "kibana", "prometheus", "status", "beta", "alpha",
            "internal", "intranet", "extranet", "backup", "db",
            "mysql", "postgres", "redis", "mongo", "smtp", "pop",
            "imap", "ns1", "ns2", "dns", "mx", "webmail"
        ]
    
    print(f"\n=== Async Subdomain Enumeration: {domain} ===")
    print(f"  Wordlist size: {len(wordlist)}\n")
    
    found_subdomains = []
    semaphore = asyncio.Semaphore(50)  # Limit concurrent DNS queries
    
    async def resolve_subdomain(subdomain: str):
        """Try to resolve a single subdomain."""
        full_domain = f"{subdomain}.{domain}"
        async with semaphore:
            try:
                loop = asyncio.get_event_loop()
                # Run DNS resolution in executor (socket.gethostbyname is blocking)
                result = await asyncio.wait_for(
                    loop.run_in_executor(
                        None, socket.gethostbyname, full_domain
                    ),
                    timeout=3.0
                )
                return (full_domain, result)
            except (socket.gaierror, asyncio.TimeoutError):
                return (full_domain, None)
    
    tasks = [resolve_subdomain(sub) for sub in wordlist]
    
    start_time = time.time()
    results = await asyncio.gather(*tasks)
    elapsed = time.time() - start_time
    
    for domain_name, ip in results:
        if ip:
            found_subdomains.append((domain_name, ip))
            print(f"  [FOUND] {domain_name:<40} → {ip}")
    
    print(f"\n  Enumeration completed in {elapsed:.2f}s")
    print(f"  Subdomains found: {len(found_subdomains)}/{len(wordlist)}")
    
    return found_subdomains


# ============================================================
# 5. ASYNC RATE-LIMITED SCANNER
# ============================================================

async def rate_limited_scanner(target: str, ports: list,
                                rate: float = 100):
    """
    Rate-limited async scanner to avoid detection.
    
    WHY RATE LIMITING MATTERS:
    1. IDS/IPS detect fast scans (threshold-based detection)
    2. Overwhelming targets is unprofessional and may violate scope
    3. Some services crash under heavy connection attempts
    4. Being stealthy is part of real-world pentesting
    
    RATE LIMITING STRATEGIES:
    - Fixed delay between probes
    - Token bucket algorithm (burst-friendly)
    - Exponential backoff on errors
    
    Args:
        target: Target host
        ports: List of ports to scan
        rate: Maximum probes per second
    """
    print(f"\n=== Rate-Limited Scanner ===")
    print(f"  Target: {target}")
    print(f"  Ports: {len(ports)}")
    print(f"  Rate: {rate} probes/second\n")
    
    # Token bucket for rate limiting
    interval = 1.0 / rate  # Time between each probe
    open_ports = []
    
    start_time = time.time()
    
    for i, port in enumerate(ports):
        # Rate limiting: wait before each probe
        if i > 0:
            await asyncio.sleep(interval)
        
        result = await async_scan_port(target, port, timeout=1.0)
        
        if result["state"] == "open":
            open_ports.append(result)
            print(f"  [OPEN] {port}/tcp — {result.get('service', 'unknown')}")
    
    elapsed = time.time() - start_time
    actual_rate = len(ports) / elapsed if elapsed > 0 else 0
    
    print(f"\n  Completed in {elapsed:.2f}s")
    print(f"  Actual rate: {actual_rate:.1f} probes/second")
    print(f"  Open ports: {len(open_ports)}")
    
    return open_ports


# ============================================================
# MAIN
# ============================================================

async def async_main():
    """Run all async demonstrations."""
    print("=" * 60)
    print("MODULE 05 — LESSON 02: Asyncio Networking")
    print("=" * 60)
    
    # 1. Basics
    await asyncio_basics()
    
    # 2. Async port scanner (localhost — safe!)
    await async_port_scanner("127.0.0.1", 1, 100, 
                             max_concurrent=50, timeout=0.5)
    
    # 3. DNS resolver demo (uses a safe public domain)
    print("\n--- Subdomain Enumeration Demo ---")
    print("Note: Using example.com for safe demonstration")
    await async_dns_resolver("example.com", 
                             wordlist=["www", "mail", "ftp", "admin", "api"])
    
    print("\n" + "=" * 60)
    print("Lesson 02 Complete!")
    print("Key takeaways:")
    print("  - asyncio enables massive concurrent scanning")
    print("  - Semaphores control concurrency (prevent self-DoS)")
    print("  - Rate limiting is essential for stealth")
    print("  - Async DNS enumeration is incredibly fast")
    print("  - Always consider the impact on target systems")
    print("=" * 60)


def main():
    """Entry point — run the async event loop."""
    asyncio.run(async_main())


if __name__ == "__main__":
    main()
