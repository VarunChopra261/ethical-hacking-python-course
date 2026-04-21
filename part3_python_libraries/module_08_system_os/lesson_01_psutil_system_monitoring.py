"""
============================================================
MODULE 08 — System Interaction & Forensics with psutil
============================================================

WHAT IS PSUTIL?
- Cross-platform library for system and process information
- Python interface to OS system calls
- Works on Linux, Windows, macOS, BSD, Solaris

SECURITY USES:
1. Process monitoring (detect malicious processes)
2. Network connection monitoring (detect C2 communication)
3. System resource monitoring (detect crypto miners)
4. User/session monitoring (detect unauthorized access)
5. Disk/file monitoring (detect data exfiltration)
6. Incident response & forensics

Install: pip install psutil

⚠️ Some operations require admin/root privileges.
============================================================
"""

import os
import time
import json
from datetime import datetime

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
    print("⚠️ psutil not installed. Install: pip install psutil\n")


# ============================================================
# 1. PROCESS MONITORING
# ============================================================

def process_monitoring():
    """
    Monitor running processes for suspicious activity.
    
    WHAT SECURITY ANALYSTS LOOK FOR:
    - Unknown processes consuming high CPU/memory
    - Processes running from unusual locations (Temp, Downloads)
    - Processes with suspicious names (mimicking system processes)
    - Processes making network connections
    - Processes started by unexpected users
    """
    if not PSUTIL_AVAILABLE:
        print("=== Process Monitoring (psutil not installed) ===\n")
        print("""
    import psutil
    
    # List all running processes
    for proc in psutil.process_iter(['pid', 'name', 'username', 
                                      'cpu_percent', 'memory_percent']):
        info = proc.info
        print(f"PID: {info['pid']:<8} User: {info['username']:<20} "
              f"CPU: {info['cpu_percent']:.1f}%  Mem: {info['memory_percent']:.1f}%  "
              f"Name: {info['name']}")
        """)
        return
    
    print("=== Process Monitoring ===\n")
    
    # Get all processes with security-relevant info
    processes = []
    for proc in psutil.process_iter(['pid', 'name', 'username', 
                                      'cpu_percent', 'memory_percent',
                                      'status', 'create_time']):
        try:
            info = proc.info
            info['exe'] = proc.exe() if proc.pid != 0 else 'N/A'
            processes.append(info)
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
    
    print(f"  Total processes: {len(processes)}\n")
    
    # Top CPU consumers
    print("  Top 5 CPU Consumers:")
    by_cpu = sorted(processes, key=lambda p: p.get('cpu_percent', 0), reverse=True)[:5]
    print(f"  {'PID':<8} {'CPU%':<8} {'MEM%':<8} {'Name':<25} {'User'}")
    print(f"  {'-'*8} {'-'*8} {'-'*8} {'-'*25} {'-'*15}")
    for p in by_cpu:
        print(f"  {p['pid']:<8} {p.get('cpu_percent',0):<8.1f} "
              f"{p.get('memory_percent',0):<8.1f} {p.get('name',''):<25} "
              f"{p.get('username','N/A')}")
    
    # Top memory consumers
    print(f"\n  Top 5 Memory Consumers:")
    by_mem = sorted(processes, key=lambda p: p.get('memory_percent', 0), reverse=True)[:5]
    for p in by_mem:
        print(f"  {p['pid']:<8} {p.get('memory_percent',0):<8.1f}% "
              f"{p.get('name',''):<25}")


def detect_suspicious_processes():
    """
    Detect potentially suspicious processes.
    
    INDICATORS OF COMPROMISE (IOCs):
    1. Processes from temp directories
    2. Processes with names similar to system processes
    3. High resource usage without visible reason
    4. Processes making many network connections
    """
    if not PSUTIL_AVAILABLE:
        return
    
    print(f"\n=== Suspicious Process Detection ===\n")
    
    suspicious_locations = ['temp', 'tmp', 'downloads', 'appdata', 'desktop']
    suspicious_names = ['svchost', 'csrss', 'explorer']  # Common masquerade targets
    
    alerts = []
    
    for proc in psutil.process_iter(['pid', 'name', 'username']):
        try:
            exe_path = proc.exe().lower()
            name = proc.info['name'].lower()
            
            # Check: Process running from suspicious location
            for loc in suspicious_locations:
                if loc in exe_path and name not in ['chrome', 'firefox', 'code']:
                    alerts.append({
                        'type': 'Suspicious Location',
                        'pid': proc.pid,
                        'name': proc.info['name'],
                        'path': exe_path[:60],
                    })
                    break
            
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            continue
    
    if alerts:
        print(f"  ⚠️ Found {len(alerts)} suspicious indicators:\n")
        for a in alerts[:10]:
            print(f"    [{a['type']}] PID {a['pid']}: {a['name']}")
            print(f"      Path: {a['path']}")
    else:
        print(f"  ✅ No suspicious processes detected (basic check)")


# ============================================================
# 2. NETWORK CONNECTION MONITORING
# ============================================================

def network_connection_monitor():
    """
    Monitor active network connections.
    
    WHAT TO LOOK FOR:
    - Connections to unusual IP addresses
    - Connections on unusual ports
    - Processes making unexpected outbound connections
    - Listening ports you didn't expect
    - High volume of connections (possible C2 beaconing)
    """
    if not PSUTIL_AVAILABLE:
        print("\n=== Network Connection Monitor (psutil not installed) ===")
        return
    
    print(f"\n=== Network Connection Monitor ===\n")
    
    connections = psutil.net_connections(kind='inet')
    
    # Categorize connections
    listening = [c for c in connections if c.status == 'LISTEN']
    established = [c for c in connections if c.status == 'ESTABLISHED']
    
    print(f"  Total connections: {len(connections)}")
    print(f"  Listening: {len(listening)}")
    print(f"  Established: {len(established)}")
    
    # Listening ports (your attack surface!)
    print(f"\n  Listening Ports (Attack Surface):")
    print(f"  {'Port':<8} {'Address':<20} {'PID':<8} {'Process'}")
    print(f"  {'-'*8} {'-'*20} {'-'*8} {'-'*20}")
    
    for conn in sorted(listening, key=lambda c: c.laddr.port if c.laddr else 0):
        try:
            proc_name = psutil.Process(conn.pid).name() if conn.pid else 'N/A'
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            proc_name = 'N/A'
        
        if conn.laddr:
            print(f"  {conn.laddr.port:<8} {conn.laddr.ip:<20} "
                  f"{conn.pid or 'N/A':<8} {proc_name}")
    
    # Established connections
    if established:
        print(f"\n  Active Connections:")
        print(f"  {'Local':<22} {'Remote':<22} {'PID':<8} {'Process'}")
        print(f"  {'-'*22} {'-'*22} {'-'*8} {'-'*20}")
        
        for conn in established[:15]:
            try:
                proc_name = psutil.Process(conn.pid).name() if conn.pid else 'N/A'
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = 'N/A'
            
            local = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else 'N/A'
            remote = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else 'N/A'
            print(f"  {local:<22} {remote:<22} "
                  f"{conn.pid or 'N/A':<8} {proc_name}")


# ============================================================
# 3. SYSTEM INFORMATION GATHERING
# ============================================================

def system_info_gathering():
    """
    Gather comprehensive system information.
    
    This is what attackers collect during post-exploitation:
    - System specs (plan resource-intensive attacks)
    - User accounts (escalation targets)
    - Network config (lateral movement planning)
    - Running services (attack surface)
    """
    if not PSUTIL_AVAILABLE:
        return
    
    print(f"\n=== System Information ===\n")
    
    import platform
    
    # System info
    print(f"  OS:         {platform.system()} {platform.release()}")
    print(f"  Version:    {platform.version()}")
    print(f"  Machine:    {platform.machine()}")
    print(f"  Processor:  {platform.processor()}")
    print(f"  Hostname:   {platform.node()}")
    
    # CPU
    print(f"\n  CPU:")
    print(f"    Cores (physical): {psutil.cpu_count(logical=False)}")
    print(f"    Cores (logical):  {psutil.cpu_count(logical=True)}")
    print(f"    Usage:            {psutil.cpu_percent(interval=1)}%")
    
    # Memory
    mem = psutil.virtual_memory()
    print(f"\n  Memory:")
    print(f"    Total:     {mem.total / (1024**3):.1f} GB")
    print(f"    Used:      {mem.used / (1024**3):.1f} GB ({mem.percent}%)")
    print(f"    Available: {mem.available / (1024**3):.1f} GB")
    
    # Disk
    print(f"\n  Disks:")
    for part in psutil.disk_partitions():
        try:
            usage = psutil.disk_usage(part.mountpoint)
            print(f"    {part.device}: {usage.total/(1024**3):.1f}GB "
                  f"({usage.percent}% used) [{part.fstype}]")
        except PermissionError:
            print(f"    {part.device}: Access denied")
    
    # Boot time
    boot_time = datetime.fromtimestamp(psutil.boot_time())
    print(f"\n  Boot time: {boot_time.strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Users
    print(f"\n  Logged in users:")
    for user in psutil.users():
        print(f"    {user.name} (terminal: {user.terminal or 'N/A'}, "
              f"since: {datetime.fromtimestamp(user.started).strftime('%H:%M')})")


# ============================================================
# 4. REAL-TIME MONITORING (SIMPLE IDS)
# ============================================================

def simple_process_ids(duration: int = 10):
    """
    Simple Intrusion Detection — Monitor for new processes.
    
    A basic IDS that watches for:
    - New processes starting
    - New network connections
    - Unusual resource spikes
    
    Real IDS solutions are MUCH more sophisticated, but this
    demonstrates the fundamental concept.
    """
    if not PSUTIL_AVAILABLE:
        return
    
    print(f"\n=== Simple Process Monitor (IDS) ===")
    print(f"  Monitoring for {duration} seconds...\n")
    
    # Snapshot current processes
    known_pids = set(psutil.pids())
    print(f"  Baseline: {len(known_pids)} processes\n")
    
    start_time = time.time()
    new_processes = []
    
    while time.time() - start_time < duration:
        current_pids = set(psutil.pids())
        new_pids = current_pids - known_pids
        
        for pid in new_pids:
            try:
                proc = psutil.Process(pid)
                info = {
                    'pid': pid,
                    'name': proc.name(),
                    'user': proc.username(),
                    'time': datetime.now().strftime('%H:%M:%S'),
                }
                new_processes.append(info)
                print(f"  [NEW] PID {pid}: {info['name']} "
                      f"(user: {info['user']}) at {info['time']}")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        known_pids = current_pids
        time.sleep(1)
    
    print(f"\n  Monitoring complete. New processes detected: {len(new_processes)}")


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 60)
    print("MODULE 08 — System Interaction & Forensics")
    print("=" * 60)
    
    process_monitoring()
    detect_suspicious_processes()
    network_connection_monitor()
    system_info_gathering()
    simple_process_ids(duration=5)
    
    print("\n" + "=" * 60)
    print("Module 08 Complete!")
    print("Key takeaways:")
    print("  - psutil provides deep system visibility")
    print("  - Monitor processes for IOCs")
    print("  - Track network connections for C2 detection")
    print("  - System info is key for post-exploitation")
    print("  - Real-time monitoring enables basic IDS")
    print("=" * 60)


if __name__ == "__main__":
    main()
