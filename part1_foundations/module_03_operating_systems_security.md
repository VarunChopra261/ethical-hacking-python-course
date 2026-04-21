# Module 03: Operating Systems for Security
## Linux & Windows from a Hacker's Perspective

---

## 🎯 Learning Objectives

By the end of this module, you will:
- Understand Linux filesystem and permissions as attack/defense surfaces
- Know how processes, signals, and services work for exploitation and detection
- Understand the Linux networking stack for security testing
- Know where logs live and how to read them (forensics)
- Understand key Windows security concepts (registry, services, privileges)

---

## 3.1 Why OS Knowledge Matters

> **The operating system is the battlefield.** Every exploit runs on one, every defender protects one.

Whether you're:
- Escalating privileges after gaining access
- Analyzing a compromised system
- Writing security tools
- Auditing configurations

You MUST understand the OS deeply.

---

## 3.2 Linux — The Hacker's Primary OS

### Why Linux?

1. **Most servers run Linux** — You'll be attacking/defending Linux systems
2. **Kali Linux** — Primary ethical hacking distribution
3. **Open source** — You can see exactly how everything works
4. **Everything is a file** — Makes automation and scripting natural
5. **Powerful CLI** — Most hacking tools are command-line

---

### 3.2.1 Filesystem Structure (Security View)

```
/
├── bin/          # Essential binaries (ls, cat, cp)
│                 # 🔍 Hackers: Check for SUID binaries here
├── boot/         # Bootloader files
│                 # 🔍 Hackers: Bootkits target this
├── dev/          # Device files
│                 # 🔍 Hackers: /dev/null, /dev/tcp for data exfil
├── etc/          # Configuration files ⚠️ GOLDMINE
│   ├── passwd    # User accounts (readable by everyone!)
│   ├── shadow    # Password hashes (root only) ← TARGET
│   ├── sudoers   # Who can use sudo ← TARGET
│   ├── crontab   # Scheduled tasks ← Persistence mechanism
│   ├── ssh/      # SSH server configuration
│   └── hosts     # Static DNS entries ← DNS spoofing
├── home/         # User home directories
│   └── user/
│       ├── .bash_history    # Command history ← Secrets!
│       ├── .ssh/            # SSH keys ← Access keys!
│       └── .config/         # App configs ← Credentials!
├── opt/          # Optional software
├── proc/         # Process information (virtual filesystem)
│                 # 🔍 Hackers: /proc/self/environ for secrets
├── root/         # Root's home directory ← Ultimate target
├── tmp/          # Temporary files (world-writable!) ← Drop zone
├── usr/          # User programs
│   └── bin/      # More binaries
│       └── /sbin/  # System binaries (admin tools)
├── var/          
│   ├── log/      # Log files ← Forensics goldmine
│   ├── www/      # Web server files ← Web shells
│   └── tmp/      # More temp files
└── mnt/          # Mount points
```

### 3.2.2 File Permissions — The First Line of Defense

```
$ ls -la /etc/passwd
-rw-r--r-- 1 root root 2048 Jan 15 10:30 /etc/passwd
│││ │││ │││   │    │
│││ │││ │││   │    └── Group owner
│││ │││ │││   └── File owner
│││ │││ ││└── Others: read
│││ │││ │└─── Others: no write
│││ │││ └──── Others: no execute
│││ ││└────── Group: read
│││ │└─────── Group: no write
│││ └──────── Group: no execute
││└────────── Owner: read
│└─────────── Owner: write
└──────────── Owner: no execute (not a script/binary)
```

**Permission Numbers:**
```
r (read)    = 4
w (write)   = 2
x (execute) = 1

Examples:
  rwxr-xr-x = 755 (owner: all, group: read+exec, others: read+exec)
  rw-r--r-- = 644 (owner: read+write, group: read, others: read)
  rwx------ = 700 (owner: all, nobody else)
```

### Special Permissions — The Security Risks

#### SUID (Set User ID) — ⚠️ MAJOR SECURITY CONCERN

```
$ ls -la /usr/bin/passwd
-rwsr-xr-x 1 root root 68208 /usr/bin/passwd
   ^
   └── 's' instead of 'x' = SUID bit set

Meaning: When ANY user runs this program, it runs AS ROOT.

Normal use: /usr/bin/passwd needs root to modify /etc/shadow
Security risk: If a SUID binary has a vulnerability, 
               ANY user can exploit it to become root!
```

**Finding SUID binaries (privilege escalation technique):**
```bash
# One of the FIRST things hackers run after gaining access:
find / -perm -4000 -type f 2>/dev/null

# Common SUID abuse examples:
# find, vi/vim, python, perl, nmap (old versions)
# Check GTFOBins (gtfobins.github.io) for exploitation techniques
```

#### SGID (Set Group ID)
```
-rwxr-sr-x = SGID on file (runs with group's permissions)
drwxr-sr-x = SGID on directory (new files inherit group)
```

#### Sticky Bit
```
drwxrwxrwt = Sticky bit on /tmp
             Everyone can create files, but only owners can delete their own
```

### 3.2.3 Users & Privileges

```
User ID (UID):
  0     = root (GOD MODE — full system access)
  1-999 = System/service accounts
  1000+ = Regular users

Key files:
  /etc/passwd  — User accounts (publicly readable)
  /etc/shadow  — Password hashes (root only)
  /etc/group   — Group memberships
  /etc/sudoers — Sudo permissions
```

**Reading /etc/passwd (everyone can read this!):**
```
root:x:0:0:root:/root:/bin/bash
│    │ │ │  │     │      │
│    │ │ │  │     │      └── Login shell
│    │ │ │  │     └── Home directory  
│    │ │ │  └── Full name (GECOS)
│    │ │ └── Primary group ID
│    │ └── User ID (0 = root)
│    └── Password (x = stored in /etc/shadow)
└── Username
```

**Reading /etc/shadow (root only — the target!):**
```
user:$6$salt$hash:18000:0:99999:7:::
│     │  │    │
│     │  │    └── Hashed password
│     │  └── Salt (random data added before hashing)
│     └── Hash algorithm ($6$ = SHA-512, $5$ = SHA-256, $1$ = MD5)
└── Username
```

### 3.2.4 Processes & Signals

**Viewing processes (security perspective):**
```bash
# All running processes
ps aux

# Hacker's first look:
# - What services are running?
# - Any processes running as root unnecessarily?
# - Any suspicious processes?
# - Can we inject into any process?

# Real-time monitoring
top
htop

# Process tree (who spawned what)
pstree -p
```

**Important signals:**
| Signal | Number | Effect | Security Use |
|--------|--------|--------|-------------|
| SIGHUP | 1 | Hangup | Reload configs |
| SIGINT | 2 | Interrupt (Ctrl+C) | Stop process |
| SIGKILL | 9 | Force kill | Terminate malicious process |
| SIGTERM | 15 | Graceful stop | Standard shutdown |
| SIGSTOP | 19 | Pause | Freeze process for analysis |

### 3.2.5 Networking Stack

**Network interfaces:**
```bash
ip addr show          # Modern way
ifconfig              # Legacy way

# Hacker looks for:
# - Multiple network interfaces (pivoting opportunity!)
# - VPN/tunnel interfaces (tun0, tap0)
# - Docker interfaces (docker0)
```

**Connections:**
```bash
# Show all connections
ss -tunapl            # Modern way
netstat -tunapl       # Legacy way

# Hacker's interpretation:
# t = TCP, u = UDP, n = numeric, a = all, p = process, l = listening

# What's listening?
ss -tlnp

# Who's connected?
ss -tnp
```

**Routing:**
```bash
ip route show

# Hacker sees:
# - Default gateway (potential MITM target)
# - Network segments (what else is reachable?)
# - VPN routes (can we reach internal networks?)
```

**Firewall (iptables/nftables):**
```bash
# View rules
iptables -L -n -v
nft list ruleset

# Hacker wants to know:
# - What's allowed in?
# - What's allowed out? (for reverse shells)
# - Any rules that can be bypassed?
```

### 3.2.6 Logs & Auditing — The Forensics Trail

```
/var/log/
├── syslog / messages    # General system log
├── auth.log             # Authentication events ← Login attempts!
├── kern.log             # Kernel messages
├── secure               # Security events (RHEL/CentOS)
├── apache2/             # Web server logs
│   ├── access.log       # Every HTTP request ← Attack evidence!
│   └── error.log        # Errors and warnings
├── nginx/               # Nginx logs
├── mysql/               # Database logs
├── cron.log             # Scheduled task execution
├── lastlog              # Last login for each user
├── wtmp                 # Login records (binary — use 'last')
└── btmp                 # Failed logins (use 'lastb')
```

**Log analysis commands:**
```bash
# Recent authentication events
tail -f /var/log/auth.log

# Failed SSH login attempts
grep "Failed password" /var/log/auth.log

# Successful logins
grep "Accepted" /var/log/auth.log

# Suspicious sudo activity
grep "sudo:" /var/log/auth.log

# Web attack patterns
grep "UNION SELECT" /var/log/apache2/access.log
grep "<script>" /var/log/apache2/access.log
```

---

## 3.3 Windows Security Concepts

### 3.3.1 The Windows Registry — Configuration Database

```
HKEY_LOCAL_MACHINE (HKLM)     # System-wide settings
├── SOFTWARE                   # Installed programs
│   └── Microsoft\Windows\     # Windows settings
│       └── CurrentVersion\    
│           └── Run\           # ← Programs that start at boot
│                                   (Malware LOVES this key!)
├── SYSTEM                     # Hardware & drivers
│   └── CurrentControlSet\
│       └── Services\          # ← Windows services
│           └── [ServiceName]  #    (Backdoor services hide here)
└── SAM                        # Security Account Manager
                               # ← Password hashes stored here!

HKEY_CURRENT_USER (HKCU)      # Current user settings
├── SOFTWARE\Microsoft\
│   └── Windows\CurrentVersion\
│       └── Run\               # ← User-specific startup programs
└── Environment\               # ← Environment variables
```

**Why hackers care about the registry:**
1. **Persistence**: Add entries to `Run` keys = survive reboot
2. **Credential theft**: SAM database contains password hashes
3. **Configuration**: Disable security features
4. **Evidence**: Registry contains massive forensic artifacts

### 3.3.2 Windows Services

```
Services are background processes that run automatically.

Hacker's perspective:
- Each service runs under a specific account (SYSTEM, LOCAL SERVICE, etc.)
- SYSTEM account = God mode on Windows
- Vulnerable services running as SYSTEM = instant privilege escalation

Common targets:
- Services with weak permissions
- Services with unquoted paths (opportunity for hijacking)
- Services running outdated software
```

**Unquoted Service Path vulnerability example:**
```
Service path: C:\Program Files\My App\service.exe

Windows tries to execute in this order:
  1. C:\Program.exe
  2. C:\Program Files\My.exe  
  3. C:\Program Files\My App\service.exe

If you can write to C:\ or C:\Program Files\,
you can get YOUR code executed as SYSTEM!
```

### 3.3.3 Windows Privilege Model

```
┌─────────────────────────────────────────┐
│            SYSTEM (NT AUTHORITY)         │  ← Most powerful
│         (More powerful than Admin!)      │
├─────────────────────────────────────────┤
│            ADMINISTRATORS               │  ← Full control
│         (But UAC limits them)           │
├─────────────────────────────────────────┤
│            STANDARD USERS               │  ← Limited access
├─────────────────────────────────────────┤
│            GUESTS                       │  ← Minimal access
└─────────────────────────────────────────┘
```

**User Account Control (UAC):**
```
Even admin users don't get full privileges by default!

Normal process:  Admin → Medium Integrity → Limited powers
Elevated process: Admin → High Integrity → Full powers

UAC prompt: "Do you want to allow this app to make changes?"
  │
  └── Hackers look for UAC bypass techniques
      to escalate without the prompt appearing
```

### 3.3.4 Key Windows Security Features

| Feature | Purpose | Hacker Target? |
|---------|---------|---------------|
| **UAC** | Limit admin powers | UAC bypass techniques |
| **Windows Defender** | Antivirus | AV evasion techniques |
| **BitLocker** | Disk encryption | Cold boot attacks |
| **Windows Firewall** | Network filtering | Firewall bypass |
| **LSASS** | Credential storage | Mimikatz attacks |
| **Event Log** | Audit trail | Evidence of compromise |
| **AMSI** | Script scan interface | Bypass techniques |
| **PowerShell Logging** | Command logging | Obfuscation |

### 3.3.5 Windows Logs

```
Event Viewer locations:
├── Windows Logs\
│   ├── Application      # App events
│   ├── Security         # ← Logon/logoff, privilege use, audit
│   ├── System           # ← Service starts/stops, driver issues
│   └── Setup            # Installation events
└── Applications and Services Logs\
    └── Microsoft\Windows\
        ├── PowerShell\   # ← PowerShell execution (critical!)
        ├── Sysmon\       # ← Enhanced monitoring (if installed)
        └── TaskScheduler\ # ← Scheduled tasks

Critical Event IDs:
  4624 — Successful logon
  4625 — Failed logon ← Brute force detection
  4648 — Logon with explicit credentials
  4672 — Special privileges assigned ← Privilege escalation
  4688 — New process created ← Malware execution
  4698 — Scheduled task created ← Persistence
  7045 — New service installed ← Persistence
```

---

## 3.4 Common Privilege Escalation Techniques

### Linux Privilege Escalation Checklist

```
□ SUID/SGID binaries         (find / -perm -4000 2>/dev/null)
□ Writable /etc/passwd       (can add user with UID 0)
□ Sudo misconfigurations     (sudo -l — what can current user run?)
□ Cron jobs running as root  (check /etc/crontab, /var/spool/cron)
□ Writable cron scripts      (modify script that root runs)
□ Kernel vulnerabilities     (uname -a → search for CVEs)
□ Docker group membership    (docker run -v /:/host ...)
□ NFS misconfiguration       (no_root_squash = root access)
□ Writable PATH directories  (hijack commands)
□ Capabilities               (getcap -r / 2>/dev/null)
□ Writable service files     (modify service that runs as root)
□ Password reuse             (try found passwords for root/sudo)
```

### Windows Privilege Escalation Checklist

```
□ Unquoted service paths     (wmic service get name,pathname)
□ Writable service binaries  (icacls check on service executables)
□ AlwaysInstallElevated      (registry key = any MSI runs as SYSTEM)
□ Stored credentials         (cmdkey /list)
□ Scheduled tasks            (schtasks /query)
□ UAC bypass                 (eventvwr, fodhelper methods)
□ DLL hijacking              (missing DLLs in privileged processes)
□ Token impersonation        (if SeImpersonatePrivilege enabled)
□ Kernel vulnerabilities     (systeminfo → search for CVEs)
□ Autologon credentials      (registry: Winlogon key)
□ Password files             (search for *.txt, *.xml, *.ini with passwords)
□ PowerShell history         (ConsoleHost_history.txt)
```

---

## 📝 Module Summary

| Concept | Security Relevance |
|---------|-------------------|
| **Linux File Permissions** | First barrier against unauthorized access |
| **SUID Binaries** | Common privilege escalation vector |
| **/etc/shadow** | Password hashes — the attacker's target |
| **Processes** | Understand what's running, find anomalies |
| **Network Stack** | See connections, identify attack paths |
| **Logs** | Evidence of attacks, forensic analysis |
| **Windows Registry** | Persistence, credential storage |
| **Windows Services** | Privilege escalation targets |
| **UAC** | Elevation barrier to bypass |

> 🧠 **Key Insight**: Operating system knowledge is what enables **post-exploitation**. Getting initial access is only the beginning — understanding the OS lets you escalate privileges, maintain persistence, and achieve your testing objectives.

---

*Next Module: [Module 04 — Python Foundations for Security](../part2_python_for_hacking/module_04_python_security_foundations.py)*
