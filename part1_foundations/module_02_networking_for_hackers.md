# Module 02: Computer Networking for Hackers
## Understanding Networks from an Attacker's Perspective

---

## 🎯 Learning Objectives

By the end of this module, you will:
- Understand how data travels across networks (from a hacker's perspective)
- Know the OSI model and where attacks happen at each layer
- Understand TCP/IP, DNS, HTTP/HTTPS deeply
- Know common ports, services, and what they reveal
- Understand firewalls, WAFs, IDS/IPS and how they're bypassed
- Be able to trace the path of a network attack step-by-step

---

## 2.1 Why Networking Matters for Hackers

> **If you don't understand networking, you can't hack anything.**

Every cyberattack travels across a network. Whether it's:
- Scanning a target's ports
- Injecting SQL into a web form
- Intercepting someone's traffic
- Pivoting from one compromised machine to another

**YOU MUST understand how data moves.** This module teaches networking not academically, but from the perspective of someone who wants to understand WHERE and HOW attacks occur.

---

## 2.2 The OSI Model — Mapped to Attacks

The OSI (Open Systems Interconnection) model describes how data moves in 7 layers. For hackers, **each layer is an attack surface**.

```
┌─────────────────────────────────────────────────────────────────────┐
│ LAYER │    NAME      │   ATTACKS AT THIS LAYER                      │
├───────┼──────────────┼──────────────────────────────────────────────┤
│   7   │ Application  │ XSS, SQLi, RCE, SSRF, XXE                   │
│   6   │ Presentation │ SSL stripping, crypto attacks                │
│   5   │ Session      │ Session hijacking, cookie theft              │
│   4   │ Transport    │ SYN flood, port scanning                     │
│   3   │ Network      │ IP spoofing, MITM, routing attacks           │
│   2   │ Data Link    │ ARP spoofing, MAC flooding                   │
│   1   │ Physical     │ Cable tapping, hardware implants             │
└───────┴──────────────┴──────────────────────────────────────────────┘
```

### Layer 7 — Application Layer (The Goldmine)

This is where **most modern attacks happen**. Web applications, APIs, email — they all live here.

**What lives here:**
- HTTP/HTTPS
- DNS
- FTP
- SMTP/IMAP
- SSH

**Common attacks:**
- **SQL Injection**: Manipulating database queries through user input
- **Cross-Site Scripting (XSS)**: Injecting malicious scripts into web pages
- **Remote Code Execution (RCE)**: Making a server execute your commands
- **Server-Side Request Forgery (SSRF)**: Making a server send requests on your behalf

**Why hackers love this layer**: It's the most exposed. Every website, every API, every app.

### Layer 4 — Transport Layer (TCP/UDP)

**What lives here:**
- TCP (Transmission Control Protocol) — reliable, ordered
- UDP (User Datagram Protocol) — fast, unreliable

**Common attacks:**
- **SYN Flood**: Overwhelming a server with half-open TCP connections
- **Port Scanning**: Discovering which services are running
- **UDP Flood**: Overwhelming with UDP packets

### Layer 3 — Network Layer (IP)

**What lives here:**
- IP addresses
- Routing
- ICMP (ping)

**Common attacks:**
- **IP Spoofing**: Faking your source IP address
- **Man-in-the-Middle (MITM)**: Intercepting traffic between two parties
- **Routing Attacks**: Manipulating how traffic flows

### Layer 2 — Data Link Layer

**What lives here:**
- MAC addresses
- ARP (Address Resolution Protocol)
- Switches

**Common attacks:**
- **ARP Spoofing**: Telling the network YOUR machine is the router (MITM on local network)
- **MAC Flooding**: Overwhelming a switch to make it act like a hub
- **VLAN Hopping**: Escaping network segmentation

---

## 2.3 The TCP/IP Model (What Actually Runs the Internet)

While the OSI model is theoretical, **TCP/IP is what actually powers every network**.

```
┌────────────────────┐
│   APPLICATION      │  HTTP, DNS, SSH, FTP
├────────────────────┤
│   TRANSPORT        │  TCP, UDP
├────────────────────┤
│   INTERNET         │  IP, ICMP, ARP
├────────────────────┤
│   NETWORK ACCESS   │  Ethernet, Wi-Fi
└────────────────────┘
```

### IP Addresses — Your Digital Address

**IPv4**: `192.168.1.100` (32 bits, ~4.3 billion addresses)
**IPv6**: `2001:0db8:85a3:0000:0000:8a2e:0370:7334` (128 bits, practically unlimited)

**Important IP ranges for hackers:**

| Range | Purpose | Hackable? |
|-------|---------|-----------|
| `10.0.0.0/8` | Private (large orgs) | Only if internal |
| `172.16.0.0/12` | Private (medium orgs) | Only if internal |
| `192.168.0.0/16` | Private (home/small) | Only if internal |
| `127.0.0.1` | Localhost (your machine) | Only your machine |
| Everything else | Public internet | With permission only |

### Subnets — Dividing Networks

```
Network:    192.168.1.0/24
               │         │
               │         └── /24 = subnet mask = 255.255.255.0
               │             = 256 addresses (192.168.1.0 - 192.168.1.255)
               │
               └── Network portion

Hacker perspective: If one machine on 192.168.1.x is compromised,
ALL machines on 192.168.1.x are potentially reachable.
```

---

## 2.4 TCP — The Backbone of Network Communication

### The TCP Three-Way Handshake

Every TCP connection starts with this:

```
     CLIENT                    SERVER
       │                         │
       │──── SYN ───────────────►│   "Hey, want to connect?"
       │                         │
       │◄─── SYN-ACK ───────────│   "Sure, I'm ready!"
       │                         │
       │──── ACK ───────────────►│   "Great, let's talk!"
       │                         │
       │    CONNECTION ESTABLISHED│
       │         (data flows)    │
```

### Why Hackers Care About the Handshake

**SYN Scan (Stealth Scan):**
```
     HACKER                    TARGET
       │                         │
       │──── SYN ───────────────►│   Port open?
       │                         │
       │◄─── SYN-ACK ───────────│   YES! Port is open!
       │                         │
       │──── RST ───────────────►│   "Nevermind!" (no full connection)
       │                         │
   Result: Hacker knows port is open without completing connection
           This is HARDER to detect in logs (hence "stealth")
```

**SYN Flood (DoS Attack):**
```
     ATTACKER                  TARGET
       │                         │
       │── SYN (fake IP #1) ───►│   Target allocates memory
       │── SYN (fake IP #2) ───►│   Target allocates more memory
       │── SYN (fake IP #3) ───►│   Target allocates more memory
       │── SYN (fake IP #N) ───►│   Target runs out of resources!
       │                         │
   Result: Target can't accept legitimate connections (Denial of Service)
```

### TCP Flags — What Hackers Look For

| Flag | Name | Meaning | Hacker Use |
|------|------|---------|------------|
| SYN | Synchronize | "Start connection" | Port scanning |
| ACK | Acknowledge | "Got your message" | Firewall evasion |
| FIN | Finish | "End connection" | Stealth scanning |
| RST | Reset | "Abort connection" | Port status detection |
| PSH | Push | "Send data now" | — |
| URG | Urgent | "Process this first" | Rarely used in attacks |

---

## 2.5 DNS — The Internet's Phone Book

### How DNS Works

```
     YOU                RESOLVER          ROOT DNS       .COM DNS      TARGET DNS
      │                    │                │               │              │
      │─ "google.com?" ──►│                │               │              │
      │                    │── "Who has     │               │              │
      │                    │   .com?" ─────►│               │              │
      │                    │                │               │              │
      │                    │◄── "Ask .com   │               │              │
      │                    │    server" ────│               │              │
      │                    │                                │              │
      │                    │── "Who has                     │              │
      │                    │   google.com?" ───────────────►│              │
      │                    │                                │              │
      │                    │◄── "Ask Google's               │              │
      │                    │    DNS server" ────────────────│              │
      │                    │                                               │
      │                    │── "IP for google.com?" ──────────────────────►│
      │                    │                                               │
      │                    │◄── "142.250.80.46" ───────────────────────────│
      │                    │                                               │
      │◄─ "142.250.80.46"─│
```

### DNS Record Types Hackers Look For

| Record | Contains | Why Hackers Care |
|--------|----------|-----------------|
| **A** | IPv4 address | IP address of the target |
| **AAAA** | IPv6 address | Sometimes reveals secondary hosts |
| **MX** | Mail servers | Email infrastructure reveals org info |
| **NS** | Name servers | DNS infrastructure |
| **CNAME** | Aliases | Can reveal hidden subdomains |
| **TXT** | Text data | SPF records, verification tokens |
| **SOA** | Authority info | Admin email, serial numbers |
| **PTR** | Reverse DNS | Maps IP → domain (recon) |

### DNS Attacks

| Attack | How It Works | Impact |
|--------|-------------|--------|
| **DNS Spoofing** | Inject fake DNS responses | Redirect users to malicious sites |
| **DNS Cache Poisoning** | Corrupt resolver's cache | Redirect many users at once |
| **DNS Tunneling** | Hide data in DNS queries | Exfiltrate data past firewalls |
| **Subdomain Takeover** | Claim abandoned subdomains | Serve malicious content on legit domain |
| **DNS Zone Transfer** | Request entire DNS database | Get ALL subdomains at once |

---

## 2.6 HTTP/HTTPS — The Language of the Web

### HTTP Request/Response Cycle

```
     BROWSER                          WEB SERVER
       │                                  │
       │── GET /index.html HTTP/1.1 ────►│
       │   Host: example.com             │
       │   Cookie: session=abc123        │
       │                                  │
       │◄── HTTP/1.1 200 OK ────────────│
       │    Content-Type: text/html      │
       │    Set-Cookie: session=abc123   │
       │    <html>...</html>             │
```

### HTTP Methods — Hacker's Perspective

| Method | Normal Use | Hacker Use |
|--------|-----------|------------|
| **GET** | Retrieve data | Test for IDOR, SQLi in URL params |
| **POST** | Submit data | Test for SQLi, XSS in body params |
| **PUT** | Update resource | Unauthorized data modification |
| **DELETE** | Delete resource | Unauthorized deletion |
| **OPTIONS** | Check allowed methods | Discover allowed HTTP methods |
| **PATCH** | Partial update | Modify specific fields |
| **HEAD** | Get headers only | Fingerprint server without downloading |

### HTTP Headers Hackers Analyze

```
# REQUEST HEADERS (what YOU send)
Host: target.com                    # Which site to request
User-Agent: Mozilla/5.0 ...        # Your browser info (can be faked!)
Cookie: session_id=abc123           # Your session token (steal = hijack)
Authorization: Bearer eyJhbG...     # API token (steal = full access)
Referer: https://search.com        # Where you came from
X-Forwarded-For: 1.2.3.4           # Original IP (can be spoofed!)

# RESPONSE HEADERS (what SERVER reveals)
Server: Apache/2.4.41              # Server type & version (CVE lookup!)
X-Powered-By: PHP/7.4              # Backend tech (vulnerability research!)
Set-Cookie: session=abc; HttpOnly   # Session management info
X-Frame-Options: DENY              # Clickjacking protection
Content-Security-Policy: ...        # XSS protection policy
```

### HTTPS — HTTP + TLS Encryption

```
WITHOUT HTTPS (HTTP):
Browser ──── "Password: MySecretPassword123!" ────► Server
                  │
          Anyone on the network can read this! ☠️

WITH HTTPS:
Browser ──── "a7f3c9e2b1d8..." (encrypted) ────► Server
                  │
          Even if intercepted, it's unreadable ✅
```

**What HTTPS protects against:**
- ✅ Eavesdropping (reading traffic)
- ✅ Tampering (modifying traffic)
- ✅ Impersonation (fake servers)

**What HTTPS does NOT protect against:**
- ❌ SQL injection
- ❌ XSS
- ❌ Server-side vulnerabilities
- ❌ Weak authentication
- ❌ The encrypted data itself (if you can decrypt it)

---

## 2.7 Ports & Services — The Doors to a System

### What Are Ports?

Think of an IP address as a building address. **Ports are the doors** in that building.

```
Server: 192.168.1.100

Port 22  ──► SSH (remote shell) 🚪
Port 80  ──► HTTP (website) 🚪
Port 443 ──► HTTPS (secure website) 🚪
Port 3306 ──► MySQL (database) 🚪
Port 3389 ──► RDP (remote desktop) 🚪
```

### Critical Ports Every Hacker Must Know

| Port | Service | Protocol | Why Hackers Care |
|------|---------|----------|-----------------|
| 20/21 | FTP | TCP | Anonymous access? Old version? |
| 22 | SSH | TCP | Brute force? Key auth bypass? |
| 23 | Telnet | TCP | Unencrypted! Sniff credentials |
| 25 | SMTP | TCP | Open relay? Email spoofing? |
| 53 | DNS | TCP/UDP | Zone transfer? Tunneling? |
| 80 | HTTP | TCP | Web vulnerabilities |
| 110 | POP3 | TCP | Email access |
| 111 | RPCbind | TCP/UDP | NFS access? |
| 135 | MSRPC | TCP | Windows exploitation |
| 139 | NetBIOS | TCP | Windows file shares |
| 143 | IMAP | TCP | Email access |
| 443 | HTTPS | TCP | Web vulnerabilities |
| 445 | SMB | TCP | EternalBlue, WannaCry |
| 993 | IMAPS | TCP | Encrypted email |
| 1433 | MSSQL | TCP | Database attacks |
| 1521 | Oracle DB | TCP | Database attacks |
| 3306 | MySQL | TCP | Database attacks |
| 3389 | RDP | TCP | Brute force, BlueKeep |
| 5432 | PostgreSQL | TCP | Database attacks |
| 5900 | VNC | TCP | Remote access |
| 6379 | Redis | TCP | Often no auth! |
| 8080 | HTTP Alt | TCP | Dev/admin panels |
| 8443 | HTTPS Alt | TCP | Admin interfaces |
| 27017 | MongoDB | TCP | Often no auth! |

### Port States

| State | Meaning | Hacker Interpretation |
|-------|---------|----------------------|
| **Open** | Service accepting connections | Potential attack surface ✅ |
| **Closed** | Port reachable but no service | No current opportunity |
| **Filtered** | Firewall blocking access | Something might be there 🤔 |

---

## 2.8 Firewalls, WAFs, IDS/IPS — The Defenders

### Firewalls — The Bouncers

```
INTERNET ──────► [FIREWALL] ──────► INTERNAL NETWORK
                     │
              Rules: "Allow port 80"
                     "Allow port 443"
                     "Block everything else"
```

**Types:**
- **Packet Filter**: Checks IP/port only (basic)
- **Stateful**: Tracks connection state (better)
- **Application**: Inspects content (best, but slow)

**How hackers evade firewalls:**
- Use allowed ports (80, 443) for non-standard traffic
- Fragment packets
- Use encrypted tunnels
- DNS tunneling (port 53 is almost always allowed)

### WAF (Web Application Firewall)

```
User Request ──► [WAF] ──► Web Server
                  │
            Checks for:
            - SQL injection patterns
            - XSS patterns
            - Known attack signatures
            - Unusual request patterns
```

**How hackers test WAFs:**
- Alternative encoding (URL encoding, double encoding)
- Case manipulation (`SeLeCt` instead of `SELECT`)
- Comment injection (`SEL/**/ECT`)
- Using less-common SQL syntax

### IDS (Intrusion Detection System) vs IPS (Intrusion Prevention System)

```
IDS (Detection):
Traffic ──────► [IDS] ──────► Server
                  │
                  └── ALERT! "Suspicious traffic detected" (logs only)

IPS (Prevention):
Traffic ──────► [IPS] ──────► Server
                  │
                  └── BLOCK! "Attack traffic blocked" (takes action)
```

| Feature | IDS | IPS |
|---------|-----|-----|
| **Detects attacks** | ✅ Yes | ✅ Yes |
| **Blocks attacks** | ❌ No (alerts only) | ✅ Yes |
| **Impact on network** | Low | Higher (can cause blockage) |
| **False positive impact** | Alert noise | Legitimate traffic blocked |

---

## 2.9 How Data Flows During an Attack (Step-by-Step)

Let's trace what happens when a hacker performs a SQL injection attack on a web application:

```
STEP 1: RECONNAISSANCE
Hacker discovers target: shop.example.com
Hacker notices: /product?id=5 in the URL

STEP 2: DNS RESOLUTION
Hacker's machine ──► DNS Server: "What's the IP of shop.example.com?"
DNS Server ──► Hacker: "It's 203.0.113.50"

STEP 3: TCP CONNECTION
Hacker (192.168.1.100:54321) ──► SYN ──► shop.example.com (203.0.113.50:443)
shop.example.com ──► SYN-ACK ──► Hacker
Hacker ──► ACK ──► shop.example.com
[TCP connection established]

STEP 4: TLS HANDSHAKE
Client Hello ──► Server Hello ──► Certificate Exchange ──► Key Exchange
[HTTPS encrypted tunnel established]

STEP 5: THE ATTACK
Hacker sends: GET /product?id=5' OR 1=1-- HTTP/1.1

STEP 6: AT THE SERVER
Web Server receives the request
    └──► Application parses: id = 5' OR 1=1--
         └──► Database query becomes:
              SELECT * FROM products WHERE id = 5' OR 1=1--
              └──► This returns ALL products (not just #5)

STEP 7: RESPONSE
Server sends back ALL product data (including hidden ones)
    └──► Encrypted through HTTPS tunnel
         └──► Arrives at hacker's machine

STEP 8: ANALYSIS
Hacker sees extra data that shouldn't be visible
    └──► Confirms SQL injection vulnerability
         └──► Documents finding for report
```

### Network Path in Detail

```
[Hacker's Machine]
      │
      ▼
[Home Router / NAT] ── Translates private IP to public IP
      │
      ▼
[ISP Network] ── Routes through the internet
      │
      ▼
[Multiple Routers] ── Hops across the internet (traceroute shows these)
      │
      ▼
[Target's ISP]
      │
      ▼
[Target's Firewall] ── Checks: Is port 443 allowed? Yes → pass
      │
      ▼
[Load Balancer] ── Distributes to one of many servers
      │
      ▼
[WAF] ── Checks: Does request look malicious?
      │     (Maybe detected, maybe not)
      ▼
[Web Server] ── Processes the request
      │
      ▼
[Application Code] ── Handles business logic
      │
      ▼
[Database Server] ── Executes the (vulnerable) query
```

---

## 2.10 Network Protocols Quick Reference

### Application Layer Protocols

| Protocol | Port | Purpose | Security Issues |
|----------|------|---------|----------------|
| HTTP | 80 | Web (unencrypted) | MITM, sniffing |
| HTTPS | 443 | Web (encrypted) | Certificate attacks |
| FTP | 21 | File transfer | Cleartext credentials |
| SSH | 22 | Secure shell | Brute force, weak keys |
| SMTP | 25 | Email sending | Spoofing, relay |
| DNS | 53 | Name resolution | Spoofing, tunneling |
| DHCP | 67/68 | IP assignment | Rogue DHCP servers |
| SNMP | 161 | Network management | Default community strings |
| LDAP | 389 | Directory services | Injection, unencrypted |
| RDP | 3389 | Remote desktop | Brute force, BlueKeep |

### Common Network Tools (Command Line)

| Command | Purpose | Example |
|---------|---------|---------|
| `ping` | Test connectivity | `ping 192.168.1.1` |
| `traceroute`/`tracert` | Show network path | `tracert google.com` |
| `nslookup` | DNS lookup | `nslookup example.com` |
| `dig` | Advanced DNS lookup | `dig example.com ANY` |
| `netstat` | Show connections | `netstat -an` |
| `arp` | Show ARP table | `arp -a` |
| `ipconfig`/`ifconfig` | Show network config | `ipconfig /all` |
| `curl` | HTTP requests | `curl -v http://example.com` |
| `nmap` | Port scanning | `nmap -sV 192.168.1.1` |
| `wireshark` | Packet capture | (GUI tool) |

---

## 📝 Module Summary

| Concept | Hacker Relevance |
|---------|-----------------|
| **OSI Model** | Each layer has unique attack surfaces |
| **TCP Handshake** | Foundation for port scanning and DoS |
| **DNS** | Recon goldmine, zone transfers, tunneling |
| **HTTP/HTTPS** | Web attacks happen here (SQLi, XSS) |
| **Ports** | Each open port is a potential entry point |
| **Firewalls/WAF/IDS** | The barriers hackers must understand |
| **Data Flow** | Understanding the full attack chain |

> 🧠 **Key Insight**: Networking knowledge is what separates script kiddies from real hackers. A script kiddie runs tools. A real hacker **understands** what those tools are doing at the packet level.

---

*Next Module: [Module 03 — Operating Systems for Security](module_03_operating_systems_security.md)*
