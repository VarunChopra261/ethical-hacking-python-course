# ============================================================
# Part 1 — Foundations: Practice Exercises
# ============================================================

---

## Module 01: Ethical Hacking Fundamentals

### Knowledge Check Questions

**Q1**: What is the SINGLE most important difference between an ethical hacker and a criminal hacker?

<details>
<summary>Answer</summary>

**Authorization.** An ethical hacker has explicit written permission to test a system. A criminal hacker does not. The technical skills may be identical — the legality comes entirely from having authorization.

</details>

---

**Q2**: A company hires you for a penetration test. Before you start scanning their network, what documents should you have in place?

<details>
<summary>Answer</summary>

1. **Written Authorization / Statement of Work** — Legal permission to test
2. **Scope Document** — Exactly which systems, IPs, and applications you're allowed to test
3. **Rules of Engagement** — What types of tests are allowed, what's off-limits
4. **NDA (Non-Disclosure Agreement)** — Protecting the company's sensitive information
5. **Emergency Contact Information** — Who to call if something goes wrong

Without these, you risk criminal prosecution even if the company verbally agreed.

</details>

---

**Q3**: Put these penetration testing phases in the correct order: Exploitation, Reporting, Scanning, Post-Exploitation, Reconnaissance.

<details>
<summary>Answer</summary>

1. **Reconnaissance** — Gather information about the target
2. **Scanning** — Identify live systems, open ports, services
3. **Exploitation** — Attempt to exploit discovered vulnerabilities
4. **Post-Exploitation** — Determine impact, escalate privileges, pivot
5. **Reporting** — Document all findings with recommendations

</details>

---

**Q4**: What is a "gray hat" hacker, and why is their work legally risky even if their intentions might be good?

<details>
<summary>Answer</summary>

A gray hat hacker tests systems without explicit authorization but typically doesn't have malicious intent (they might report vulnerabilities they find). It's legally risky because:

1. Unauthorized access is illegal regardless of intent
2. Without a contract, there's no legal protection
3. The system owner could press charges even if the hacker helped
4. There's no scope or NDA, so the hacker could face civil lawsuits

The law doesn't care about your intentions — it cares about authorization.

</details>

---

**Q5**: You're browsing a website and notice the URL changes to `/user?id=5`. Your curiosity makes you want to try `/user?id=6`. Is this ethical? Legal? 

<details>
<summary>Answer</summary>

**Ethically**: It's questionable — you're testing a boundary you weren't invited to test.

**Legally**: Without authorization, even changing a URL parameter could be considered unauthorized access under laws like the CFAA. While enforcement varies, numerous people have faced charges for exactly this type of activity.

**Best practice**: If you notice a potential IDOR (Insecure Direct Object Reference) vulnerability, report it through the company's responsible disclosure program or bug bounty program WITHOUT actually accessing other users' data.

</details>

---

### Scenario Challenges

**Scenario 1**: Your friend asks you to "test" their ex's Instagram account security. They know the email and some possible passwords. What do you do?

<details>
<summary>Answer</summary>

**Absolutely refuse.** This is:
1. **Illegal** — Accessing someone's account without their permission is a crime
2. **Unethical** — Your friend is not the account owner
3. **Career-ending** — A criminal record will prevent security employment

Your friend doesn't own that account. Even "testing" with brute-force attempts is unauthorized access. Explain to your friend that this is illegal and could result in criminal charges for both of you.

</details>

---

**Scenario 2**: During an authorized pentest, you discover the client's database contains unencrypted customer credit card numbers. What do you do?

<details>
<summary>Answer</summary>

1. **STOP accessing the data immediately** — View minimum needed to confirm the vulnerability
2. **Document the finding** — Note the vulnerability without storing actual credit card data
3. **Report immediately** — This is a critical finding; consider escalating outside the normal report cycle
4. **Note the PCI-DSS violation** — Unencrypted cardholder data is a PCI-DSS compliance violation
5. **Include regulatory implications in the report** — This could result in fines and mandatory breach notification
6. **NEVER copy, store, or share the actual data** — You're there to find vulnerabilities, not steal data

</details>

---

## Module 02: Networking for Hackers

### Knowledge Check Questions

**Q1**: During a SYN scan, the scanner sends a SYN packet to port 80 and receives a SYN-ACK back. What does this mean?

<details>
<summary>Answer</summary>

Port 80 is **open** and a service (likely a web server) is listening on it. The SYN-ACK response means the target is willing to establish a TCP connection on that port. In a SYN (stealth) scan, the scanner then sends a RST packet to tear down the half-open connection without completing the three-way handshake.

</details>

---

**Q2**: Why is port 445 (SMB) considered one of the most dangerous ports to leave exposed on the internet?

<details>
<summary>Answer</summary>

Port 445 (SMB — Server Message Block) is extremely dangerous because:

1. **EternalBlue** (MS17-010) — The exploit that powered WannaCry ransomware targets SMB
2. **Credential harvesting** — SMB can leak NTLM hashes
3. **File share access** — May allow unauthorized access to shared files
4. **Remote code execution** — Multiple RCE vulnerabilities have been found in SMB
5. **Worm propagation** — SMB-based worms can spread across entire networks

SMB should NEVER be exposed to the internet. It should only be accessible within trusted internal networks, and even then, should be carefully monitored.

</details>

---

**Q3**: A firewall allows only ports 80 and 443 outbound. How might an attacker still exfiltrate data?

<details>
<summary>Answer</summary>

Several techniques:

1. **HTTPS tunneling** (port 443) — Encrypt data within normal-looking HTTPS traffic
2. **DNS tunneling** (port 53, if allowed) — Encode data within DNS queries
3. **HTTP POST to attacker's server** — Send data disguised as normal web traffic on port 80
4. **Steganography** — Hide data within images uploaded to legitimate sites
5. **Cloud storage APIs** — Upload to Google Drive, Dropbox, etc. over HTTPS
6. **WebSocket connections** — Establish persistent connections over ports 80/443

This is why deep packet inspection (DPI) and content-aware firewalls exist.

</details>

---

**Q4**: Explain the difference between HTTP and HTTPS from an attacker's perspective. What can you see/modify in each?

<details>
<summary>Answer</summary>

**HTTP (Port 80):**
- All traffic is in **plaintext**
- Attacker can **read** everything: URLs, headers, cookies, form data, passwords
- Attacker can **modify** traffic in transit (MITM)
- Attacker can **inject** content (ads, malware, scripts)

**HTTPS (Port 443):**
- Traffic is **encrypted** between client and server
- Attacker sees only: destination IP, port, and encrypted data
- Attacker CANNOT read content, passwords, cookies (without breaking TLS)
- Attacker CANNOT modify traffic without detection
- BUT: The request still reaches the server, so **server-side vulnerabilities** (SQLi, XSS) still work if the attacker controls the client

Key point: HTTPS protects the **channel**, not the **application**. A SQL injection works whether the traffic is encrypted or not.

</details>

---

**Q5**: You discover that a server responds to a DNS zone transfer request. Why is this a significant finding?

<details>
<summary>Answer</summary>

A DNS zone transfer (AXFR) reveals the **entire DNS database** for a domain, including:

1. **All subdomains** — Including internal ones meant to be hidden (dev.company.com, staging.company.com, vpn.company.com)
2. **All IP addresses** — Maps the organization's entire network presence
3. **Mail servers** — Reveals email infrastructure
4. **Internal naming conventions** — Reveals how the organization names things

This is devastating for reconnaissance because it gives the attacker a complete map of the target's infrastructure in seconds — information that would otherwise take days of manual enumeration.

Zone transfers should be restricted to authorized DNS servers only.

</details>

---

### Scenario Challenges

**Scenario**: You run `nmap -sV 10.10.10.50` and get these results:

```
PORT     STATE    SERVICE       VERSION
22/tcp   open     ssh           OpenSSH 7.2p2
80/tcp   open     http          Apache 2.4.18
443/tcp  open     https         Apache 2.4.18
3306/tcp filtered mysql
8080/tcp open     http-proxy    Squid 3.5.12
```

Analyze this output: What do you know about the target? What are potential attack vectors?

<details>
<summary>Answer</summary>

**Analysis:**

1. **SSH (22)** — OpenSSH 7.2p2 has known CVEs (check CVE database). Could attempt brute force if password auth is enabled.

2. **HTTP/HTTPS (80/443)** — Apache 2.4.18 — Older version with known vulnerabilities. Web application testing is the primary attack surface. Check for web vulnerabilities (SQLi, XSS, etc.)

3. **MySQL (3306) — FILTERED** — A firewall is blocking access, but MySQL IS running. If we compromise the web server, we might be able to reach MySQL internally (pivot).

4. **HTTP Proxy (8080)** — Squid 3.5.12 proxy. Could be misconfigured to allow internal network access (SSRF via proxy). Check for open proxy access.

**Attack approach:**
1. Research CVEs for all detected versions
2. Enumerate the web application on port 80/443
3. Test the Squid proxy for misconfigurations
4. If web app is compromised, try to pivot to MySQL (3306) from the server itself

</details>

---

## Module 03: Operating Systems for Security

### Knowledge Check Questions

**Q1**: You gain a low-privilege shell on a Linux system. What is the first command you run to check for easy privilege escalation?

<details>
<summary>Answer</summary>

```bash
sudo -l
```

This shows what commands the current user can run with sudo. If the output shows something like `(ALL) NOPASSWD: /usr/bin/python3`, you can escalate to root immediately:

```bash
sudo python3 -c 'import os; os.system("/bin/bash")'
```

After that, additional checks:
```bash
find / -perm -4000 -type f 2>/dev/null    # SUID binaries
cat /etc/crontab                            # Root cron jobs
uname -a                                    # Kernel version for CVEs
```

</details>

---

**Q2**: What is the difference between `/etc/passwd` and `/etc/shadow`? Why does this matter for security?

<details>
<summary>Answer</summary>

**`/etc/passwd`:**
- Contains user account information (username, UID, home dir, shell)
- Readable by ALL users (world-readable)
- Does NOT contain password hashes (they've been moved)
- The password field shows 'x' meaning "check /etc/shadow"

**`/etc/shadow`:**
- Contains the actual password hashes
- Readable ONLY by root (permission 640 typically)
- Contains hash algorithm, salt, and hashed password

**Why it matters:**
If an attacker can read `/etc/shadow` (through a vulnerability or privilege escalation), they can attempt offline password cracking. Since `/etc/passwd` is world-readable, the separation ensures non-root users can't access password hashes.

If `/etc/shadow` were world-readable, any user on the system could copy the hashes and crack them offline.

</details>

---

**Q3**: Explain what a SUID binary is and why `find / -perm -4000` is one of the first commands an attacker runs.

<details>
<summary>Answer</summary>

**SUID (Set User ID):** When a file has the SUID bit set, it executes with the permissions of the file **owner** (usually root), regardless of who runs it.

Example: `/usr/bin/passwd` is SUID root because it needs to modify `/etc/shadow`, which only root can write.

**Why attackers search for SUID binaries:**
Some SUID binaries can be abused to escape to a root shell. For example:
- `find` with SUID: `find . -exec /bin/bash -p \;`
- `python` with SUID: `python -c 'import os; os.setuid(0); os.system("/bin/bash")'`
- `vim` with SUID: `:!/bin/bash`

The command `find / -perm -4000 -type f 2>/dev/null` searches the entire filesystem for SUID binaries. The attacker then checks each one against GTFOBins (gtfobins.github.io) to see if it can be exploited.

</details>

---

**Q4**: On a Windows system, what is the security significance of the "SeImpersonatePrivilege"?

<details>
<summary>Answer</summary>

`SeImpersonatePrivilege` allows a process to impersonate a client's security token. This is extremely powerful because:

1. Service accounts (like IIS, MSSQL) often have this privilege
2. Tools like **JuicyPotato**, **PrintSpoofer**, or **GodPotato** can abuse this to escalate to SYSTEM
3. If an attacker compromises a service with this privilege, they can become SYSTEM (the highest privilege on Windows)

This is one of the most common Windows privilege escalation vectors. Always check `whoami /priv` after gaining access to a Windows system.

</details>

---

**Q5**: Where would you look for evidence that a Linux server has been compromised? List at least 5 locations.

<details>
<summary>Answer</summary>

1. **`/var/log/auth.log`** — Failed/successful login attempts, sudo usage
2. **`/var/log/syslog`** — General system events, service starts/stops
3. **`/etc/crontab` and `/var/spool/cron/`** — Unauthorized scheduled tasks (persistence)
4. **`/tmp` and `/dev/shm`** — World-writable directories where malware is often dropped
5. **`~/.bash_history`** — Command history of compromised accounts
6. **`/etc/passwd`** — New suspicious user accounts
7. **`/var/log/apache2/access.log`** — Web attack evidence (SQLi, path traversal)
8. **`netstat -tunapl` output** — Unexpected network connections
9. **`/etc/ssh/authorized_keys`** — Unauthorized SSH keys (persistence)
10. **SUID files with recent modification dates** — `find / -perm -4000 -newer /etc/passwd`

</details>

---

### "What Would You Do?" Challenges

**Challenge 1**: You've compromised a Linux web server and have a shell as the `www-data` user. The system has no known kernel vulnerabilities, `sudo -l` returns "no entries", and there are no unusual SUID binaries. How do you escalate privileges?

<details>
<summary>Answer</summary>

Less obvious escalation paths to try:

1. **Search for credentials in web application config files:**
   ```bash
   find /var/www -name "*.conf" -o -name "*.php" -o -name "*.py" | xargs grep -i "password"
   ```

2. **Check for database credentials** (web apps usually connect to databases):
   ```bash
   cat /var/www/html/config.php
   cat /var/www/html/.env
   ```

3. **Try found passwords for other users** (password reuse):
   ```bash
   su - root  # Try database password
   ```

4. **Check for cron jobs running scripts you can modify:**
   ```bash
   ls -la /etc/cron.d/
   find / -writable -type f 2>/dev/null
   ```

5. **Check for Docker socket access:**
   ```bash
   ls -la /var/run/docker.sock
   ```

6. **Check capabilities:**
   ```bash
   getcap -r / 2>/dev/null
   ```

7. **Look for internal services** (MySQL, Redis, etc.) accessible only from localhost.

</details>

---

**Challenge 2**: You're analyzing a Windows system and notice `schtasks /query` shows a scheduled task running a PowerShell script from `C:\Users\Public\update.ps1` every 5 minutes as SYSTEM. Is this suspicious?

<details>
<summary>Answer</summary>

**Extremely suspicious.** Red flags:

1. **`C:\Users\Public\`** — This is a world-writable directory. Legitimate system scripts should be in protected locations like `C:\Windows\System32\` or `C:\Program Files\`

2. **PowerShell script** — Common malware/C2 mechanism

3. **Running as SYSTEM** — Highest privilege level

4. **Every 5 minutes** — Common C2 beacon interval

**Actions to take:**

1. **Read the script**: `type C:\Users\Public\update.ps1`
2. **Check who created the task**: Look at task properties
3. **Check file creation date**: `dir /TC C:\Users\Public\update.ps1`
4. **Check if the script was modified recently**
5. **Check network connections**: Does the system connect to unusual IPs?
6. **DO NOT delete immediately** — Preserve evidence for forensics

This is a classic persistence mechanism used by attackers.

</details>
