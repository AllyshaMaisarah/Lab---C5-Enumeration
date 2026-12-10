# Lab – C5 Enumeration

## Section A – Basic Enumeration

### Challenge 1 - NetBIOS Enumeration

![Challenge 1 - NetBIOS Enumeration](images/challenge1.png)

**Output:** Displays the local Ethernet adapter (Node IpAddress: [10.0.2.15], Scope Id: []) followed by Host not found

**Interpretation:** NetBIOS name resolution over TCP/IP failed for 192.168.0.216. Either the target host does not have NetBIOS over TCP/IP enabled/responding, or it is unreachable via NetBIOS broadcast/name query from the 10.0.2.15 interface/subnet

---

### Challenge 2 — Fast Nmap Scan

![Challenge 2 — Fast Nmap Scan](images/challenge2.png)

**Output open ports:** Host is up (0.0081s latency), 82 TCP ports are filtered, and 18 TCP ports are open: 21 (ftp), 22 (ssh), 23 (telnet), 25 (smtp), 53 (domain), 80 (http), 111 (rpcbind), 139 (netbios-ssn), 445 (microsoft-ds), 513 (login), 514 (shell), 2049 (nfs), 2121 (ccproxy-ftp), 3306 (mysql), 5432 (postgresql), 5900 (vnc), 6000 (X11), and 8009 (ajp13)

**Interpretation:** A large attack surface typical of a vulnerable host is exposed. Cleartext services, remote file sharing, databases and remote access are reachable, warranting service version detection and targeted enumeration

---

### Challenge 3 — DNS Records

![Challenge 3 — DNS Records (nslookup)](images/challenge3_1.png)
![Challenge 3 — DNS Records (dig ANY)](images/challenge3_2.png)
![Challenge 3 — DNS Records (dig mx)](images/challenge3_3.png)

**Output:** 
nslookup resolves testphp.vulnweb.com to 44.228.249.3 via local DNS server 192.168.0.1.
dig ANY returns a TXT record (google-site-verification:toEctYsulNIxgraKk7H3z58PCyz2IOCc36pIupEPmYQ) and an A record (44.228.249.3).
dig mx returns no MX answer records, showing the SOA authority record for vulnweb.com (ns-136.awsdns-17.com.).

**Interpretation:** The subdomain resolves to IPv4 address 44.228.249.3 and exposes a Google site-verification TXT record, while no dedicated MX mail-exchange record is published on testphp.vulnweb.com itself. Note that many modern DNS servers limit or ignore ANY queries, so querying specific record types (A, AAAA, MX, NS, TXT) individually is more reliable.

---

### Challenge 5 — TTL OS Fingerprinting

![Challenge 5 — TTL OS Fingerprinting](images/challenge5.png)

**Output:** Continuous ICMP echo replies from 192.168.0.31 with ttl=64 and round-trip times ranging roughly from 0.98 ms to 22.1 ms.

**Interpretation:** An observed TTL of 64 (with low latency indicating the local network) is characteristic of Linux/Unix/macOS hosts (which typically default to an initial TTL of 64, compared to 128 for Windows). Because TTL decrements by 1 per router hop, it is a quick heuristic rather than definitive proof.

---

### Challenge 7 — SMTP VRFY / EXPN

![Challenge 7 — SMTP VRFY / EXPN](images/challenge7.png)

**Output:** Connects to port 25 and receives 220 metasploitable.localdomain ESMTP Postfix (Ubuntu). VRFY root returns 252 2.0.0 root; EXPN admin returns 502 5.5.2 Error: command not recognized, quit closes with 221 2.0.0 Bye

**Interpretation:** The target runs Postfix on an Ubuntu/Metasploitable host. Responding with 252 to VRFY root indicates the server accepts/acknowledges user verification probes (a minor information disclosure/user-enumeration aid), whereas EXPN is not recognized/supported.

---

### Challenge 9 — FTP Banner

![Challenge 9 — FTP Banner](images/challenge9.png)

**Output:** Port 21 (ftp) is open and returns banner 220 (vsFTPd 2.3.4)

**Interpretation:** The FTP service is running vsFTPd 2.3.4. Banner grabbing reveals exact software and version information that helps identify known vulnerabilities or misconfigurations for that specific release.

---

### Challenge 10 — Anonymous FTP Login

![Challenge 10 — Anonymous FTP Login](images/challenge10.png)

**Output:** Login succeeds (230 Login successful.) on vsFTPd 2.3.4

**Interpretation:** Anonymous authentication is enabled on the FTP server, allowing unauthenticated access. Although the root directory currently shows no extra files or subdirectories in ls -la, allowing anonymous login is a security finding and should be checked for upload/write permissions or hidden/accessible paths.

---

### Challenge 11 — SMB NSE Enumeration

![Challenge 11 — SMB NSE Enumeration (smb-os-discovery)](images/challenge11_1.png)
![Challenge 11 — SMB NSE Enumeration (smb-enum-users)](images/challenge11_2.png)

**Output:** 
smb-os-discovery reports port 445/tcp open (microsoft-ds), OS Unix (Samba 3.0.20-Debian), computer/NetBIOS name metasploitable, domain localdomain, and FQDN metasploitable.localdomain.
smb-enum-users enumerates accounts with RIDs (such as backup, bin, bind, daemon, dhcp, distccd, ftp, games, gnats, irc), showing Account disabled, Normal user account in the captured output

**Interpretation:** SMB exposes detailed system and user metadata over port 445. Running an older Samba version (3.0.20-Debian) and permitting user enumeration over SMB gives an attacker valuable reconnaissance data

---

### Challenge 12 — Enum4linux

![Challenge 12 — Enum4linux](images/challenge12.png)

**Output:** Enumerates METASPLOITABLE users and groups under SID S-1-5-21-1042354039-2475377354-766472396, including Administrator, nobody, Domain Admins, Domain Users, Domain Guests, root, daemon, bin, sys, sync, and others

**Interpretation:** Samba/RPC allows unauthenticated or low-privilege enumeration of SIDs, local/domain users, and groups. Mapping RIDs reveals privileged/system accounts, that can be useful for targeted authentication or privilege-escalation analysis.

---

### Challenge 14 — SNMP NSE

![Challenge 14 — SNMP NSE](images/challenge14.png)

**Output:** Both scans report 161/udp in state open|filtered (snmp) with no snmp-processes or snmp-sysdescr script results returned

**Interpretation:** Because UDP does not return a connection-reset or ICMP port-unreachable in this state, Nmap marks 161/udp as open|filtered. No SNMP system description or process list was retrieved. likely because the default community string (public) wasn't accepted, SNMPv1/v2c is restricted/disabled, or packets are filtered

---

### Challenge 16 — Version Detection

![Challenge 16 — Version Detection](images/challenge16.png)

**Output:** Identifies open TCP ports and service versions across the host

**Interpretation:** Service banner/version probing confirms a Linux/Unix system running outdated software versions and high-risk. This provides clear targets for vulnerability research and validation

---

### Challenge 17 — OS Detection

![Challenge 17 — OS Detection](images/challenge17.png)

**Output:** Displays a warning that OS scan results may be unreliable because no closed port was found alongside an open port (977 ports are filtered), and provides low-confidence guesses: Oracle VirtualBox (93%) and QEMU (91%)

**Interpretation:** Nmap needs at least one open port and one closed port to accurately identify an operating system. Because a firewall is blocking all closed ports instead of letting them reply, Nmap cannot get a clean fingerprint and only guesses the virtual machine platform rather than the actual guest OS.

---

### Challenge 18 — Finger Enumeration

![Challenge 18 — Finger Enumeration](images/challenge18.png)

**Output:** finger: connect: Connection refused

**Interpretation:** he Finger service (typically TCP port 79) is not listening or actively refuses connections on 192.168.0.31. Consequently, user presence/login details cannot be queried via the Finger protocol

---

### Challenge 19 — RPC Info

![Challenge 19 — RPC Info](images/challenge19.png)

**Output:** Lists registered RPC services via portmapper, including portmapper, status, nfs, nlockmgr, and mountd 

**Interpretation:** The host runs ONC RPC services supporting NFS (Network File System). Because portmapper, mountd, nlockmgr, and nfs are exposed, further enumeration is warranted to see if shared directories are overly permissive

---

### Challenge 20 — DNSSEC Enumeration

![Challenge 20 — DNSSEC Enumeration](images/challenge20.png)

**Output:** Scans 192.168.0.31 and prints |_dns-nsec-enum: Can't determine domain for host 192.168.0.31; use dns-nsec-enum.domains script arg.

**Interpretation:** This Nmap script checks DNSSEC records to uncover hidden domain names, which means it needs an actual domain name to work. Because only an IP address was provided without specifying a domain argument, the script stopped without enumerating any DNS entries

---

### Challenge 25 — IKE Scan VPN Fingerprinting

![Challenge 25 — IKE Scan VPN Fingerprinting](images/challenge25.png)

**Output:** 0 returned handshake; 0 returned notify after scanning 1 host in 3.274 seconds.

**Interpretation:** No ISAKMP/IKE VPN responder (typically UDP port 500) replied with a handshake or notification. Either no IPsec/IKE VPN service is active on 192.168.0.31, or UDP/500 traffic is blocked/filtered.

---

### Challenge 27 — IPv6 Discovery

![Challenge 27 — IPv6 Discovery](images/challenge27.png)

**Output:** Host is up with 996 TCP ports filtered and 4 open TCP ports: 22 (ssh), 53 (domain), 2121 (ccproxy-ftp), and 5432 (postgresql). No OS matches for host, followed by a raw TCP/IP OS fingerprint (x86_64-pc-linux-gnu)

**Interpretation:** The target is reachable over IPv6 and exposes a smaller set of open TCP ports than its IPv4 scan, indicating either dual-stack services bound selectively or stricter IPv6 firewall rules. The fingerprint string still reflects a Linux stack even without a matched OS profile name.

---

### Challenge 29 — SMTP Enumeration via Nmap

![Challenge 29 — SMTP Enumeration via Nmap](images/challenge29.png)

**Output:** 
smtp-enum-users on 25/tcp reports Method RCPT returned a unhandled status code. (no users enumerated).
smtp-open-relay on 25/tcp reports Server doesn't seem to be an open relay, all tests failed.

**Interpretation:** ort 25 is open, but smtp-enum-users could not complete user enumeration via RCPT due to an unexpected SMTP status response, and the open-relay test indicates the server does not allow unauthorized external mail relaying.
