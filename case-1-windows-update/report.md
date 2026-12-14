# Phishing Investigation Report: Fake "Windows 11 Pro for FREE" Upgrade

| Field | Value |
|---|---|
| **Analyst** | Kareem Atef Sarhan |
| **Role** | SOC Analyst (Level 1) |
| **Platform** | LetsDefend (training environment) |
| **Case** | Phishing email impersonating Microsoft Windows Update |
| **Email received** | 2025-03-13 08:44:00 |
| **Verdict** | **True Positive: Phishing / Malicious Link** |
| **User interaction** | **Connection to the malicious domain observed from the recipient's host** |
| **Severity** | High (email allowed, user connected to malicious domain) |

---

## 1. Executive Summary

On 2025-03-13 an email from `update@windows-update[.]site` offering a "free upgrade to Windows 11 Pro" was delivered (Final Action: **Allowed**) to `dylan@letsdefend[.]io`. The sender domain impersonates Microsoft, is flagged as malicious by 14/92 security vendors, and the embedded link points to the same domain. About 13 hours 42 minutes after delivery, proxy logs show the recipient's workstation (`172.16.17.216`, host **Dylan**) connecting over HTTPS to the sender's IP address `132.232.40.201`, with the requested URL `https://windows-update[.]site/`.

No evidence of file download, execution, or persistence was found in the endpoint telemetry reviewed. The host should still be treated as potentially exposed and investigated further.

---

## 2. Email Details

| Field | Value |
|---|---|
| From | `update@windows-update[.]site` |
| To | `dylan@letsdefend[.]io` |
| Subject | Upgrade your system to Windows 11 Pro for FREE |
| Sender IP | `132.232.40[.]201` |
| Date | 2025-03-13 08:44:00 |
| Final Action | Allowed |

**Screenshots:** `01-email-overview.png`, `09-email-body.png`

### Suspicious indicators in the email

1. **Spoofed brand:** the sender domain `windows-update[.]site` is not owned by Microsoft (Microsoft uses `microsoft.com` / `windowsupdate.com`). The `.site` TLD is also inexpensive and commonly abused.
2. **Too-good-to-be-true offer:** "Windows 11 Pro for FREE" and "without downloads or complicated installations". Microsoft does not offer upgrades through unsolicited email buttons.
3. **Fake urgency:** a countdown ("Before the action ends: 4 Day, 23 Hours, 59 Mins") to pressure the user into clicking.
4. **Repeated call-to-action:** three "UPDATE NOW" buttons all leading to the same destination.
5. **Broken branding:** the Microsoft logo image fails to load (broken image icon).

### Link analysis

Hovering over the "UPDATE NOW" button (without clicking) revealed the destination:

- Original: `https://www.windows-update.site`
- Defanged: `hxxps://www[.]windows-update[.]site`

The link points to the same domain as the sender. **Screenshot:** `10-hover-url.png`

---

## 3. Threat Intelligence Analysis

### 3.1 Sender IP: `132.232.40[.]201`

| Source | Result |
|---|---|
| VirusTotal | 2/92 vendors flagged malicious (ESET: Malware, Gridinsoft: Malicious) |
| ASN / Owner | AS45090, Shenzhen Tencent Computer Systems Company Limited |
| Country | CN (China) |
| AbuseIPDB | 0% confidence, 5 reports from 3 reporters, latest about 2 years ago |
| ISP / Usage | Tencent Cloud Computing (Beijing) Co., Ltd / Data Center, Web Hosting, Transit |
| City | Chengdu, Sichuan |

**Assessment:** The IP belongs to a cloud hosting provider. Its reputation alone is inconclusive (low detections, old reports), so the verdict relies on the domain and URL evidence below.

**Screenshots:** `02-vt-ip.png`, `03-abuseipdb.png`

### 3.2 Passive DNS (VirusTotal Relations)

| Date resolved | Domain | Detections |
|---|---|---|
| 2020-08-23 | `windows-update[.]site` | **14/92** |
| 2020-08-11 | `www.microsoft-update[.]online` | 0/92 |
| 2020-08-03 | `ns2.microsoft-update[.]online` | 0/92 |

Older entries (2018) are unrelated domains and were excluded.

**Assessment:** `windows-update[.]site` historically resolved to the same IP as the sender. The related `microsoft-update[.]online` domains show a similar Microsoft-themed naming pattern on the same IP, but have no detections, so they are noted as related infrastructure only and not treated as confirmed malicious. This association is historical (2020) and does not prove the domain was hosted there in 2025.

**Screenshot:** `04-vt-passive-dns.png`

### 3.3 Domain: `windows-update[.]site`

| Source | Result |
|---|---|
| VirusTotal | **14/92** vendors flagged malicious |
| Categories / tags | spyware and malware, Malware Sites, Suspicious (alphaMountain.ai) |
| Notable detections | BitDefender, Kaspersky, Fortinet, Sophos, CyRadar, G-Data, VIPRE (Malware); SOCRadar (**Phishing**); Forcepoint ThreatSeeker, Bkav, CRDF (Malicious) |
| Registrar | Registrar of Domain Names REG.RU LLC |
| Creation date | "1 year ago" (as shown by VirusTotal) |
| DomainTools WHOIS | "Whois Record Not Available, domain is not registered" at time of analysis |
| DomainTools history | 9 IP changes over 6 years, 10 hosting changes over 10 years |
| AbuseIPDB | "We can't resolve the domain" |

**Assessment:** The domain is flagged by multiple vendors as malware/phishing and is no longer registered or resolving, consistent with a campaign domain that was taken down or allowed to expire. Frequent IP and hosting changes are consistent with infrastructure rotation, but are supporting context, not proof by themselves.

**Screenshots:** `05-vt-domain.png`, `06-whois.png`, `08-domain-not-resolving.png`

### 3.4 URL: `https://www.windows-update[.]site/`

| Source | Result |
|---|---|
| VirusTotal | **9/93** vendors flagged (BitDefender, Fortinet, Kaspersky, Sophos, CyRadar, G-Data, VIPRE: Malware; Lionic, Webroot: Malicious) |
| Status / Content type | Not available ("-"); site no longer responding |

**Screenshot:** `07-vt-url.png`

---

## 4. User Interaction Analysis

### 4.1 Proxy log (Log Management)

Search: `Destination Address contains "132.232.40.201"` returned 1 event.

| Field | Value |
|---|---|
| Type | Proxy |
| Time | 2025-03-13 22:26:08 |
| Source address | `172.16.17.216` |
| Source port | 27672 |
| Destination address | `132.232.40.201` |
| Destination port | 443 |
| URL | `https://windows-update[.]site/` |

**Screenshot:** `11-proxy-log-url.png`

### 4.2 Endpoint attribution (Endpoint Security)

| Field | Value |
|---|---|
| Hostname | Dylan |
| Domain | LetsDefend |
| IP address | 172.16.17.216 |
| OS | Windows 10 (64-bit) |
| Primary user | Dylan |
| Type | Client |
| Last login | 2025-03-14 11:05:00 |
| Containment | OFF (at time of review) |

**Screenshot:** `12-endpoint-host.png`

### 4.3 Process activity

`chrome.exe` (PID 5188), launched by `explorer.exe` under user `EC2AMAZ-ILGVOIN\LetsDefend`, was observed at 23:26:40, 23:26:53 and 23:28:23 on 2025-03-13. These are normal user-launched browser processes. No suspicious child process, script interpreter, or unknown executable was identified in the entries reviewed.

**Screenshot:** `13-processes.png`

### 4.4 Findings and limitations

- **Confirmed:** the recipient's workstation made an HTTPS connection to the sender's IP, requesting the malicious domain, after the email was delivered.
- **Not confirmed:** that the connection came from clicking the email link (the requested URL has no `www` prefix, unlike the hovered link), what content was returned, or whether anything was downloaded or executed.
- **Not reviewed:** Network Action, Terminal History and Browser History tabs; only the first Processes entries were examined. Log timestamps are taken as displayed; the platform's time zone was not verified.

---

## 5. MITRE ATT&CK Mapping

| Technique | ID | Evidence |
|---|---|---|
| Phishing: Spearphishing Link | T1566.002 | Email with "UPDATE NOW" links to a malicious domain |
| User Execution: Malicious Link | T1204.001 | Host connected to the malicious domain after delivery |
| Acquire Infrastructure: Domains | T1583.001 | Look-alike domain impersonating Microsoft Update (assessed) |

---

## 6. Verdict

**True Positive: Phishing (Malicious Link).** The email impersonates Microsoft, the sender domain and URL are flagged by multiple vendors, and the recipient's host connected to the associated infrastructure.

---

## 7. Recommendations

**Containment**
1. Isolate host **Dylan** (`172.16.17.216`) via the Containment control pending investigation.
2. Block `windows-update[.]site`, the sender address and IP `132.232.40[.]201` on the email gateway, proxy and firewall.
3. Search all mailboxes for the same sender/subject and delete matching emails.

**Investigation**
4. Review Browser History, Network Action and Terminal History on the host for downloads or follow-on activity.
5. Scan the host with EDR/AV and review for new persistence or unknown executables.

**Remediation**
6. If any credential entry or download is confirmed, reset the user's credentials and reimage the host if needed.

**Prevention**
7. Enforce SPF/DKIM/DMARC checks and block newly registered or look-alike domains.
8. Run user awareness training on fake upgrade and urgency-based lures.

---

## 8. Indicators of Compromise

See `iocs.csv`.

## 9. Evidence Index

| File | Description |
|---|---|
| `01-email-overview.png` | Email details |
| `02-vt-ip.png` | VirusTotal: sender IP |
| `03-abuseipdb.png` | AbuseIPDB: sender IP |
| `04-vt-passive-dns.png` | VirusTotal Relations / passive DNS |
| `05-vt-domain.png` | VirusTotal: domain |
| `06-whois.png` | WHOIS lookup (not registered) |
| `07-vt-url.png` | VirusTotal: URL |
| `08-domain-not-resolving.png` | AbuseIPDB: domain not resolving |
| `09-email-body.png` | Email body (countdown, buttons) |
| `10-hover-url.png` | Link destination on hover |
| `11-proxy-log-url.png` | Proxy log with requested URL |
| `12-endpoint-host.png` | Endpoint information for host Dylan |
| `13-processes.png` | Process details (chrome.exe, PID 5188) |