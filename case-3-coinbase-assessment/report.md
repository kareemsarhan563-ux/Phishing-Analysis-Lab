\# Phishing Investigation Report: Fake "Coinbase Crypto Trader Hiring Assessment"



| Field | Value |

|---|---|

| \*\*Analyst\*\* | Kareem Atef Sarhan |

| \*\*Role\*\* | SOC Analyst (Level 1) |

| \*\*Platform\*\* | LetsDefend (training environment) |

| \*\*Case\*\* | Job-offer phishing using the Coinbase name as a lure |

| \*\*Email received\*\* | 2025-03-06 06:15:00 |

| \*\*Verdict\*\* | \*\*True Positive: Phishing (malicious link)\*\* |

| \*\*User interaction\*\* | \*\*Confirmed: recipient's browser visited the phishing URL on 2025-03-07 00:21:35\*\* |

| \*\*Severity\*\* | High |



\---



\## 1. Executive Summary



On 2025-03-06 an email from `trevorgreer9312@gmail\[.]com` titled "Invitation: Coinbase Crypto Trader Hiring Assessment" was delivered (Final Action: \*\*Allowed\*\*) to `ellen@letsdefend\[.]io`. The email invites the recipient to a job assessment and contains a "Continue" button pointing to `hxxps://blockchainjobhub\[.]com/invite/E3fM8yF7`, a domain unrelated to Coinbase. The URL is flagged by 16 of 93 security vendors on VirusTotal, including Phishing classifications.



Endpoint telemetry for host \*\*Ellen\*\* (`172.16.17.214`) shows the exact URL from the email in Browser History at \*\*2025-03-07 00:21:35\*\*, about 18 hours after delivery. This confirms the user visited the phishing page. It is not known what was entered or downloaded on the page; the host should be treated as exposed.



\---



\## 2. Email Details



| Field | Value |

|---|---|

| From | `trevorgreer9312@gmail\[.]com` |

| To | `ellen@letsdefend\[.]io` |

| Subject | Invitation: Coinbase Crypto Trader Hiring Assessment |

| Sender IP | `172.16.20\[.]3` (private address) |

| Date | 2025-03-06 06:15:00 |

| Final Action | Allowed |



\*\*Screenshots:\*\* `01-email-overview.png`, `02-email-body.png`



\### Suspicious indicators



1\. \*\*Brand misuse:\*\* the Coinbase name is used as a lure, but the message comes from a free Gmail address, not a Coinbase domain.

2\. \*\*Link mismatch:\*\* the "Continue" button leads to `blockchainjobhub\[.]com`, which is unrelated to Coinbase.

3\. \*\*Job-offer lure:\*\* a structured "hiring assessment" (20 minutes, 3 questions, video introduction, key requirements) is used to make the message look legitimate and encourage the recipient to click.

4\. \*\*Unsolicited invitation\*\* with a detailed requirements list asking for 3+ years of crypto trading experience.



\### Link analysis



Hovering over the "Continue" button (without clicking) revealed:



\- Original: `https://blockchainjobhub.com/invite/E3fM8yF7`

\- Defanged: `hxxps://blockchainjobhub\[.]com/invite/E3fM8yF7`



\*\*Screenshot:\*\* `03-hover-url.png`



\*\*Note on the sender IP:\*\* `172.16.20.3` is a private (RFC 1918) address, so it has no public reputation and could not be assessed with threat-intelligence sources. No conclusion is drawn from it.



\---



\## 3. Threat Intelligence Analysis



\### URL: `https://blockchainjobhub\[.]com/invite/E3fM8yF7`



| Source | Result |

|---|---|

| VirusTotal | \*\*16/93\*\* vendors flagged the URL |

| Phishing | alphaMountain.ai (in one result), SOCRadar |

| Malware | Kaspersky, BitDefender, Sophos, Fortinet, G-Data, CyRadar, AlphaSOC |

| Malicious | Antiy-AVL, Chong Lua Dao, Forcepoint ThreatSeeker, Lionic, Seclookup, alphaMountain.ai |

| Resolved IP (per VirusTotal) | `91.231.86\[.]6` |

| Status / Content type | Not available ("-"); no response retrieved |

| Report date shown | 2026-11-21 13:00:43 UTC (analysis ran about 22 days before this review) |



\*\*Assessment:\*\* multiple independent vendors classify the URL as phishing/malware. Because the report was generated well after the email was sent (2025-03-06), detections reflect current reputation and not necessarily the state of the site at delivery.



\*\*Screenshot:\*\* `04-vt-url.png`



\---



\## 4. User Interaction and Endpoint Review



\### Endpoint: Ellen



| Field | Value |

|---|---|

| Hostname | Ellen |

| IP address | 172.16.17.214 |

| OS | Windows 10 (64-bit) |

| Primary user | LetsDefend |

| Last login | 2025-03-07 11:05:00 |

| Containment | OFF |



\*\*Screenshot:\*\* `05-endpoint-host.png`



\### Browser History (key evidence)



| Event time | URL |

|---|---|

| 2025-03-07 00:21:35 | `hxxps://blockchainjobhub\[.]com/invite/E3fM8yF7` |



This is the only Browser History entry on the host and matches the URL from the email exactly. The visit occurred about \*\*18 hours\*\* after the email was delivered.



\*\*Screenshot:\*\* `07-browser-history.png`



\### Process activity (2025-03-07, around 00:26 to 00:27)



Observed processes were routine: `chrome.exe` launched by `explorer.exe`, `services.exe`, `svchost.exe`, `MusNotification`, `updater.exe`, and `msiexec.exe` launched by `SentinelAgent`. No script interpreters, archive tools, or unknown executables were seen in the entries reviewed. Chrome activity is consistent with the browser use shown above, but process data alone does not show what the page did.



\*\*Screenshot:\*\* `06-processes.png`



\### Log Management



Searches by source and destination address (including `91.231.86\[.]6`) returned \*\*no results\*\*. This does not contradict the Browser History finding; proxy logs may not cover this traffic.



\### Findings and limitations



\- \*\*Confirmed:\*\* the user's browser visited the phishing URL.

\- \*\*Not confirmed:\*\* whether credentials or personal data were entered on the page, whether anything was downloaded, or what the page displayed (the site no longer responds).

\- \*\*Not reviewed:\*\* Network Action and Terminal History tabs; only the first process pages were examined. Domain WHOIS was not reviewed. Log time zones were not verified.



\---



\## 5. MITRE ATT\&CK Mapping



| Technique | ID | Evidence |

|---|---|---|

| Phishing: Spearphishing Link | T1566.002 | Email with "Continue" link to a malicious domain |

| User Execution: Malicious Link | T1204.001 | Browser History shows the recipient visited the link |



\---



\## 6. Verdict



\*\*True Positive: Phishing (malicious link), user visit confirmed.\*\* The email impersonates a Coinbase hiring process, the link points to an unrelated domain flagged by 16/93 vendors, and Browser History confirms the recipient opened the link. Compromise of credentials or data cannot be ruled out.



\---



\## 7. Recommendations



\*\*Containment\*\*

1\. Isolate host \*\*Ellen\*\* (`172.16.17.214`) pending investigation.

2\. Block `blockchainjobhub\[.]com` and IP `91.231.86\[.]6` on the proxy, DNS and firewall.

3\. Delete the email from all mailboxes and block sender `trevorgreer9312@gmail\[.]com`.



\*\*Investigation\*\*

4\. Interview the user: what was entered on the page (credentials, personal data, video upload), and was any file downloaded?

5\. Review Network Action, Terminal History and the full process history on the host; scan the host with EDR/AV.

6\. Search other hosts and proxy/DNS data for visits to the same domain.



\*\*Remediation\*\*

7\. Reset the user's credentials (and any reused passwords) and revoke active sessions.



\*\*Prevention\*\*

8\. Warn users about job-offer lures that use well-known brand names and external assessment links.

9\. Flag emails from free mail providers that use corporate brand names in the subject.



\---



\## 8. Indicators of Compromise



See `iocs.csv`.



\## 9. Evidence Index



| File | Description |

|---|---|

| `01-email-overview.png` | Email header details |

| `02-email-body.png` | Email body (assessment lure and requirements) |

| `03-hover-url.png` | Link destination on hover |

| `04-vt-url.png` | VirusTotal: URL |

| `05-endpoint-host.png` | Endpoint information for host Ellen |

| `06-processes.png` | Process activity on host Ellen |

| `07-browser-history.png` | Browser History showing the phishing URL visit |

