\# Phishing Investigation Report: Suspicious "2024 Financial Report" ZIP Attachment



| Field | Value |

|---|---|

| \*\*Analyst\*\* | Kareem Atef Sarhan |

| \*\*Role\*\* | SOC Analyst (Level 1) |

| \*\*Platform\*\* | LetsDefend (training environment) |

| \*\*Case\*\* | Unsolicited email with ZIP attachment ("2024 Financial Report") |

| \*\*Email received\*\* | 2024-10-11 02:24:00 |

| \*\*Verdict\*\* | \*\*Likely Phishing (suspected malicious attachment)\*\* |

| \*\*User interaction\*\* | \*\*No evidence of attachment execution in reviewed telemetry\*\* |

| \*\*Severity\*\* | Medium |



\---



\## 1. Executive Summary



On 2024-10-11 an email from `pavlodar.news@bk.ru` titled "2024 Financial Report" was delivered (Final Action: \*\*Allowed\*\*) to `montague@letsdefend\[.]io`. The email carries a ZIP attachment (`2024-financial-report.zip`) and uses a generic business lure. The sending IP `91.195.240\[.]94` belongs to SEDO GmbH (AS47846, Germany), not to the infrastructure of the claimed sender domain, and has a strongly negative community score on VirusTotal.



The attachment itself was \*\*not\*\* downloaded or analyzed, so its malicious nature is assessed from context only. No signs of archive extraction or suspicious process execution were found on the recipient's host in the telemetry reviewed.



\---



\## 2. Email Details



| Field | Value |

|---|---|

| From | `pavlodar.news@bk.ru` |

| To | `montague@letsdefend\[.]io` |

| Subject | 2024 Financial Report |

| Sender IP | `91.195.240\[.]94` |

| Date | 2024-10-11 02:24:00 |

| Attachment | `2024-financial-report.zip` |

| Final Action | Allowed |



\*\*Screenshots:\*\* `01-email-overview.png`, `02-email-body.png`, `04-attachment.png`



\### Suspicious indicators



1\. \*\*Unsolicited financial lure:\*\* claims the report was "requested" and marks it "confidential", pressuring the recipient to open it.

2\. \*\*Generic sender identity:\*\* signed "Pavlodar Financial News Team", a name unrelated to the recipient organization.

3\. \*\*ZIP attachment:\*\* compressed archives are commonly used to deliver executables or to evade attachment scanning.

4\. \*\*Infrastructure mismatch:\*\* the email uses a `bk.ru` address (a Mail.ru service), but the sending IP belongs to SEDO GmbH, which indicates possible sender spoofing.



\---



\## 3. Threat Intelligence Analysis



\### Sender IP: `91.195.240\[.]94`



| Source | Result |

|---|---|

| VirusTotal | 2/92 vendors flagged (Chong Lua Dao: Malicious, Gridinsoft: Phishing) |

| Network / ASN | 91.195.240.0/23, AS47846 (SEDO GmbH) |

| Country | DE (Germany) |

| Community score | -152, with 30+ community comments |



\*\*Assessment:\*\* low vendor detection count, but a strongly negative community score and a Phishing classification support the suspicion. The IP/domain mismatch is consistent with spoofing, but this was not confirmed through email authentication results (SPF/DKIM/DMARC), which were not reviewed.



\*\*Screenshot:\*\* `03-vt-ip.png`



\---



\## 4. Endpoint Review



\### Host information



| Field | Value |

|---|---|

| Hostname | Montague |

| IP address | 172.16.17.132 |

| OS | Windows 10 (64-bit) |

| Primary user | LetsDefend |

| Last login | 2024-10-11 05:50:00 |

| Containment | OFF |



\### Process activity (2024-10-11, 05:56 to 05:58)



Observed processes were routine system and security-agent activity: `MsMpEng` (Windows Defender engine), `AM\_Delta` (Defender definition update), `wuauclt.exe` (Windows Update), `svchost.exe`, `services.exe`, and `msiexec.exe` launched by `SentinelAgent`. No archive utilities (7-Zip, WinRAR), script interpreters (`cmd.exe`, `powershell.exe`), or unknown executables were seen.



\*\*Screenshots:\*\* `05-endpoint-host.png`, `06-processes.png`



\### Findings and limitations



\- \*\*Not observed:\*\* extraction of the ZIP, execution of any file from it, or follow-on malicious activity.

\- \*\*Not performed:\*\* attachment hash extraction, VirusTotal/sandbox analysis of the file, email authentication (SPF/DKIM/DMARC) review, and Log Management correlation (a search on the sender IP returned no results, which is expected since it is the sender's address, not an internal connection).

\- Only the process entries visible on the first page were reviewed, and log time zones were not verified.



\---



\## 5. MITRE ATT\&CK Mapping



| Technique | ID | Evidence |

|---|---|---|

| Phishing: Spearphishing Attachment | T1566.001 | Email delivered with `2024-financial-report.zip` |



No execution-stage techniques were observed.



\---



\## 6. Verdict



\*\*Likely Phishing (suspected malicious attachment), no evidence of execution.\*\* The conclusion rests on the lure, the unsolicited ZIP, and the sender infrastructure. It should be confirmed by analyzing the attachment in a sandbox.



\---



\## 7. Recommendations



1\. Quarantine the attachment and delete the email from all mailboxes; block sender `pavlodar.news@bk.ru` and IP `91.195.240\[.]94`.

2\. Detonate `2024-financial-report.zip` in a sandbox to confirm its behavior and extract hashes.

3\. Confirm with the user whether the attachment was opened. If yes, isolate host \*\*Montague\*\* and run a full scan.

4\. Review email authentication results (SPF/DKIM/DMARC) for the message.

5\. Add mail-gateway rules for password-protected or unsolicited ZIP attachments, and run user awareness training on financial-themed lures.



\---



\## 8. Indicators of Compromise



See `iocs.csv`.



\## 9. Evidence Index



| File | Description |

|---|---|

| `01-email-overview.png` | Email header details |

| `02-email-body.png` | Email body and attachment |

| `03-vt-ip.png` | VirusTotal: sender IP |

| `04-attachment.png` | Attachment name and link on hover |

| `05-endpoint-host.png` | Endpoint information for host Montague |

| `06-processes.png` | Process activity on host Montague |

