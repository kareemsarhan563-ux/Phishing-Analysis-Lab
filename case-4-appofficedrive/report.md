\# Phishing Investigation Report: "The Latest Update" ZIP/PowerShell Lure



| Field | Value |

|---|---|

| \*\*Analyst\*\* | Kareem Atef Sarhan |

| \*\*Role\*\* | SOC Analyst (Level 1) |

| \*\*Platform\*\* | LetsDefend (training environment) |

| \*\*Case\*\* | Fake software-update email instructing the user to extract an archive and run a PowerShell script |

| \*\*Email received\*\* | 2024-10-21 10:21:00 |

| \*\*Verdict\*\* | \*\*True Positive: Phishing (malicious attachment lure)\*\* |

| \*\*Execution\*\* | \*\*Observed on the recipient host: archive extracted and an executable run via PowerShell about 15 minutes after delivery\*\* |

| \*\*Severity\*\* | High |



\---



\## 1. Executive Summary



On 2024-10-21 an email from `support@appofficedrive\[.]com` titled "The Latest Update" was delivered (Final Action: \*\*Allowed\*\*) to `brendan@letsdefend\[.]io`. The email asks the recipient to download an attached `setup.zip`, extract it, and run `setup.v1.0.0.3.ps1`, a classic malware-delivery lure.



Endpoint telemetry for host \*\*Brendan\*\* (`172.16.17.135`) shows that about 15 minutes after delivery, PowerShell launched by `explorer.exe` ran 7-Zip to extract a password-protected archive (`denis.zip`) from the Downloads folder and then executed `denis.exe` from the extracted folder. The file names differ from those in the email, so the link between the email and this execution is \*\*likely but not confirmed\*\*. The host should be treated as potentially compromised.



\---



\## 2. Email Details



| Field | Value |

|---|---|

| From | `support@appofficedrive\[.]com` |

| To | `brendan@letsdefend\[.]io` |

| Subject | The Latest Update |

| Sender IP | `194.14.208\[.]16` |

| Date | 2024-10-21 10:21:00 |

| Attachment | `setup.zip` |

| Final Action | Allowed |



\*\*Screenshot:\*\* `01-email-overview.png`



\### Suspicious indicators



1\. \*\*Instructions to run code:\*\* the body tells the user to extract the archive and run `setup.v1.0.0.3.ps1`. Legitimate updates are not delivered this way.

2\. \*\*Generic "support" pretext:\*\* a vague "important update" message with no verifiable product or vendor.

3\. \*\*ZIP attachment containing a script:\*\* compressed archives are commonly used to carry scripts and executables past attachment filters.

4\. \*\*Look-alike sender domain:\*\* `appofficedrive\[.]com` resembles cloud/office service names. Its registration and reputation were not reviewed.



The attachment link shown on hover is a LetsDefend platform download link and is not treated as an indicator.



\*\*Screenshot:\*\* `02-hover-url.png`



\---



\## 3. Threat Intelligence Analysis



\### Sender IP: `194.14.208\[.]16`



| Source | Result |

|---|---|

| VirusTotal | All vendors visible in the capture are "Unrated" (no verdict either way) |



\*\*Assessment:\*\* the IP has no known reputation, so it neither supports nor contradicts the verdict. The conclusion rests on the email content and endpoint behavior. The detection summary banner, network owner and country were not captured.



\*\*Screenshot:\*\* `03-vt-ip.png`



\---



\## 4. Endpoint Review: Host Brendan



Host: \*\*Brendan\*\*, IP `172.16.17.135` (from the Endpoint Security search results).



\### Process activity (Processes tab, 2024-10-21)



| Time | Process | PID | Parent |

|---|---|---|---|

| 10:36:30 | `powershell` | 1900 | `explorer.exe` |

| 10:36:30 | `7z.exe` | 2704 | `powershell` |

| 10:36:34 | `chrome.exe` | 728 | `explorer.exe` |

| 10:36:35 | `powershell` | 1900 | `explorer.exe` |

| 10:36:39 | `chrome.exe` | 728 | `explorer.exe` |



PowerShell ran from `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\` under user `EC2AMAZ-ILGVOIN\\LetsDefend`, launched from `explorer.exe` (user-initiated).



\*\*Screenshot:\*\* `04-processes.png`



\### Terminal History



| Time (as shown) | Command line |

|---|---|

| 13:36:30 | `"C:\\Program Files\\7-Zip\\7z.exe" x "C:\\Users\\LetsDefend\\Downloads\\denis.zip" -pinfected -o"C:\\Users\\LetsDefend\\Downloads\\denis" -y` |

| 13:36:35 | `"C:\\Users\\LetsDefend\\Downloads\\denis\\denis.exe"` |



Other entries on the page (a Chrome renderer process and `LogonUI.exe`) are routine.



\*\*Screenshot:\*\* `05-terminal-history.png`



\### Interpretation



\- A password-protected archive was extracted with 7-Zip and the resulting `denis.exe` was executed from the Downloads folder, matching the extract-then-run flow the email requests.

\- The Terminal History timestamps are 3 hours later than the Processes tab for the same events (matching seconds :30 and :35); this is assumed to be a time-zone display difference and was not verified. Using the Processes tab time, execution occurred about \*\*15 minutes\*\* after the email arrived.

\- The archive and executable names (`denis.zip`, `denis.exe`) do \*\*not\*\* match the email's attachment (`setup.zip`, `setup.v1.0.0.3.ps1`). The timing, host and user fit the email, but the connection is not proven.



\### Limitations



\- The files `denis.zip` and `denis.exe` were not analyzed (no hash, no sandbox result), so their malicious nature is unconfirmed.

\- Network Action and Browser History tabs, the full process list (330 entries) and any persistence were not reviewed.

\- Email authentication (SPF/DKIM/DMARC) and the sender domain's WHOIS/reputation were not reviewed.



\---



\## 5. MITRE ATT\&CK Mapping



| Technique | ID | Evidence |

|---|---|---|

| Phishing: Spearphishing Attachment | T1566.001 | Email with `setup.zip` and run instructions |

| Command and Scripting Interpreter: PowerShell | T1059.001 | `powershell` launched 7-Zip on the host |

| User Execution: Malicious File | T1204.002 | `denis.exe` executed from Downloads (relation to the email assessed as likely) |



\---



\## 6. Verdict



\*\*True Positive: Phishing (malicious attachment lure), with execution observed on the recipient host.\*\* The email instructs the user to run code, and the recipient's host shows extraction and execution of an executable via PowerShell shortly after delivery. The executed files were not analyzed, so the exact payload and its link to the attachment remain unconfirmed.



\---



\## 7. Recommendations



\*\*Containment\*\*

1\. Isolate host \*\*Brendan\*\* (`172.16.17.135`) immediately.

2\. Block sender `support@appofficedrive\[.]com`, the domain and IP `194.14.208\[.]16`; delete the email from all mailboxes.



\*\*Investigation\*\*

3\. Collect `denis.zip`, `denis.exe` and `setup.zip`; obtain hashes and detonate them in a sandbox.

4\. Review Network Action and Browser History for outbound connections and downloads after 10:36, and check for persistence (scheduled tasks, run keys, new services).

5\. Confirm with the user which file they opened and where it came from.

6\. Search other hosts for the same sender, subject and file names.



\*\*Remediation\*\*

7\. Reset the user's credentials and rebuild the host if malicious activity is confirmed.



\*\*Prevention\*\*

8\. Block or quarantine ZIP attachments containing scripts or executables at the mail gateway, restrict PowerShell for standard users, and train staff to never run scripts sent by email.



\---



\## 8. Indicators of Compromise



See `iocs.csv`.



\## 9. Evidence Index



| File | Description |

|---|---|

| `01-email-overview.png` | Email details and body |

| `02-hover-url.png` | Attachment name and platform download link |

| `03-vt-ip.png` | VirusTotal: sender IP |

| `04-processes.png` | Process details (PowerShell, 7z.exe) on host Brendan |

| `05-terminal-history.png` | Terminal History showing extraction and execution commands |

