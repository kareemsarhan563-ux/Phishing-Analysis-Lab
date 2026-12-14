\# Phishing Analysis Lab



Hands-on phishing email investigations performed on the \[LetsDefend](https://letsdefend.io) training platform, documented as SOC Level 1 incident reports.



\*\*Analyst:\*\* Kareem Atef Sarhan



\## Methodology



For each case:



1\. Review the alert and email details (sender, recipient, subject, sender IP)

2\. Identify social-engineering indicators in the body, links and attachments

3\. Check IP, domain and URL reputation (VirusTotal, AbuseIPDB, WHOIS, passive DNS)

4\. Correlate with proxy logs and endpoint telemetry (processes, terminal and browser history) to determine user interaction

5\. Extract IOCs and map to MITRE ATT\&CK

6\. Issue a verdict with containment and prevention recommendations, stating what was not verified



\## Tools



LetsDefend (Email Security, Log Management, Endpoint Security), VirusTotal, AbuseIPDB, DomainTools WHOIS



\## Cases



| # | Case | Type | Verdict | MITRE ATT\&CK | Report |

|---|---|---|---|---|---|

| 01 | Fake "Windows 11 Pro for FREE" upgrade | Brand impersonation, malicious link | True Positive (host connected to the malicious domain) | T1566.002, T1204.001, T1583.001 | \[report](case-1-windows-update/report.md) |

| 02 | "2024 Financial Report" ZIP | Suspicious attachment lure | Likely phishing (no execution evidence; attachment not analyzed) | T1566.001 | \[report](case-2-financial-report/report.md) |

| 03 | "Coinbase Crypto Trader Hiring Assessment" | Job-offer phishing, malicious link | True Positive (user visit to phishing URL confirmed) | T1566.002, T1204.001 | \[report](case-3-coinbase-assessment/report.md) |

| 04 | "The Latest Update" setup.zip / PowerShell | Attachment lure with script execution | True Positive (extraction and execution observed on host; link to email likely, not confirmed) | T1566.001, T1059.001, T1204.002 | \[report](case-4-appofficedrive/report.md) |



\## Repository Structure



```

phishing-Analysis-lab/

├── README.md

├── case-1-windows-update/

├── case-2-financial-report/

├── case-3-coinbase-assessment/

└── case-4-appofficedrive/

&#x20;   ├── report.md

&#x20;   ├── iocs.csv

&#x20;   └── screenshots/

```



> All cases are from a training environment; no real organization's data is involved.

