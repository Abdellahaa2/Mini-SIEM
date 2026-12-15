# Mini-SIEM for Windows

A lightweight Security Information and Event Management (SIEM) tool that monitors Windows Security and Sysmon logs for suspicious activity in real-time.

<img width="472" height="191" alt="Capture d&#39;écran 2026-10-13 110846" src="https://github.com/user-attachments/assets/84dbb5c4-580b-474f-9c2c-43533c97e5f7" />


## 🎯 Features

- **Live HTML Dashboard** – Color-coded, auto-refreshing web dashboard showing all alerts by severity
- **Severity-based alerting** – Alerts classified as `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`
- **Email alerts** – Automatic Gmail SMTP notifications **only for `HIGH` and `CRITICAL`** (prevents alert fatigue)
- **Smart thresholds** – 10+ failed logins in 5 min = CRITICAL, 5–9 = HIGH
- **Real-time pop-ups** – Icon and title change based on severity
- **Detects:** Brute force, suspicious PowerShell (`EncodedCommand` / `IEX` / `DownloadString` / `Invoke-WebRequest`), suspicious CMD, unusual outbound ports
- **VirusTotal Enrichment** – Suspicious IPs checked against 90+ antivirus engines (cached + rate-limit safe)
- **Smart Whitelist** – Ignores private/local IPs (`192.168.x.x`, `10.x.x.x`, `172.16–31.x.x`, `127.0.0.1`, link-local IPv6) and common ports (`80`, `443`, `53`, `22`) to reduce false positives
- **Automated** – Runs every 5 minutes via Task Scheduler
- **Logging** – All alerts written to `SOC_Alerts.txt`; run/email status in `SOC_Debug.log`


## 📸 Dashboard Preview

<img width="1887" height="907" alt="Capture d&#39;écran 2026-10-13 143619" src="https://github.com/user-attachments/assets/63696295-7291-4ea6-bf72-34def5815e5d" />


## 🌐 View Live Dashboard 

https://abdellahaa2.github.io/Mini-SIEM/


- VirusTotal Enrichment – Suspicious IPs are automatically checked against 90+ antivirus engines
- Smart Whitelist – Ignores normal HTTPS/HTTP/DNS traffic to reduce false positives
