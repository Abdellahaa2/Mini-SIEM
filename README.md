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

<img width="1038" height="556" alt="Capture d&#39;écran 2026-12-15 183736" src="https://github.com/user-attachments/assets/f4df4c3d-20e7-4502-b473-b8fd3646db5f" />

## 📧 Email Alert Notification

Evidence of a `HIGH` severity alert delivered via Gmail SMTP (only `HIGH` and `CRITICAL` trigger email alerts):

<img width="681" height="905" alt="Capture d&#39;écran 2026-12-15 190227" src="https://github.com/user-attachments/assets/ce15cb42-dd09-420e-afb3-9da37ecf1fa7" />

## 🛡️ Detection Coverage (MITRE ATT&CK)

| Detection | Source | Severity | MITRE ATT&CK |
|---|---|---|---|
| Brute force (failed logins) | Security Event ID 4625 | HIGH / CRITICAL | T1110 |
| Suspicious PowerShell (Encoded/IEX/DownloadString) | Sysmon Event ID 1 | CRITICAL | T1059.001 |
| Suspicious PowerShell (Invoke-WebRequest/bypass) | Sysmon Event ID 1 | HIGH | T1059.001 |
| CMD user enumeration (`net user` / `net localgroup`) | Sysmon Event ID 1 | HIGH | T1059.003 / T1087 |
| CMD recon (`whoami` / `ipconfig`) | Sysmon Event ID 1 | MEDIUM | T1033 / T1016 |
| Unusual outbound port connection | Sysmon Event ID 3 | MEDIUM | T1046 / T1071 |

## 🌐 View Live Dashboard 

https://abdellahaa2.github.io/Mini-SIEM/


## ⚙️ Setup & Usage

1. Install and start **Sysmon** (provides `Microsoft-Windows-Sysmon/Operational` logs).
2. Create a local `config.ps1` file (**never commit it**):
   ```powershell
   $VT_API_KEY   = "YOUR_VIRUSTOTAL_API_KEY"
   $EmailFrom    = "you@gmail.com"
   $EmailTo      = "you@gmail.com"
   $EmailAppPass = "YOUR_GMAIL_APP_PASSWORD"
   $SmtpServer   = "smtp.gmail.com"
   $SmtpPort     = 587
