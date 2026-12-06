# Final-project
this repository is for my final project and reflects deep understanfing in security automation
# End-to-End Automated Security Auditing Pipeline (`end_to_end_security.py`)

An automated host-based security auditing and threat-triage pipeline designed for **Ubuntu 24.04.5 LTS** (running under Windows Subsystem for Linux). The script inspects pending OS security updates, audits system authentication logs, filters unencrypted or unknown network connections, evaluates potential attack vectors using the **Google Gemini API** (`gemini-3.8-flash`), and delivers daily morning security briefings via **Gmail SMTP**.

---

## Project Objectives & Features

* **Automated Patch & Vulnerability Hygiene:** Queries `apt` package lists to detect pending OS and security updates before exposure windows widen.
* **System & Authentication Log Inspection:** Parses local system logs (such as `/var/log/auth.log` and `syslog`) to surface failed login attempts, privilege escalation events, and anomalous service behavior.
* **Network Connection & Cleartext Filtering:** Inspects active sockets and outbound connections, flagging unencrypted traffic (e.g., HTTP, Telnet, FTP) and unrecognized remote endpoints.
* **AI-Powered Attack Vector Analysis:** Sends sanitized telemetry summaries to Google's `gemini-3.8-flash` model via the `google-genai` SDK to classify severity, identify potential MITRE ATT&CK / attack vectors, and recommend concrete remediation steps.
* **Automated Daily Reporting:** Formats the audit findings and AI triage summary into an email briefing sent automatically every morning via Gmail SMTP, triggered by Ubuntu `cron` and Windows Task Scheduler.

---

## Prerequisites & Dependencies

### System & Environment Requirements
* **OS:** Ubuntu 24.04.5 LTS (native or WSL2 on Windows 10/11)
* **Python:** Python 3.12+ (default on Ubuntu 24.04) with `venv` (`sudo apt install python3-venv`)
* **Permissions:** `sudo` / root privileges (required to read `/var/log/auth.log`, inspect all process sockets, and install under `/opt/sec_audit/`)
* **Credentials:**
  * A **Google AI Studio API Key** (`GEMINI_API_KEY`)
  * A **Gmail account** with 2-Step Verification enabled and a 16-character **Google App Password** for SMTP authentication

### Python Dependencies
* `google-genai` — Official Google Gen AI Python SDK for calling `gemini-3.8-flash`
* **Standard Library Modules:** `subprocess`, `smtplib`, `ssl`, `email.message`, `os`, `re`, `datetime`, `pathlib` (no extra third-party packages required)

---

## Installation & Setup

### 1. Create the Project Directory & Virtual Environment
Place the script in `/opt/sec_audit/` so it runs cleanly under root/system schedules without path permission conflicts:

```bash
sudo mkdir -p /opt/sec_audit
cd /opt/sec_audit

# Create and activate an isolated virtual environment
sudo python3 -m venv venv
source venv/bin/activate

# Install the Google Gen AI SDK
pip install --upgrade google-genai
