# Windows Registry Change Monitoring System 🛡️

## Project Overview
This project is a cybersecurity endpoint-monitoring toolkit designed to track unauthorized or suspicious changes made to critical Windows Registry keys. 

The Windows Registry stores essential configuration data, and malware frequently targets it to maintain persistence (e.g., modifying Autorun keys) or disable security tools. This Python-based system captures a baseline of sensitive registry paths, continuously monitors for deviations using SHA-256 hashing, and alerts the user to malware-like patterns.

## Key Features
* **Autorun Key Monitoring:** Tracks `Run` and `RunOnce` keys in HKCU and HKLM for persistence mechanisms.
* **Integrity Checking:** Uses SHA-256 cryptographic hashing to compare the current registry state against a trusted `baseline.json` snapshot.
* **Malware-Like Pattern Detection:** Identifies suspicious paths (e.g., `AppData`, `Temp`) and alerts if critical security features (like UAC or Windows Defender) are disabled.
* **Automated Logging:** Generates real-time terminal alerts and maintains a timestamped `registry_monitor.log`.

## Technologies Used
* **Language:** Python 3.x
* **Core Libraries:** `winreg` (Windows API), `hashlib` (Integrity checksums), `json` (Baseline storage), `time` (Polling intervals).

## How to Run

**1. Clone the repository:**
```bash
git clone [https://github.com/AkshaySuthar1110/Windows-Registry-Monitoring-System.git](https://github.com/AkshaySuthar1110/Windows-Registry-Monitoring-System.git)