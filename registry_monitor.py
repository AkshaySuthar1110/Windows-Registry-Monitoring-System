import winreg
import json
import hashlib
import time
import os
from datetime import datetime

# --- CONFIGURATION & TARGET KEYS ---
BASELINE_FILE = "baseline.json"
LOG_FILE = "registry_monitor.log"
POLL_INTERVAL = 10  # Seconds between scans

HIVES = {
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKLM": winreg.HKEY_LOCAL_MACHINE
}

# Sensitive keys defined in project scope
SENSITIVE_KEYS = [
    {"hive": "HKCU", "path": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "category": "Autorun (User)"},
    {"hive": "HKCU", "path": r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "category": "Autorun (User)"},
    {"hive": "HKLM", "path": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "category": "Autorun (System)"},
    {"hive": "HKLM", "path": r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "category": "Autorun (System)"},
    {"hive": "HKLM", "path": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "category": "System Shell"},
    {"hive": "HKLM", "path": r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        "category": "UAC Policies"},
    {"hive": "HKLM", "path": r"Software\Policies\Microsoft\Windows Defender",
        "category": "Defender Security"}
]


def write_log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] {message}"
    print(log_entry)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(log_entry + "\n")


def get_key_snapshot():
    """Reads all target registry keys and returns a dictionary with hashed values."""
    snapshot = {}

    for target in SENSITIVE_KEYS:
        hive_name = target["hive"]
        hive_key = HIVES[hive_name]
        path = target["path"]
        category = target["category"]

        try:
            # Open key for reading (using 32-bit & 64-bit view compatible access)
            key_handle = winreg.OpenKey(
                hive_key, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
            index = 0
            while True:
                try:
                    val_name, val_data, val_type = winreg.EnumValue(
                        key_handle, index)
                    full_key_id = f"{hive_name}\\{path}\\{val_name}"

                    # Create checksum using hashlib
                    data_str = str(val_data)
                    checksum = hashlib.sha256(
                        data_str.encode('utf-8')).hexdigest()

                    snapshot[full_key_id] = {
                        "hive": hive_name,
                        "path": path,
                        "value_name": val_name,
                        "value_data": data_str,
                        "type": val_type,
                        "hash": checksum,
                        "category": category
                    }
                    index += 1
                except OSError:
                    break  # No more values in this key
            winreg.CloseKey(key_handle)
        except FileNotFoundError:
            pass  # Key doesn't exist on this system
        except PermissionError:
            write_log(
                f"[WARNING] Access Denied while reading: {hive_name}\\{path}")

    return snapshot


def create_baseline():
    """Captures and saves initial registry snapshot."""
    write_log("Creating initial registry baseline...")
    snapshot = get_key_snapshot()
    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=4)
    write_log(
        f"Baseline created successfully with {len(snapshot)} keys saved to {BASELINE_FILE}.")


def inspect_malware_pattern(key_id, value_data, category):
    """Checks if a change matches suspicious or malware-like patterns."""
    alerts = []
    val_lower = str(value_data).lower()

    # 1. Suspicious Autorun paths
    if "autorun" in category.lower():
        suspicious_paths = ["appdata", "temp",
                            "tmp", "public", ".vbs", ".bat", ".ps1"]
        if any(sp in val_lower for sp in suspicious_paths):
            alerts.append(
                "MALWARE PATTERN DETECTED: Autorun path points to temporary or user-writable location.")

    # 2. Shell Replacement
    if "Shell" in key_id and "explorer.exe" not in val_lower:
        alerts.append(
            "MALWARE PATTERN DETECTED: Default Windows Shell has been modified!")

    # 3. UAC Bypasses / Disabling
    if "EnableLUA" in key_id and str(value_data) == "0":
        alerts.append(
            "SECURITY WARNING: User Account Control (UAC) has been disabled!")

    # 4. Defender Disabling
    if "DisableAntiSpyware" in key_id and str(value_data) == "1":
        alerts.append(
            "SECURITY WARNING: Windows Defender has been disabled via registry!")

    return alerts


def monitor_registry():
    """Continuously monitors registry against baseline."""
    if not os.path.exists(BASELINE_FILE):
        create_baseline()

    with open(BASELINE_FILE, "r", encoding="utf-8") as f:
        baseline = json.load(f)

    write_log(
        f"Started Monitoring System (Polling interval: {POLL_INTERVAL}s)... Press Ctrl+C to stop.")

    try:
        while True:
            time.sleep(POLL_INTERVAL)
            current_state = get_key_snapshot()

            # 1. Check for Added or Modified Keys
            for key_id, current_info in current_state.items():
                if key_id not in baseline:
                    msg = f"[ALERT - ADDED] New key detected: {key_id} | Value: {current_info['value_data']}"
                    write_log(msg)

                    # Pattern analysis
                    for pattern in inspect_malware_pattern(key_id, current_info['value_data'], current_info['category']):
                        write_log(f"  └─> {pattern}")

                    # Update baseline memory
                    baseline[key_id] = current_info

                elif current_info['hash'] != baseline[key_id]['hash']:
                    msg = (f"[ALERT - MODIFIED] Key changed: {key_id}\n"
                           f"  Old Value: {baseline[key_id]['value_data']}\n"
                           f"  New Value: {current_info['value_data']}")
                    write_log(msg)

                    # Pattern analysis
                    for pattern in inspect_malware_pattern(key_id, current_info['value_data'], current_info['category']):
                        write_log(f"  └─> {pattern}")

                    # Update baseline memory
                    baseline[key_id] = current_info

            # 2. Check for Deleted Keys
            for key_id in list(baseline.keys()):
                if key_id not in current_state:
                    msg = f"[ALERT - DELETED] Key removed: {key_id} | Previous Value: {baseline[key_id]['value_data']}"
                    write_log(msg)
                    del baseline[key_id]

            # Save updated baseline state
            with open(BASELINE_FILE, "w", encoding="utf-8") as f:
                json.dump(baseline, f, indent=4)

    except KeyboardInterrupt:
        write_log("Monitoring stopped by user.")


if __name__ == "__main__":
    import sys
    print("=============================================")
    print("   WINDOWS REGISTRY MONITORING SYSTEM       ")
    print("=============================================")

    if len(sys.argv) > 1 and sys.argv[1] == "--rebase":
        create_baseline()
    else:
        monitor_registry()
