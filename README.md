# Keylogger Scanner

A lightweight, dependency-free Python script for Windows that checks your PC for common signs of keyloggers and spyware.

It runs two quick checks:

1. **Running processes** – runs the built-in `tasklist` command and looks for processes whose names contain suspicious keywords.
2. **Startup entries** – inspects the current user's `Run` registry key and looks for autorun entries with suspicious names or paths.

If anything matches, the script flags it and suggests investigating further.

## How it works

The scanner uses a simple keyword-based heuristic. Any process name or startup entry containing one of these keywords (case-insensitive) gets flagged:

```python
SUSPICIOUS = ["keylog", "spy", "stealer", "capture"]
```

Checks performed:

| Check | Source |
|---|---|
| Running processes | `tasklist` command output |
| Startup entries | `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run` |

## Requirements

- **Windows** (the script uses the `winreg` module, which is Windows-only)
- **Python 3** (standard library only – no `pip install` needed)

## Usage

```bash
python keylogger_scanner.py
```

Example output:

```
Suspicious items: 1
- Startup: MySpyTool
Verdict: Investigate further
```

Or, when nothing is found:

```
Suspicious items: 0
Verdict: No keyloggers detected
```

## Limitations

This is a **heuristic check, not a full antivirus scan**:

- It only matches a small list of keywords, so it can miss malware with ordinary-looking names and can produce false positives (e.g. a legitimate process whose name happens to contain "capture").
- It only checks currently running processes and the per-user `Run` key – it does not inspect files, services, scheduled tasks, or other autorun locations.
- If a flagged item exists, look up the process or startup entry before taking action – don't delete anything you don't recognize without verifying it first.

## Disclaimer

This tool is provided for educational and basic diagnostic purposes. Use it at your own risk. If you suspect an actual infection, run a reputable antivirus/anti-malware solution and seek professional help.

This tool is provided for educational and basic diagnostic purposes. Use it at your own risk. If you suspect an actual infection, run a reputable antivirus/anti-malware solution and seek professional help.
