"""
keylogger_scanner.py

A simple Windows-only scanner that looks for signs of keyloggers or
suspicious spyware. It performs two checks:

  1. Running processes  - via the built-in `tasklist` command
  2. Startup entries    - via the HKCU Run registry key
     (HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)

Both checks work by matching suspicious keywords ("keylog", "spy",
"stealer", "capture") against process names / startup entries.

Note: this is a lightweight, heuristic check - not a full antivirus scan.

Requires: Windows, Python 3 (uses the Windows-only `winreg` module).
"""

import subprocess  # Runs the `tasklist` command and captures its output
import winreg      # Reading/writing the Windows registry (Windows only)

# Keywords that, if found in a process name or a startup entry,
# mark it as suspicious and cause it to be reported as a "flag".
SUSPICIOUS = ["keylog", "spy", "stealer", "capture"]


def check_processes():
    """Scan currently running processes for suspicious keywords.

    Runs Windows' built-in `tasklist` command and inspects every line
    of its output. Returns a list of human-readable flag strings
    (empty list if nothing suspicious was found).
    """
    try:
        # Run `tasklist` and capture its output as text.
        out = subprocess.check_output("tasklist", shell=True, text=True)
    except (OSError, subprocess.SubprocessError):
        # If the command cannot be run or fails, report "nothing found"
        # instead of crashing the whole scan.
        return []

    flags = []  # Collect suspicious findings here

    # Output lines look like: "Image Name    PID Session Name ..."
    # (the header line simply won't match any keyword).
    for line in out.splitlines():
        # Case-insensitive check for any suspicious keyword in the line.
        if any(w in line.lower() for w in SUSPICIOUS):
            # The process name is the first whitespace-separated column.
            flags.append("Process: " + line.split()[0])

    return flags


def check_startup():
    """Scan the current user's startup (Run) registry key for suspicious entries.

    The key HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
    contains programs that launch automatically when the user logs in.
    Returns a list of human-readable flag strings (empty list if none).
    """
    # Registry path to the per-user startup entries.
    path = r"Software\Microsoft\Windows\CurrentVersion\Run"

    try:
        # Open the Run key for the current user.
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path)
    except OSError:
        # The key may not exist or may not be accessible -
        # treat that as "no findings".
        return []

    flags = []  # Collect suspicious findings here

    # QueryInfoKey(key)[1] is the number of values (entries) in the key;
    # iterate over each entry by index.
    for i in range(winreg.QueryInfoKey(key)[1]):
        # EnumValue returns (name, value, value_type) for entry i.
        name, value, _ = winreg.EnumValue(key, i)

        # Flag the entry if a suspicious keyword appears in either the
        # entry name or the command/path it runs (case-insensitive).
        if any(w in name.lower() or w in value.lower() for w in SUSPICIOUS):
            flags.append("Startup: " + name)

    # Always release the registry handle once we are done.
    winreg.CloseKey(key)
    return flags


def main():
    """Run all checks, print a short report, and give a simple verdict."""
    # Combine findings from both the process and startup checks.
    flags = check_processes() + check_startup()

    # Print the number of suspicious items found, then list each one.
    print(f"Suspicious items: {len(flags)}")
    for f in flags: print(f"- {f}")

    # One-line verdict based on whether anything was flagged.
    print(f"Verdict: {'Investigate further' if flags else 'No keyloggers detected'}")


# Only run main() when this file is executed directly (not when imported).
if __name__ == "__main__":
    main()
