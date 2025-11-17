# main.py
"""
Auto-elevating launcher for AI-Powered IDS/IPS GUI
- Requests admin privileges automatically (Windows UAC or Linux sudo)
- Launches the IDSApp GUI once elevated
"""

import os
import sys
import ctypes
import subprocess
import tkinter as tk
from tkinter import messagebox

def is_admin():
    """Check if running with admin/root privileges."""
    try:
        if os.name == 'nt':
            return ctypes.windll.shell32.IsUserAnAdmin()
        else:
            return os.geteuid() == 0
    except Exception:
        return False


def elevate():
    """Try to re-run the script as admin/root."""
    python_exe = sys.executable
    script = os.path.abspath(sys.argv[0])
    args = [python_exe, script] + sys.argv[1:]

    if os.name == 'nt':
        # Windows elevation using ShellExecute with 'runas'
        try:
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", python_exe, f'"{script}"', None, 1
            )
            sys.exit(0)
        except Exception:
            return False
    else:
        # Linux/macOS: relaunch with sudo
        try:
            os.execvp("sudo", ["sudo"] + args)
        except Exception:
            return False


def popup_error(msg):
    """Show a Tkinter popup warning."""
    root = tk.Tk()
    root.withdraw()
    messagebox.showwarning("Administrator Privileges Required", msg)
    root.destroy()


def start_app():
    """Start the IDS GUI."""
    try:
        from gui.dashboard import IDSApp
    except Exception as e:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Import Error", f"Failed to import dashboard: {e}")
        root.destroy()
        sys.exit(1)

    root = tk.Tk()
    IDSApp(root)
    root.mainloop()


if __name__ == "__main__":
    # If not admin, elevate first
    if not is_admin():
        ok = elevate()
        if not ok:
            popup_error(
                "This program needs administrator/root privileges to capture packets.\n\n"
                "Please right-click and choose 'Run as Administrator' (Windows)\n"
                "or run with: sudo python3 main.py (Linux/Mac)"
            )
        sys.exit(0)
    else:
        # Already admin — start GUI
        start_app()
