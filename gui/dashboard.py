"""
Modern Dashboard for AI-Powered IDS/IPS
Now includes:
- Bigger, more visible control bar just below the title
- Internet Online/Offline status
- Darker, high-contrast checkboxes and buttons
"""

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import threading, time, socket
from core.ai_engine import AIEngine
from core.ips_manager import IPSManager
from core.network_monitor import NetworkMonitor
from core.utils import get_default_interface, get_local_ip
from gui.logger_ui import LoggerUI


class IDSApp:
    def __init__(self, root):
        self.root = root
        self.root.title("AI-Powered IDS/IPS - Modern Dashboard")
        self.root.geometry("1500x900")
        self.root.configure(bg="#0B1220")

        # Core components
        self.ai = AIEngine()
        self.ips = IPSManager()
        self.interface = get_default_interface()
        self.local_ip = get_local_ip()

        # Logger & callbacks
        self.logger_ui = LoggerUI(self.root)
        callbacks = {
            'on_packet': self.on_packet,
            'on_alert': self.on_alert,
            'on_stats': self.on_stats,
            'on_sysmsg': self.on_sysmsg,
            'on_error': self.on_error
        }

        self.monitor = NetworkMonitor(self.ai, self.ips, callbacks=callbacks, interface=self.interface)

        # State variables
        self.is_running = False
        self.ai_enabled = tk.BooleanVar(value=True)
        self.auto_learn = tk.BooleanVar(value=True)
        self.ips_enabled = tk.BooleanVar(value=False)
        self.auto_block = tk.BooleanVar(value=False)
        self.sensitivity = tk.IntVar(value=50)

        # Build UI
        self._build_ui()

        # Periodic status update
        self.root.after(2000, self._periodic_update)

    # ------------------------------------------
    # BUILD UI
    # ------------------------------------------
    def _build_ui(self):
        # ======= HEADER =======
        header = tk.Frame(self.root, bg="#102033", height=80)
        header.pack(fill=tk.X)

        tk.Label(
            header, text="🤖 AI-POWERED IDS/IPS",
            fg="white", bg="#102033", font=("Segoe UI", 22, "bold")
        ).pack(side=tk.LEFT, padx=25, pady=10)

        self.net_status_label = tk.Label(
            header, text="🌐 Checking Internet...",
            fg="white", bg="#102033", font=("Segoe UI", 12, "bold")
        )
        self.net_status_label.pack(side=tk.RIGHT, padx=25)

        tk.Label(
            header,
            text=f"Interface: {self.interface}  |  Local IP: {self.local_ip}",
            fg="#77E6FF", bg="#102033", font=("Segoe UI", 11)
        ).pack(side=tk.RIGHT, padx=25)

        # ======= CONTROL BAR =======
        ctrl = tk.Frame(self.root, bg="#0E1D2C", height=80)
        ctrl.pack(fill=tk.X, pady=(4, 8))

        # Start / Stop button
        self.start_btn = tk.Button(
            ctrl, text="▶ START MONITORING", width=20,
            bg="#1DB954", fg="white", font=("Segoe UI", 12, "bold"),
            relief="flat", command=self.toggle_monitoring
        )
        self.start_btn.pack(side=tk.LEFT, padx=20, pady=10)

        # ---- AI/IPS TOGGLES ----
        ai_frame = tk.Frame(ctrl, bg="#0E1D2C")
        ai_frame.pack(side=tk.LEFT, padx=15)

        tk.Label(ai_frame, text="🤖 AI:", fg="white", bg="#0E1D2C", font=("Segoe UI", 11, "bold")).pack(side=tk.LEFT)
        tk.Checkbutton(
            ai_frame, text="Enabled", variable=self.ai_enabled,
            bg="#0E1D2C", fg="white", activebackground="#1C2F3E",
            selectcolor="#1C2E3E", font=("Segoe UI", 11, "bold"),
            command=self._on_ai_toggle
        ).pack(side=tk.LEFT, padx=5)
        tk.Checkbutton(
            ai_frame, text="Auto-Learn", variable=self.auto_learn,
            bg="#0E1D2C", fg="white", activebackground="#1C2F3E",
            selectcolor="#1C2E3E", font=("Segoe UI", 11, "bold"),
            command=self._on_autolearn_toggle
        ).pack(side=tk.LEFT, padx=5)

        # IPS Section
        ips_frame = tk.Frame(ctrl, bg="#0E1D2C")
        ips_frame.pack(side=tk.LEFT, padx=20)
        tk.Label(ips_frame, text="🛡 IPS:", fg="white", bg="#0E1D2C", font=("Segoe UI", 11, "bold")).pack(side=tk.LEFT)
        tk.Checkbutton(
            ips_frame, text="Prevention", variable=self.ips_enabled,
            bg="#0E1D2C", fg="white", activebackground="#1C2F3E",
            selectcolor="#1C2E3E", font=("Segoe UI", 11, "bold"),
            command=self._on_ips_toggle
        ).pack(side=tk.LEFT, padx=5)
        tk.Checkbutton(
            ips_frame, text="Auto-Block", variable=self.auto_block,
            bg="#0E1D2C", fg="white", activebackground="#1C2F3E",
            selectcolor="#1C2E3E", font=("Segoe UI", 11, "bold"),
            command=self._on_autoblock_toggle
        ).pack(side=tk.LEFT, padx=5)

        # Sensitivity
        sens_frame = tk.Frame(ctrl, bg="#0E1D2C")
        sens_frame.pack(side=tk.LEFT, padx=20)
        tk.Label(sens_frame, text="Sensitivity:", fg="white", bg="#0E1D2C",
                 font=("Segoe UI", 11, "bold")).pack(side=tk.LEFT)
        self.sens_scale = tk.Scale(
            sens_frame, from_=0, to=100, orient=tk.HORIZONTAL,
            variable=self.sensitivity, bg="#0E1D2C", fg="white",
            troughcolor="#1C2E3E", length=200, highlightthickness=0,
            command=self._on_sensitivity_change
        )
        self.sens_scale.pack(side=tk.LEFT, padx=5)
        self.sens_label = tk.Label(
            sens_frame, text=f"{self.sensitivity.get()}%",
            fg="#7FFFD4", bg="#0E1D2C", font=("Segoe UI", 11, "bold")
        )
        self.sens_label.pack(side=tk.LEFT, padx=5)

        # Management Buttons
        mg_frame = tk.Frame(ctrl, bg="#0E1D2C")
        mg_frame.pack(side=tk.RIGHT, padx=25)
        btn_style = {"bg": "#1C2F3E", "fg": "white", "font": ("Segoe UI", 10, "bold"), "relief": "flat", "padx": 10, "pady": 5}
        tk.Button(mg_frame, text="Train AI Now", command=self._train_ai_now, **btn_style).pack(side=tk.LEFT, padx=5)
        tk.Button(mg_frame, text="View Blocked", command=self._view_blocked, **btn_style).pack(side=tk.LEFT, padx=5)
        tk.Button(mg_frame, text="Whitelist IP", command=self._add_whitelist, **btn_style).pack(side=tk.LEFT, padx=5)
        tk.Button(mg_frame, text="Blacklist IP", command=self._add_blacklist, **btn_style).pack(side=tk.LEFT, padx=5)

        # ======= STATUS BAR =======
        self.status_bar = tk.Label(
            self.root, text="Status: Idle | Mode: IDS",
            bg="#102033", fg="white", anchor="w", font=("Segoe UI", 10, "bold")
        )
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)

    # ------------------------------------------
    # INTERNET STATUS
    # ------------------------------------------
    def _check_internet(self):
        try:
            socket.create_connection(("8.8.8.8", 53), timeout=2)
            return True
        except OSError:
            return False

    def _periodic_update(self):
        online = self._check_internet()
        if online:
            self.net_status_label.config(text="🌐 Online", fg="#00FF7F")
        else:
            self.net_status_label.config(text="⚠ Offline", fg="#FF6347")

        mode = "IPS" if self.ips_enabled.get() else "IDS"
        status = "Active" if self.is_running else "Idle"
        self.status_bar.config(text=f"Status: {status} | Mode: {mode} | Interface: {self.interface}")

        self.root.after(4000, self._periodic_update)

    # ------------------------------------------
    # MONITOR CONTROL
    # ------------------------------------------
    def toggle_monitoring(self):
        if not self.is_running:
            self.monitor.ips_enabled = self.ips_enabled.get()
            self.monitor.auto_block = self.auto_block.get()
            self.monitor.auto_learn = self.auto_learn.get()
            self.monitor.sensitivity = self.sensitivity.get()
            try:
                self.monitor.start()
            except Exception as e:
                messagebox.showerror("Error", f"Failed to start monitor: {e}")
                return
            self.is_running = True
            self.start_btn.config(text="⏸ STOP MONITORING", bg="#D23C4A")
            self.status_bar.config(text=f"Status: Monitoring active | Mode: {'IPS' if self.ips_enabled.get() else 'IDS'}")
            self.logger_ui.log_system("✓ Monitoring started")
        else:
            self.monitor.stop()
            self.is_running = False
            self.start_btn.config(text="▶ START MONITORING", bg="#1DB954")
            self.status_bar.config(text="Status: Idle")
            self.logger_ui.log_system("✓ Monitoring stopped")

    # ------------------------------------------
    # BUTTON HANDLERS
    # ------------------------------------------
    def _on_ai_toggle(self):
        self.logger_ui.log_system(f"AI Engine {'enabled' if self.ai_enabled.get() else 'disabled'}")

    def _on_autolearn_toggle(self):
        self.monitor.auto_learn = self.auto_learn.get()
        self.logger_ui.log_system(f"Auto-Learn {'enabled' if self.auto_learn.get() else 'disabled'}")

    def _on_ips_toggle(self):
        self.monitor.ips_enabled = self.ips_enabled.get()
        mode = "IPS (Prevention)" if self.ips_enabled.get() else "IDS (Detection)"
        self.logger_ui.log_system(f"Mode switched to: {mode}")
        if self.ips_enabled.get():
            messagebox.showwarning("IPS Mode Enabled", "Prevention mode ACTIVE. Requires admin privileges.")

    def _on_autoblock_toggle(self):
        self.monitor.auto_block = self.auto_block.get()
        if self.auto_block.get():
            messagebox.showwarning("Auto-Block Enabled", "Auto-blocking is now active.")

    def _on_sensitivity_change(self, val):
        v = int(float(val))
        self.sens_label.config(text=f"{v}%")
        self.monitor.sensitivity = v

    # ------------------------------------------
    # MANAGEMENT FUNCTIONS
    # ------------------------------------------
    def _train_ai_now(self):
        self.logger_ui.log_system("Training AI model (may take a while)...")
        def train():
            ok = self.ai.train()
            msg = f"AI trained with {self.ai.training_samples} samples." if ok else "AI training not performed."
            self.logger_ui.log_system(msg)
        threading.Thread(target=train, daemon=True).start()

    def _view_blocked(self):
        blocked = sorted(list(getattr(self.ips, 'blacklist_ips', set()) or []))
        if not blocked:
            messagebox.showinfo("Blocked IPs", "No blocked IPs.")
            return
        messagebox.showinfo("Blocked IPs", "\n".join(blocked))

    def _add_whitelist(self):
        ip = simpledialog.askstring("Whitelist IP", "Enter IP to whitelist:")
        if ip:
            if hasattr(self.ips, 'add_whitelist'):
                self.ips.add_whitelist(ip)
            else:
                self.ips.whitelist_ips.add(ip)
            self.logger_ui.log_system(f"Added to whitelist: {ip}")

    def _add_blacklist(self):
        ip = simpledialog.askstring("Blacklist IP", "Enter IP to blacklist:")
        if ip:
            if hasattr(self.ips, 'blacklist_ips'):
                self.ips.blacklist_ips.add(ip)
            try:
                self.ips.block_ip(ip, reason="Manual blacklist")
                self.logger_ui.log_system(f"Blacklisted & blocked: {ip}")
            except Exception:
                self.logger_ui.log_system(f"Added to blacklist: {ip}")

    # ------------------------------------------
    # CALLBACKS
    # ------------------------------------------
    def on_packet(self, pkt_info):
        self.logger_ui.log_packet(pkt_info)

    def on_alert(self, alert):
        self.logger_ui.log_alert(alert)

    def on_stats(self, stats):
        self.logger_ui.update_stats(stats)

    def on_sysmsg(self, text):
        self.logger_ui.log_system(text)

    def on_error(self, text):
        self.logger_ui.log_system(f"ERROR: {text}")
        try:
            messagebox.showerror("Error", text)
        except Exception:
            pass
