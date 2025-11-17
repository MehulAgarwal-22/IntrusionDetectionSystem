# gui/logger_ui.py
"""
LoggerUI - log panes and alert display used by the dashboard GUI.
Provides:
- log_packet(text, tag)
- log_alert(title, details, severity)
- update_stats(stats_dict)
- log_system(text)
"""

import tkinter as tk
from tkinter import scrolledtext
from datetime import datetime

class LoggerUI:
    def __init__(self, parent):
        # root UI container; caller will place frames as needed
        self.parent = parent
        self._build_ui()

    def _build_ui(self):
        self.main_frame = tk.Frame(self.parent, bg="#0F1720")
        self.main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        # Left: live packet log
        left = tk.Frame(self.main_frame, bg="#0F1720")
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5)

        traffic_frame = tk.LabelFrame(left, text="📡 Live Network Traffic", bg="#12202B", fg="#9EEBCF", font=("Segoe UI", 10, "bold"))
        traffic_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        self.packet_log = scrolledtext.ScrolledText(traffic_frame, bg="#081018", fg="#9EEBCF", font=("Consolas", 10), height=18, insertbackground="white")
        self.packet_log.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.packet_log.tag_config("safe", foreground="#9EEBCF")
        self.packet_log.tag_config("suspicious", foreground="#FFD36E")
        self.packet_log.tag_config("malicious", foreground="#FF7B7B")
        self.packet_log.tag_config("blocked", foreground="#FF9FF3", font=("Consolas", 10, "bold"))
        self.packet_log.tag_config("system", foreground="#7FD1FF")

        # Right: alerts
        right = tk.Frame(self.main_frame, bg="#0F1720")
        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=5)

        alerts_frame = tk.LabelFrame(right, text="⚠️ Security Alerts", bg="#2A0F0F", fg="#FFB3B3", font=("Segoe UI", 10, "bold"))
        alerts_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        self.alerts = scrolledtext.ScrolledText(alerts_frame, bg="#1B0A0A", fg="#FFB3B3", font=("Consolas", 10), height=18, insertbackground="white")
        self.alerts.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.alerts.tag_config("critical", foreground="#FF4444", font=("Consolas", 10, "bold"))
        self.alerts.tag_config("high", foreground="#FFA500")
        self.alerts.tag_config("medium", foreground="#FFFF77")
        self.alerts.tag_config("info", foreground="#7FD1FF")

        # Bottom: small stats summary (optional)
        self.stats_frame = tk.Frame(self.parent, bg="#0F1720")
        self.stats_frame.pack(fill=tk.X, padx=10, pady=(0,10))
        self.stats_labels = {}
        keys = ['total','safe','suspicious','malicious','ai_detected','blocked','prevented']
        colors = {'total':'#9EEBCF','safe':'#6EE7B7','suspicious':'#FFD36E','malicious':'#FF7B7B','ai_detected':'#CBA2FF','blocked':'#FF9FF3','prevented':'#7FE0A8'}
        for k in keys:
            lbl = tk.Label(self.stats_frame, text=f"{k.capitalize()}: 0", bg="#0F1720", fg=colors.get(k,'#FFFFFF'), font=("Segoe UI", 10))
            lbl.pack(side=tk.LEFT, padx=8)
            self.stats_labels[k] = lbl

    def log_packet(self, pkt_info):
        tag = pkt_info.get('status','safe')
        line = f"[{pkt_info.get('timestamp')}] {pkt_info.get('status').upper()}"
        if pkt_info.get('ai_level'):
            line += f" | AI:{pkt_info.get('ai_level')}%"
        if pkt_info.get('src'):
            src = pkt_info['src']
            dst = pkt_info.get('dst','')
            portstr = ""
            if pkt_info.get('sport'):
                portstr += f":{pkt_info.get('sport')}"
            if pkt_info.get('dport'):
                dst = dst + f":{pkt_info.get('dport')}"
            line += f"  {src}{portstr} → {dst}"
        if pkt_info.get('ai_reasons'):
            line += f"  [{'; '.join(pkt_info['ai_reasons'])}]"
        if pkt_info.get('blocked'):
            tag = 'blocked'
            line += "  🚫 BLOCKED"
        self.packet_log.insert(tk.END, line + "\n", tag)
        self.packet_log.see(tk.END)
        # limit lines
        try:
            lines = int(self.packet_log.index('end-1c').split('.')[0])
            if lines > 1000:
                self.packet_log.delete('1.0', '200.0')
        except Exception:
            pass

    def log_alert(self, alert):
        ts = alert.get('timestamp', '')
        title = alert.get('threat_type') or alert.get('src')
        severity = alert.get('severity', 'medium')
        details = f"{alert.get('src')} → {alert.get('dst')} | AI:{alert.get('ai_level',0)}% \n {alert.get('description') or ''}"
        line = f"[{ts}] {title}\n  {details}\n{'='*60}\n"
        self.alerts.insert(tk.END, line, severity if severity in ('critical','high','medium') else 'info')
        self.alerts.see(tk.END)
        try:
            lines = int(self.alerts.index('end-1c').split('.')[0])
            if lines > 800:
                self.alerts.delete('1.0', '200.0')
        except Exception:
            pass

    def update_stats(self, stats):
        for k,v in stats.items():
            if k in self.stats_labels:
                self.stats_labels[k].config(text=f"{k.capitalize()}: {v}")
        # small safety to refresh GUI
        self.parent.update_idletasks()

    def log_system(self, text):
        ts = datetime.now().strftime("%H:%M:%S")
        self.packet_log.insert(tk.END, f"[{ts}] {text}\n", 'system')
        self.packet_log.see(tk.END)
