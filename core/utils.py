# core/utils.py
"""
Utility helpers used by the IDS.
Includes a safe calculate_behavior_score() that always returns a float 0.0-1.0.
"""

import time

def get_default_interface():
    # simple placeholder - adapt to your existing function
    # try to import scapy conf if present
    try:
        from scapy.all import conf
        return conf.iface or "eth0"
    except Exception:
        return "eth0"

def now_timestamp():
    return time.time()

def get_local_ip():
    # attempt to find a local outbound IP
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def calculate_behavior_score(tracking, behavior, src_ip):
    """
    Return a numeric score in [0.0, 1.0].
    Always returns a float. Defensive against missing keys.
    """
    try:
        if src_ip not in tracking:
            return 0.0
        ct = tracking.get(src_ip, {})
        count = float(ct.get("count", 0))
        bytes_used = float(ct.get("bytes", 0))
        ports = float(len(ct.get("ports", [])))
        first_seen = behavior.get(src_ip, {}).get("first_seen", time.time())
        duration = max(1.0, time.time() - first_seen)

        # normalized metrics
        freq_score = min(1.0, count / 200.0)           # 200 connections -> 1.0
        byte_score = min(1.0, bytes_used / 2_000_000)  # 2MB -> 1.0
        port_score = min(1.0, ports / 40.0)            # 40 ports -> 1.0

        activity_score = (freq_score + byte_score + port_score) / 3.0

        recency = max(0.0, 1.0 - (duration / 3600.0))  # decays over hour
        score = activity_score * (0.85 + recency * 0.15)

        score = max(0.0, min(1.0, float(round(score, 3))))
        # store back
        if src_ip in behavior and isinstance(behavior[src_ip], dict):
            behavior[src_ip]["threat_score"] = score
        return score
    except Exception as e:
        print("[Utils] calculate_behavior_score error:", e)
        return 0.0
