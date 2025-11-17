# core/network_monitor.py
"""
NetworkMonitor - captures packets, extracts features, calls AI, reports to GUI.
This version is defensive: it accepts any valid return from ai_threat_analysis and normalizes it.
"""

import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, conf
import numpy as np

from .utils import get_default_interface, now_timestamp  # keep your utils functions

class NetworkMonitor:
    def __init__(self, ai_engine, ips_manager, callbacks=None, interface=None):
        self.ai = ai_engine
        self.ips = ips_manager
        self.callbacks = callbacks or {}
        self.interface = interface or get_default_interface()
        self.running = False

        # trackers
        self.connection_tracking = defaultdict(lambda: {'count': 0, 'ports': set(), 'bytes': 0, 'packets': deque(maxlen=200)})
        self.ip_behavior = defaultdict(lambda: {'first_seen': time.time(), 'last_seen': time.time(), 'threat_score': 0.0})
        self.port_scans = defaultdict(set)

        self.stats = {'total': 0, 'safe': 0, 'suspicious': 0, 'malicious': 0, 'ai_detected': 0, 'anomalies': 0, 'blocked': 0, 'prevented': 0}
        self._sniff_thread = None

        # config toggles
        self.ips_enabled = False
        self.auto_block = False
        self.auto_learn = True
        self.sensitivity = 50

    def start(self):
        if self.running:
            return
        self.running = True
        self._sniff_thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._sniff_thread.start()
        self._call('on_sysmsg', f"✓ Monitoring started on {self.interface}")

    def stop(self):
        if not self.running:
            return
        self.running = False
        self._call('on_sysmsg', "✓ Monitoring stopped")

    def _sniff_loop(self):
        try:
            sniff(iface=self.interface, prn=self._packet_handler, store=False, stop_filter=lambda pkt: not self.running)
        except PermissionError:
            self._call('on_error', "PermissionError: Run with Administrator/Root to sniff or use IPS.")
            self.running = False
        except Exception as e:
            self._call('on_error', f"Sniff error: {e}")
            self.running = False

    def _extract_features(self, packet_info):
        src = packet_info.get('src', '0.0.0.0')
        ct = self.connection_tracking[src]
        features = [
            packet_info.get('size', 0),
            int(packet_info.get('dport') or 0),
            int(packet_info.get('sport') or 0),
            {'TCP': 1, 'UDP': 2, 'ICMP': 3, 'ARP': 4}.get(packet_info.get('proto_name', 'TCP'), 0),
            int(ct.get('count', 0)),
            len(ct.get('ports', [])),
            int(ct.get('bytes', 0)),
            float(self.ip_behavior[src].get('threat_score', 0.0)),
            float(time.time() - self.ip_behavior[src].get('first_seen', time.time())),
            len(self.port_scans[src])
        ]
        return np.array(features, dtype=float)

    def _packet_handler(self, packet):
        try:
            if IP not in packet:
                return
            src = packet[IP].src
            dst = packet[IP].dst
            size = len(packet)
            proto_name = 'TCP' if TCP in packet else 'UDP' if UDP in packet else 'ICMP' if packet.haslayer('ICMP') else 'OTHER'
            pkt_info = {'src': src, 'dst': dst, 'size': size, 'proto_name': proto_name}

            if TCP in packet:
                pkt_info['sport'] = int(packet[TCP].sport)
                pkt_info['dport'] = int(packet[TCP].dport)
                self.connection_tracking[src]['ports'].add(int(packet[TCP].dport))
                self.port_scans[src].add(int(packet[TCP].dport))
            elif UDP in packet:
                pkt_info['sport'] = int(packet[UDP].sport)
                pkt_info['dport'] = int(packet[UDP].dport)

            # update trackers
            self.stats['total'] += 1
            self.connection_tracking[src]['count'] += 1
            self.connection_tracking[src]['bytes'] += size
            self.connection_tracking[src]['packets'].append({'size': size, 'dport': pkt_info.get('dport'), 'sport': pkt_info.get('sport')})
            self.ip_behavior[src]['last_seen'] = time.time()

            # features and AI
            features = self._extract_features(pkt_info)
            if self.auto_learn:
                try:
                    self.ai.add_sample(features)
                except Exception:
                    pass

            # Call AI wrapper and normalize result robustly
            try:
                raw = self.ai.ai_threat_analysis(
                    pkt_info, features, self.connection_tracking, self.ip_behavior, self.port_scans,
                    getattr(self.ips, 'blacklist_ips', set()), getattr(self.ips, 'whitelist_ips', set()),
                    self.ips_enabled, self.auto_block, self.sensitivity
                )
            except Exception as e:
                self._call('on_error', f"AI analysis call failed: {e}")
                raw = (0, False, [], False)

            # Normalize raw into expected 4-tuple
            threat_level = 0; ai_detected = False; reasons = []; should_block = False
            try:
                if isinstance(raw, tuple):
                    if len(raw) == 4:
                        threat_level, ai_detected, reasons, should_block = raw
                    elif len(raw) == 3:
                        threat_level, reasons, should_block = raw
                        ai_detected = bool(threat_level > 0)
                    else:
                        # unexpected tuple length
                        threat_level, ai_detected, reasons, should_block = 0, False, ["Invalid AI output"], False
                elif isinstance(raw, (int, float)):
                    threat_level, ai_detected, reasons, should_block = int(raw), bool(raw > 0), [], False
                elif isinstance(raw, bool):
                    threat_level, ai_detected, reasons, should_block = (100 if raw else 0), raw, [], raw
                else:
                    threat_level, ai_detected, reasons, should_block = 0, False, [], False
            except Exception as e:
                self._call('on_error', f"AI normalization error: {e}")
                threat_level, ai_detected, reasons, should_block = 0, False, [], False

            # update stats
            if ai_detected:
                self.stats['ai_detected'] += 1
                self.stats['anomalies'] = self.stats.get('anomalies', 0) + 1

            status = 'safe'
            if should_block:
                try:
                    ok, msg = self.ips.block_ip(src, reason=("Threat: " + ';'.join(reasons) if reasons else "Auto-block"))
                    if ok:
                        self.stats['blocked'] += 1
                        self.stats['prevented'] += 1
                    pkt_info['blocked'] = ok
                    pkt_info['block_msg'] = msg
                except Exception as e:
                    pkt_info['blocked'] = False
                    pkt_info['block_msg'] = f"block failed: {e}"

            if threat_level >= 70:
                status = 'malicious'
                self.stats['malicious'] += 1
            elif threat_level >= 40:
                status = 'suspicious'
                self.stats['suspicious'] += 1
            else:
                self.stats['safe'] += 1

            pkt_info.update({
                'timestamp': datetime.now().strftime("%H:%M:%S.%f")[:-3],
                'status': status,
                'threat_level': int(threat_level),
                'ai_reasons': reasons,
                'ai_detected': ai_detected
            })

            # callbacks
            self._call('on_packet', pkt_info)
            if status in ('suspicious', 'malicious'):
                alert = {
                    'timestamp': pkt_info['timestamp'],
                    'src': src,
                    'dst': dst,
                    'threat_level': int(threat_level),
                    'description': '; '.join(reasons) if reasons else None,
                    'blocked': pkt_info.get('blocked', False)
                }
                self._call('on_alert', alert)

            self._call('on_stats', dict(self.stats))

        except Exception as e:
            # safe logging, show as error callback
            self._call('on_error', f"Packet handler error: {str(e)}")

    def _call(self, cbname, *args, **kwargs):
        cb = self.callbacks.get(cbname)
        try:
            if cb:
                cb(*args, **kwargs)
        except Exception:
            pass
