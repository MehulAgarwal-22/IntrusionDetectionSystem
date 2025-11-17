import subprocess, os, platform
from datetime import datetime

class IPSManager:
    def __init__(self):
        self.blocked = set()
        self.blacklist = set()
        self.whitelist = set()
        self.os_type = platform.system()
        self.load_lists()

    def load_lists(self):
        if os.path.exists("data/blocklist.txt"):
            with open("data/blocklist.txt") as f:
                self.blacklist = set(x.strip() for x in f if x.strip())
        if os.path.exists("data/whitelist.txt"):
            with open("data/whitelist.txt") as f:
                self.whitelist = set(x.strip() for x in f if x.strip())

    def save_lists(self):
        with open("data/blocklist.txt", "w") as f:
            f.write("\n".join(self.blacklist))
        with open("data/whitelist.txt", "w") as f:
            f.write("\n".join(self.whitelist))

    def block_ip(self, ip, reason="Suspicious"):
        if ip in self.whitelist or ip in self.blocked:
            return False
        cmd = ""
        if self.os_type == "Windows":
            cmd = f'netsh advfirewall firewall add rule name="Block_{ip}" dir=in action=block remoteip={ip}'
        elif self.os_type == "Linux":
            cmd = f'iptables -A INPUT -s {ip} -j DROP'
        elif self.os_type == "Darwin":
            cmd = f'echo "block drop from {ip} to any" | pfctl -f -'
        res = subprocess.run(cmd, shell=True)
        if res.returncode == 0:
            self.blocked.add(ip)
            self.blacklist.add(ip)
            self.save_lists()
            return True
        return False

    def unblock_ip(self, ip):
        if ip not in self.blocked:
            return False
        cmd = ""
        if self.os_type == "Windows":
            cmd = f'netsh advfirewall firewall delete rule name="Block_{ip}"'
        elif self.os_type == "Linux":
            cmd = f'iptables -D INPUT -s {ip} -j DROP'
        elif self.os_type == "Darwin":
            cmd = f'pfctl -t blocklist -T delete {ip}'
        subprocess.run(cmd, shell=True)
        self.blocked.remove(ip)
        return True
