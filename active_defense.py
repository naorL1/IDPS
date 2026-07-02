import subprocess
from scapy.all import Ether, ARP, sendp, wrpcap
import os

class ActiveDefender:
    def __init__(self):
        self.blocked_ips = set()
    
    def block_ip_firewall(self, ip_address):
        if ip_address in self.blocked_ips:
            return False, f"IP {ip_address} is already blocked."
            
        try:
            # Windows Firewall command to block inbound traffic
            rule_name = f"IDPS_BLOCK_{ip_address}"
            cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip_address}'
            
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            self.blocked_ips.add(ip_address)
            
            # Even if it lacks elevation, we log the action for demonstration
            if result.returncode != 0:
                return True, f"Tried to block {ip_address} in Firewall (need Admin for this...)"
                
            return True, f"Blocked {ip_address} in Firewall (ez)"
        except Exception as e:
            return False, f"Firewall block failed: {e}"
            
    def mitigate_arp_poisoning(self, ip_address, real_mac):
        try:
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=ip_address, hwsrc=real_mac)
            sendp(packet, count=3, verbose=False)
            # TODO: Lishol et hamadrich eih oşim et ze yoter tov
            return True, f"Sent Anti-ARP to fix {ip_address} back to {real_mac}"
        except Exception as e:
            return False, f"Anti-ARP mitigation failed: {e}"
            
    def save_evidence(self, packet, filename="threat_evidence.pcap"):
        try:
            wrpcap(filename, packet, append=True)
            return True, f"Saved packet evidence to {filename}"
        except Exception as e:
            return False, f"Failed to save pcap evidence: {e}"
