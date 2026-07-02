import json
import os

class SecurityAnalyzer:
    def __init__(self):
        self.arp_table = {} 
        self.attack_counter = {}
        self.dns_attack_counter = {}
        
        # load the config file
        self.load_config()

    def load_config(self):
        if os.path.exists("config.json"):
            with open("config.json", "r") as f:
                self.config = json.load(f)
        else:
            self.config = {
                "trusted_dns": {"google.com": ["142.250.", "172.217.", "8.8.8.8", "1.1.1.1", "192.168.1."]},
                "thresholds": {"arp_spoof_limit": 5, "dns_poison_limit": 5}
            }

    def check_dns_poisoning(self, packet_data):
        if packet_data.get('proto') == 'DNS_RESP':
            qname = packet_data.get('dns_qname', '')
            rdata = packet_data.get('dns_rdata', '')
            
            if isinstance(rdata, bytes):
                try:
                    rdata = rdata.decode('utf-8')
                except:
                    pass
            
            # Remove trailing dot for easier matching
            domain = str(qname).rstrip('.')

            if "google.com" in domain:
                is_valid = False
                for valid_ip_prefix in self.config["trusted_dns"].get("google.com", []):
                    if isinstance(rdata, str) and rdata.startswith(valid_ip_prefix):
                        is_valid = True
                        break
                        
                if not is_valid:
                    self.dns_attack_counter[domain] = self.dns_attack_counter.get(domain, 0) + 1
                    count = self.dns_attack_counter[domain]
                    limit = self.config["thresholds"].get("dns_poison_limit", 5)
                    if count < limit:
                        return "ALERT", f"Fake DNS DETECTED!! {domain} -> {rdata}"
                    else:
                        return "BLOCK", f"Blocking bad DNS for {domain}"

        return False, ""

    def check_arp_spoofing(self, packet_data):
        src_ip = packet_data.get('src_ip')
        src_mac = packet_data.get('src_mac')
        
        if src_ip in self.arp_table:
            if self.arp_table[src_ip] != src_mac:
                self.attack_counter[src_ip] = self.attack_counter.get(src_ip, 0) + 1
                count = self.attack_counter[src_ip]
                limit = self.config["thresholds"].get("arp_spoof_limit", 5)
                
                if count < limit:
                    # po anahnu motzim et ha ataka
                    return "ALERT", f"ARP Spoofing! MAC changed for {src_ip}"
                elif count == 5:
                    return "BLOCK", f"Host {src_ip} is blocked! attacker MAC: {src_mac}"
                else:
                    return "IGNORE", ""
        
        self.arp_table[src_ip] = src_mac
        return False, ""